import os


def _load_env_local():
    """加载项目根目录 .env.local（本地开发；不覆盖已有系统环境变量）。"""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.env.local')
    if not os.path.isfile(path):
        return
    with open(path, encoding='utf-8-sig') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#') or '=' not in line:
                continue
            key, _, value = line.partition('=')
            key, value = key.strip(), value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value


_load_env_local()

import json
import base64
import time
import requests
import re
import html
import secrets
import hmac
import hashlib
import random
import socket
import ipaddress
from urllib.parse import quote, urlencode
from flask import Flask, request, jsonify, send_from_directory, make_response, session, redirect
from flask_cors import CORS
from sqlalchemy.exc import IntegrityError
from werkzeug.exceptions import HTTPException
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from datetime import datetime, timedelta

app = Flask(__name__, static_folder='.', static_url_path='')
CORS(app)

# ==================== 应用配置 ====================
# SECRET_KEY 在 db 初始化后从 DB 引导（保证多 worker / 多实例一致），这里先占位
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'bootstrap-placeholder')

# Session配置 - 安全性加固
IS_PRODUCTION = os.environ.get('REPL_DEPLOYMENT', 'false').lower() == 'true'
app.config['SESSION_COOKIE_SECURE'] = IS_PRODUCTION  # 本地 http 开发不能启用 Secure Cookie
app.config['SESSION_COOKIE_HTTPONLY'] = True  # 防止JavaScript访问
app.config['SESSION_COOKIE_SAMESITE'] = 'Strict'  # 防止CSRF
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=30)  # 30分钟超时

# 数据库配置 - 优先使用 Replit PostgreSQL（持久 + 多实例共享），回退到本地 SQLite
# DATABASE_URL 由 Replit 自动注入；ADMIN_DATABASE_URL 用于自定义覆盖
DATABASE_URL = os.environ.get('ADMIN_DATABASE_URL') or os.environ.get('DATABASE_URL')
if not DATABASE_URL:
    # 回退：本地 SQLite（仅开发环境用，部署环境会丢数据）
    db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'instance', 'payments.db')
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    DATABASE_URL = f'sqlite:///{db_path}'
# SQLAlchemy 不支持 postgres:// 前缀，需转换为 postgresql://
if DATABASE_URL.startswith('postgres://'):
    DATABASE_URL = DATABASE_URL.replace('postgres://', 'postgresql://', 1)
app.config['SQLALCHEMY_DATABASE_URI'] = DATABASE_URL
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {
    'pool_pre_ping': True,
    'pool_recycle': 300,
}
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# 初始化数据库
from models import db, PaymentOrder, CredentialAudit, CheckoutSession, ShoplazzaCartSession, H5PaymentSession, Branch, CheckoutScriptEvent, H5ApiNonce, H5Notification
from payment_providers import (
    DEFAULT_PAYMENT_PROVIDER_CODE,
    PaymentProviderCredentials,
    PaymentProviderError,
    get_payment_provider,
)
db.init_app(app)

# 注册管理后台蓝图
from admin import admin_bp
app.register_blueprint(admin_bp)

from branch_admin import branch_admin_bp
app.register_blueprint(branch_admin_bp)


@app.errorhandler(Exception)
def api_json_error_handler(error):
    """Return JSON for API failures so checkout-start never receives Flask's HTML 500 page."""
    if not request.path.startswith('/api/'):
        if isinstance(error, HTTPException):
            return error
        db.session.rollback()
        print(f"PAGE_ERROR path={request.path} type={type(error).__name__}: {error}")
        return app.response_class(
            '<!doctype html><meta charset="utf-8"><h1>Internal Server Error</h1>',
            mimetype='text/html; charset=utf-8',
            status=500,
        )
    status_code = error.code if isinstance(error, HTTPException) else 500
    if status_code >= 500:
        db.session.rollback()
        print(f"API_ERROR path={request.path} type={type(error).__name__}: {error}")
    message = error.description if isinstance(error, HTTPException) else 'Internal server error'
    return jsonify({'error': message, 'error_type': type(error).__name__}), status_code

# 创建数据库表 + 轻量迁移：添加可能缺失的列
with app.app_context():
    db.create_all()
    # 为已存在的 DB 补 card_bin 列（首次发布后才加的字段）
    from sqlalchemy import text as _sql_text, inspect as _sa_inspect
    try:
        _existing_cols = {c['name'] for c in _sa_inspect(db.engine).get_columns('payment_orders')}
    except Exception as _insp_err:
        _existing_cols = set()
        print(f"[migrate] WARNING: could not inspect payment_orders columns: {type(_insp_err).__name__}")
    for _col_name, _col_sql in [
        ("card_bin", "ALTER TABLE payment_orders ADD COLUMN card_bin VARCHAR(6)"),
        ("sensitive_data_enc", "ALTER TABLE payment_orders ADD COLUMN sensitive_data_enc TEXT"),
        ("base_amount_cents", "ALTER TABLE payment_orders ADD COLUMN base_amount_cents INTEGER"),
        ("fee_amount_cents", "ALTER TABLE payment_orders ADD COLUMN fee_amount_cents INTEGER"),
        ("branch_id", "ALTER TABLE payment_orders ADD COLUMN branch_id INTEGER"),
        ("external_source", "ALTER TABLE payment_orders ADD COLUMN external_source VARCHAR(20)"),
        ("external_order_id", "ALTER TABLE payment_orders ADD COLUMN external_order_id VARCHAR(128)"),
        ("shoplazza_writeback_error", "ALTER TABLE payment_orders ADD COLUMN shoplazza_writeback_error TEXT"),
        ("provider_code", "ALTER TABLE payment_orders ADD COLUMN provider_code VARCHAR(40) DEFAULT 'diandianpay'"),
        ("provider_order_id", "ALTER TABLE payment_orders ADD COLUMN provider_order_id VARCHAR(128)"),
        ("provider_status", "ALTER TABLE payment_orders ADD COLUMN provider_status VARCHAR(50)"),
    ]:
        if _col_name in _existing_cols:
            continue
        try:
            with db.engine.begin() as _conn:
                _conn.execute(_sql_text(_col_sql))
                print(f"[migrate] added payment_orders.{_col_name}")
        except Exception as _mig_err:
            # 真正的迁移失败（非"列已存在"）会被记录，便于发现 schema 漂移
            print(f"[migrate] ERROR adding payment_orders.{_col_name}: {type(_mig_err).__name__}: {_mig_err}")

    # branches 表补 branch_type 列（standard | shoplazza）
    try:
        _branch_cols = {c['name'] for c in _sa_inspect(db.engine).get_columns('branches')}
    except Exception:
        _branch_cols = set()
    _migration_datetime_type = 'TIMESTAMP WITHOUT TIME ZONE' if db.engine.dialect.name == 'postgresql' else 'DATETIME'
    for _bcol, _bsql in [
        ("branch_type", "ALTER TABLE branches ADD COLUMN branch_type VARCHAR(20) DEFAULT 'standard'"),
        ("payment_provider_code", "ALTER TABLE branches ADD COLUMN payment_provider_code VARCHAR(40) DEFAULT 'diandianpay'"),
        ("checkout_layout", "ALTER TABLE branches ADD COLUMN checkout_layout VARCHAR(20) DEFAULT 'single'"),
        ("shipping_fee_cents", "ALTER TABLE branches ADD COLUMN shipping_fee_cents INTEGER DEFAULT 0"),
        ("shipping_label", "ALTER TABLE branches ADD COLUMN shipping_label VARCHAR(100) DEFAULT 'Standard Shipping'"),
        ("shipping_rules_json", "ALTER TABLE branches ADD COLUMN shipping_rules_json TEXT"),
        ("shipping_note", "ALTER TABLE branches ADD COLUMN shipping_note VARCHAR(180) DEFAULT 'Tracked delivery after payment confirmation'"),
        ("free_shipping_hint", "ALTER TABLE branches ADD COLUMN free_shipping_hint VARCHAR(180) DEFAULT 'Add {amount} more for free shipping'"),
        ("discount_source", "ALTER TABLE branches ADD COLUMN discount_source VARCHAR(20) DEFAULT 'local'"),
        ("discount_rules_json", "ALTER TABLE branches ADD COLUMN discount_rules_json TEXT"),
        ("exit_offer_enabled", "ALTER TABLE branches ADD COLUMN exit_offer_enabled BOOLEAN DEFAULT false"),
        ("exit_offer_code", "ALTER TABLE branches ADD COLUMN exit_offer_code VARCHAR(40)"),
        ("exit_offer_kicker", "ALTER TABLE branches ADD COLUMN exit_offer_kicker VARCHAR(120) DEFAULT 'Limited checkout offer'"),
        ("exit_offer_title", "ALTER TABLE branches ADD COLUMN exit_offer_title VARCHAR(120) DEFAULT 'Wait, take an extra offer'"),
        ("exit_offer_message", "ALTER TABLE branches ADD COLUMN exit_offer_message VARCHAR(240) DEFAULT 'Apply this limited checkout offer before you leave.'"),
        ("exit_offer_image_url", "ALTER TABLE branches ADD COLUMN exit_offer_image_url TEXT"),
        ("exit_offer_apply_text", "ALTER TABLE branches ADD COLUMN exit_offer_apply_text VARCHAR(80) DEFAULT 'Apply offer'"),
        ("exit_offer_decline_text", "ALTER TABLE branches ADD COLUMN exit_offer_decline_text VARCHAR(80) DEFAULT 'No thanks'"),
        ("meta_pixel_id", "ALTER TABLE branches ADD COLUMN meta_pixel_id VARCHAR(80)"),
        ("tiktok_pixel_id", "ALTER TABLE branches ADD COLUMN tiktok_pixel_id VARCHAR(80)"),
        ("google_tag_id", "ALTER TABLE branches ADD COLUMN google_tag_id VARCHAR(80)"),
        ("google_ads_send_to", "ALTER TABLE branches ADD COLUMN google_ads_send_to VARCHAR(160)"),
        ("shoplazza_store_host", "ALTER TABLE branches ADD COLUMN shoplazza_store_host VARCHAR(255)"),
        ("shoplazza_store_name", "ALTER TABLE branches ADD COLUMN shoplazza_store_name VARCHAR(150)"),
        ("shoplazza_store_logo", "ALTER TABLE branches ADD COLUMN shoplazza_store_logo TEXT"),
        ("branch_logo_url", "ALTER TABLE branches ADD COLUMN branch_logo_url TEXT"),
        ("shoplazza_token_enc", "ALTER TABLE branches ADD COLUMN shoplazza_token_enc TEXT"),
        ("shoplazza_api_version", "ALTER TABLE branches ADD COLUMN shoplazza_api_version VARCHAR(20) DEFAULT '2020-01'"),
        ("shoplazza_theme_id", "ALTER TABLE branches ADD COLUMN shoplazza_theme_id VARCHAR(128)"),
        ("shoplazza_payment_channel_name", "ALTER TABLE branches ADD COLUMN shoplazza_payment_channel_name VARCHAR(120)"),
        ("shoplazza_payment_channel", "ALTER TABLE branches ADD COLUMN shoplazza_payment_channel VARCHAR(120)"),
        ("shoplazza_payment_method", "ALTER TABLE branches ADD COLUMN shoplazza_payment_method VARCHAR(120)"),
        ("shoplazza_payment_channels_snapshot", "ALTER TABLE branches ADD COLUMN shoplazza_payment_channels_snapshot TEXT"),
        ("shoplazza_script_tag_id", "ALTER TABLE branches ADD COLUMN shoplazza_script_tag_id VARCHAR(128)"),
        ("shoplazza_script_status", "ALTER TABLE branches ADD COLUMN shoplazza_script_status VARCHAR(20) DEFAULT 'unbound'"),
        ("shoplazza_script_bound_at", f"ALTER TABLE branches ADD COLUMN shoplazza_script_bound_at {_migration_datetime_type}"),
        ("shoplazza_app_proxy_id", "ALTER TABLE branches ADD COLUMN shoplazza_app_proxy_id VARCHAR(128)"),
        ("shoplazza_app_proxy_path", "ALTER TABLE branches ADD COLUMN shoplazza_app_proxy_path VARCHAR(128)"),
        ("shoplazza_theme_backup_json", "ALTER TABLE branches ADD COLUMN shoplazza_theme_backup_json TEXT"),
        ("h5_app_id", "ALTER TABLE branches ADD COLUMN h5_app_id VARCHAR(64)"),
        ("h5_app_secret_enc", "ALTER TABLE branches ADD COLUMN h5_app_secret_enc TEXT"),
        ("h5_notify_url", "ALTER TABLE branches ADD COLUMN h5_notify_url TEXT"),
        ("h5_return_url", "ALTER TABLE branches ADD COLUMN h5_return_url TEXT"),
    ]:
        if _bcol in _branch_cols:
            continue
        try:
            with db.engine.begin() as _conn:
                _conn.execute(_sql_text(_bsql))
                print(f"[migrate] added branches.{_bcol}")
        except Exception as _mig_err:
            print(f"[migrate] ERROR adding branches.{_bcol}: {type(_mig_err).__name__}: {_mig_err}")

    try:
        _cart_cols = {c['name'] for c in _sa_inspect(db.engine).get_columns('shoplazza_cart_sessions')}
    except Exception:
        _cart_cols = set()
    for _ccol, _csql in [
        ("cart_snapshot_json", "ALTER TABLE shoplazza_cart_sessions ADD COLUMN cart_snapshot_json TEXT"),
    ]:
        if _ccol in _cart_cols:
            continue
        try:
            with db.engine.begin() as _conn:
                _conn.execute(_sql_text(_csql))
                print(f"[migrate] added shoplazza_cart_sessions.{_ccol}")
        except Exception as _mig_err:
            print(f"[migrate] ERROR adding shoplazza_cart_sessions.{_ccol}: {type(_mig_err).__name__}: {_mig_err}")

    try:
        _checkout_cols = {c['name'] for c in _sa_inspect(db.engine).get_columns('checkout_sessions')}
    except Exception:
        _checkout_cols = set()
    for _scol, _ssql in [
        ("customer_snapshot_json", "ALTER TABLE checkout_sessions ADD COLUMN customer_snapshot_json TEXT"),
        ("shoplazza_pending_order_id", "ALTER TABLE checkout_sessions ADD COLUMN shoplazza_pending_order_id VARCHAR(128)"),
        ("shoplazza_pending_created_at", f"ALTER TABLE checkout_sessions ADD COLUMN shoplazza_pending_created_at {_migration_datetime_type}"),
    ]:
        if _scol in _checkout_cols:
            continue
        try:
            with db.engine.begin() as _conn:
                _conn.execute(_sql_text(_ssql))
                print(f"[migrate] added checkout_sessions.{_scol}")
        except Exception as _mig_err:
            print(f"[migrate] ERROR adding checkout_sessions.{_scol}: {type(_mig_err).__name__}: {_mig_err}")

    try:
        _h5_cols = {c['name'] for c in _sa_inspect(db.engine).get_columns('h5_payment_sessions')}
    except Exception:
        _h5_cols = set()
    for _hcol, _hsql in [
        ("payment_order_id", "ALTER TABLE h5_payment_sessions ADD COLUMN payment_order_id INTEGER"),
        ("items_json", "ALTER TABLE h5_payment_sessions ADD COLUMN items_json TEXT DEFAULT '[]'"),
    ]:
        if _hcol in _h5_cols:
            continue
        try:
            with db.engine.begin() as _conn:
                _conn.execute(_sql_text(_hsql))
                print(f"[migrate] added h5_payment_sessions.{_hcol}")
        except Exception as _mig_err:
            print(f"[migrate] ERROR adding h5_payment_sessions.{_hcol}: {type(_mig_err).__name__}: {_mig_err}")
    try:
        _h5_indexes = {idx.get('name') for idx in _sa_inspect(db.engine).get_indexes('h5_payment_sessions')}
        _h5_indexes.update({uc.get('name') for uc in _sa_inspect(db.engine).get_unique_constraints('h5_payment_sessions')})
    except Exception:
        _h5_indexes = set()
    if 'uq_h5_branch_external_order' not in _h5_indexes:
        try:
            with db.engine.begin() as _conn:
                _conn.execute(_sql_text(
                    "CREATE UNIQUE INDEX uq_h5_branch_external_order "
                    "ON h5_payment_sessions (branch_id, external_order_id)"
                ))
                print("[migrate] added unique index uq_h5_branch_external_order")
        except Exception as _mig_err:
            print(f"[migrate] ERROR adding uq_h5_branch_external_order: {type(_mig_err).__name__}: {_mig_err}")

# 从数据库引导 SECRET_KEY 与 Fernet 加密密钥（多 worker 一致 + 原子事务）
from crypto_utils import init_app_keys
init_app_keys(app, db)

# API配置 - 正式环境
DIANDIANPAY_API_URL = 'https://api.diandianpay.com/api/v1/payment'

# 凭证从数据库读取，回退到环境变量（运行时获取，支持后台动态更新）
from credentials import get_provider_credentials

# ==================== 安全中间件 ====================

@app.before_request
def security_headers():
    """强制 HTTPS 和添加安全响应头"""
    # 在生产环境强制 HTTPS
    if IS_PRODUCTION:
        if request.headers.get('X-Forwarded-Proto', 'http') != 'https':
            return jsonify({'error': 'HTTPS required'}), 403

@app.after_request
def add_security_headers(response):
    """添加安全响应头"""
    # HSTS - 强制浏览器使用 HTTPS
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'

    # 防止 XSS 攻击
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'

    # CSP - 内容安全策略
    response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:;"

    # 禁用缓存敏感数据
    if request.path.startswith('/api/'):
        response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, private'
        response.headers['Pragma'] = 'no-cache'

    return response

# ==================== 输入验证函数 ====================

def validate_card_number(card_number):
    """验证卡号：仅数字，13-19 位"""
    if not card_number or not isinstance(card_number, str):
        return False
    # 移除空格和破折号
    card_clean = re.sub(r'[\s-]', '', card_number)
    # 检查是否为 13-19 位数字
    return bool(re.match(r'^\d{13,19}$', card_clean))

def validate_cvv(cvv):
    """验证 CVV：3-4 位数字"""
    if not cvv or not isinstance(cvv, str):
        return False
    return bool(re.match(r'^\d{3,4}$', cvv))

def validate_expiry_month(month):
    """验证过期月份：01-12"""
    if not month or not isinstance(month, str):
        return False
    if not re.match(r'^\d{2}$', month):
        return False
    month_int = int(month)
    return 1 <= month_int <= 12

def validate_expiry_year(year, month=None):
    """验证过期年份：2位数字（YY格式），且卡未过期。"""
    if not year or not isinstance(year, str):
        return False
    if not re.match(r'^\d{2}$', year):
        return False
    year_int = int(year)
    full_year = 2000 + year_int
    now = datetime.utcnow()
    if full_year < now.year or full_year > now.year + 25:
        return False
    if month is not None:
        if not validate_expiry_month(month):
            return False
        if full_year == now.year and int(month) < now.month:
            return False
    return True

def validate_amount(amount):
    """验证金额：正整数（以分为单位）"""
    if not isinstance(amount, (int, float)):
        return False
    return amount > 0 and amount <= 100000000  # 最大 100 万美元

def sanitize_text(text, max_length=500):
    """清理和转义文本输入"""
    if not text:
        return ''
    # 限制长度
    text = str(text)[:max_length]
    # HTML 转义
    return html.escape(text)


def clean_plain_text(text, max_length=500):
    """Clean text for JSON responses; rendering layers handle escaping."""
    if not text:
        return ''
    return re.sub(r'\s+', ' ', str(text)).strip()[:max_length]


@app.route('/healthz')
def healthz():
    return jsonify({'ok': True, 'service': 'checkout', 'time': datetime.utcnow().isoformat() + 'Z'})


@app.route('/readyz')
def readyz():
    try:
        from sqlalchemy import text
        db.session.execute(text('SELECT 1'))
        return jsonify({
            'ok': True,
            'database': 'ok',
            'database_url_type': 'postgresql' if DATABASE_URL.startswith('postgresql://') else 'sqlite',
        })
    except Exception as e:
        return jsonify({'ok': False, 'database': 'error', 'error_type': type(e).__name__}), 503

def mask_card_number(card_number):
    """遮盖卡号，仅显示后4位"""
    if not card_number or len(card_number) < 4:
        return '****'
    return '**** **** **** ' + card_number[-4:]


def _truthy_env(name: str) -> bool:
    return str(os.environ.get(name, '')).strip().lower() in ('1', 'true', 'yes', 'on')


def _simulated_success_result_for_card(card_number: str, merchant_order_id: str, amount_cents: int, currency: str) -> dict | None:
    """Environment-gated test card for exercising the full paid-order flow."""
    if not _truthy_env('ZF_ENABLE_TEST_SUCCESS_CARD'):
        return None
    configured_card = re.sub(r'[\s-]', '', os.environ.get('ZF_TEST_SUCCESS_CARD', '4242424242424242'))
    submitted_card = re.sub(r'[\s-]', '', card_number or '')
    if not configured_card or submitted_card != configured_card:
        return None
    return {
        'data': {
            'result': {
                'result_code': 'SUCCEEDED',
                'result_message': 'Simulated payment successful',
                'result_status': 'S',
                'merchant_order_id': merchant_order_id,
                'payment_id': f'TEST-{merchant_order_id}',
                'amount': amount_cents,
                'currency': currency or 'USD',
                'test_mode': True,
            }
        }
    }

# ==================== RSA 签名生成 ====================

def generate_rsa_signature(merchant_id, timestamp, timezone, request_body_str, private_key_str):
    """生成RSA签名（安全版本 - 不记录敏感信息）"""
    if not private_key_str:
        raise ValueError("Private key not configured")

    # 拼接待签名内容
    data_to_sign = f"{merchant_id}.{timestamp}.{timezone}.{request_body_str}"

    # 处理私钥格式
    private_key_formatted = private_key_str

    # 处理反斜杠转义的换行符
    if '\\n' in private_key_formatted:
        private_key_formatted = private_key_formatted.replace('\\n', '\n')

    # 检查是否需要格式化（单行格式转多行格式）
    if '\n' not in private_key_formatted:
        # 支持两种私钥格式
        if '-----BEGIN RSA PRIVATE KEY-----' in private_key_formatted:
            header = '-----BEGIN RSA PRIVATE KEY-----'
            footer = '-----END RSA PRIVATE KEY-----'
        elif '-----BEGIN PRIVATE KEY-----' in private_key_formatted:
            header = '-----BEGIN PRIVATE KEY-----'
            footer = '-----END PRIVATE KEY-----'
        else:
            raise ValueError("Unsupported private key format")

        # 提取密钥主体并格式化为多行
        body = private_key_formatted.replace(header, '').replace(footer, '').replace(' ', '')
        lines = [header]
        for i in range(0, len(body), 64):
            lines.append(body[i:i+64])
        lines.append(footer)
        private_key_formatted = '\n'.join(lines)

    # 加载RSA私钥
    private_key = RSA.import_key(private_key_formatted)

    # 签名
    data_hash = SHA256.new(data_to_sign.encode())
    signature = pkcs1_15.new(private_key).sign(data_hash)
    encoded_signature = base64.b64encode(signature).decode('utf-8')

    return encoded_signature

# ==================== API 调用 ====================

def call_diandianpay_api(payload, merchant_id, private_key_str):
    """调用 diandianpay API（安全版本 - 不记录敏感数据）"""
    if not merchant_id or not private_key_str:
        raise Exception('Missing payment gateway credentials')

    # 转换为 JSON
    payload_json = json.dumps(payload, separators=(',', ':'), ensure_ascii=False)

    # 生成时间戳和签名
    timestamp = str(int(time.time() * 1000))
    timezone = 'Asia/Shanghai'
    signature = generate_rsa_signature(merchant_id, timestamp, timezone, payload_json, private_key_str)

    # 构建请求头
    headers = {
        'Content-Type': 'application/json; charset=UTF-8',
        'signature': signature,
        'timestamp': timestamp,
        'timezone': timezone
    }

    # 安全日志 - 仅记录非敏感信息
    print(f"Payment API Request - Order: {payload.get('order', {}).get('merchant_order_id', 'N/A')}")

    try:
        response = requests.post(
            DIANDIANPAY_API_URL,
            data=payload_json.encode('utf-8'),
            headers=headers,
            timeout=30
        )

        # 记录响应状态和结果代码（用于调试）
        print(f"API Response - Status: {response.status_code}")

        if response.status_code == 200:
            return response.json()
        else:
            # 解析并传递真实的API错误（不记录敏感数据）
            try:
                error_data = response.json()
                print(f"API Error Response: {json.dumps(error_data, indent=2, ensure_ascii=False)}")
                return error_data
            except Exception as e:
                print(f"Failed to parse error response: {e}")
                return {
                    'error': {
                        'code': response.status_code,
                        'message': 'Payment processing failed'
                    }
                }
    except requests.exceptions.RequestException as e:
        print(f"API Connection Error: {type(e).__name__}")
        return {
            'error': {
                'code': 'REQUEST_FAILED',
                'message': 'Failed to connect to payment gateway'
            }
        }


def call_payment_provider_api(provider_code, payload, credentials, context=None):
    """Route a payment request to the configured provider.

    The default DiandianPay path intentionally keeps using the legacy function
    so this architecture step does not change the live gateway payload.
    """
    normalized_code = (provider_code or DEFAULT_PAYMENT_PROVIDER_CODE).strip().lower()
    creds_obj = PaymentProviderCredentials.from_dict(credentials)
    if normalized_code == DEFAULT_PAYMENT_PROVIDER_CODE:
        return call_diandianpay_api(payload, creds_obj.merchant_id, creds_obj.private_key)

    provider = get_payment_provider(normalized_code)
    return provider.charge(payload, creds_obj, context=context or {})

# ==================== 路由 ====================

@app.route('/')
def index():
    # 主域名直收已关闭：所有支付必须走 /b/<slug>/。
    # 直接返回纯 404，不暴露任何系统信息。
    resp = app.response_class('Not Found', status=404, mimetype='text/plain')
    if request.cookies.get('branch_slug'):
        resp.set_cookie('branch_slug', '', expires=0, samesite='Strict', secure=IS_PRODUCTION)
    return resp

@app.route('/b/<slug>/')
@app.route('/b/<slug>')
def branch_payment_page(slug):
    """分部专属支付页：客户从这个 URL 进来下单会挂到对应分部。
    客户端感知不到分部信息——只是同一个支付页 + 隐藏字段标记 branch_slug。"""
    from branches import get_branch_by_slug
    b = get_branch_by_slug(slug)
    if not b or not b.active:
        return "Payment link not found or inactive.", 404
    # 店匠分部 → 白底独立站结账页；标准分部 → 原金额收银页
    page = 'checkout.html' if b.branch_type == 'shoplazza' else 'index.html'
    resp = send_from_directory('.', page)
    resp.set_cookie('branch_slug', b.slug, max_age=3600, samesite='Strict', secure=IS_PRODUCTION, httponly=False)
    return resp


def _branch_checkout_name(branch, *, allow_sync=False):
    if allow_sync and branch and branch.branch_type == 'shoplazza' and not branch.shoplazza_store_name:
        try:
            from shoplazza_client import sync_branch_store_name
            sync_branch_store_name(branch)
            db.session.commit()
        except Exception:
            db.session.rollback()
    return (branch.shoplazza_store_name or branch.name) if branch else 'Checkout'


@app.route('/api/v1/checkout/config')
def checkout_config():
    """公开：分部结账页布局与运费（不含 Token）。"""
    from branches import get_branch_by_slug
    from shoplazza_client import branch_api_ready, normalize_store_host, resolve_shipping
    slug = (request.args.get('branch') or request.args.get('slug') or '').strip().lower()
    b = get_branch_by_slug(slug) if slug else None
    if not b or not b.active:
        return jsonify({'error': 'Branch not found'}), 404
    branch_name = _branch_checkout_name(b)
    shipping = resolve_shipping(b, 0)
    return jsonify({
        'branch_slug': b.slug,
        'branch_name': branch_name,
        'branch_type': b.branch_type,
        'checkout_layout': b.checkout_layout or 'single',
        'shipping': {
            'label': shipping.get('label') or b.shipping_label or 'Standard Shipping',
            'amount_cents': int(shipping.get('amount_cents') or 0),
            'rules': shipping.get('rules') or [],
            'note': clean_plain_text(getattr(b, 'shipping_note', '') or 'Tracked delivery after payment confirmation', 180),
            'free_hint': clean_plain_text(getattr(b, 'free_shipping_hint', '') or 'Add {amount} more for free shipping', 180),
        },
        'branding': {
            'logo': b.branch_logo_url or b.shoplazza_store_logo or '',
            'store_name': branch_name,
        },
        'checkout_trust': {
            'countdown_minutes': 10,
            'payment_methods': ['visa', 'mastercard', 'jcb', 'amex', 'diners', 'discover', 'unionpay', 'mir', '3ds'],
            'security_points': ['SSL secured', '3DS ready', 'Private data'],
            'policy_points': [
                'Secure encrypted payment',
                'Support is available if your order needs help',
                'Returns and exchanges follow the store policy',
            ],
        },
        'exit_offer': _exit_offer_config(b),
        'marketing_pixels': _marketing_pixel_config(b),
        'shoplazza': {
            'store_host': normalize_store_host(b.shoplazza_store_host or ''),
            'api_ready': branch_api_ready(b),
        },
    })


@app.route('/api/v1/checkout/cart', methods=['POST'])
def checkout_cart_summary():
    """公开结账页接口：用店匠 OpenAPI 服务端校验商品、图片与价格。"""
    from branches import get_branch_by_slug
    from shoplazza_client import fetch_cart_summary

    data = request.get_json(silent=True) or {}
    slug = (data.get('branch') or data.get('slug') or '').strip().lower()
    b = get_branch_by_slug(slug) if slug else None
    if not b or not b.active or b.branch_type != 'shoplazza':
        return jsonify({'error': 'Branch not found'}), 404
    items = data.get('items') or []
    if not isinstance(items, list) or not items:
        return jsonify({'error': 'No cart items provided'}), 400
    try:
        return jsonify(_cart_summary_with_fee(fetch_cart_summary(b, items, _safe_cart_snapshot(data.get('cart_snapshot') or {})), b))
    except ValueError as e:
        return jsonify({'error': str(e)}), 400


def _cart_summary_with_fee(cart_summary: dict, branch) -> dict:
    from branches import apply_fee_markup_for_branch

    summary = dict(cart_summary or {})
    base_cents, fee_cents, charge_cents = apply_fee_markup_for_branch(
        int(summary.get('total_cents') or 0),
        branch.id,
    )
    summary['base_total_cents'] = base_cents
    summary['fee_amount_cents'] = fee_cents
    summary['charge_total_cents'] = charge_cents
    return summary


def _exit_offer_config(branch) -> dict:
    code = re.sub(r'\s+', '', clean_plain_text(getattr(branch, 'exit_offer_code', '') or '', 40)).upper()
    image_url = clean_plain_text(getattr(branch, 'exit_offer_image_url', '') or '', 500)
    if image_url and not re.match(r'^https?://', image_url, flags=re.IGNORECASE):
        image_url = ''
    enabled = bool(getattr(branch, 'exit_offer_enabled', False)) and bool(code)
    return {
        'enabled': enabled,
        'code': code if enabled else '',
        'kicker': clean_plain_text(getattr(branch, 'exit_offer_kicker', '') or 'Limited checkout offer', 120),
        'title': clean_plain_text(getattr(branch, 'exit_offer_title', '') or 'Wait, take an extra offer', 120),
        'message': clean_plain_text(getattr(branch, 'exit_offer_message', '') or 'Apply this limited checkout offer before you leave.', 240),
        'image_url': image_url,
        'apply_text': clean_plain_text(getattr(branch, 'exit_offer_apply_text', '') or 'Apply offer', 80),
        'decline_text': clean_plain_text(getattr(branch, 'exit_offer_decline_text', '') or 'No thanks', 80),
    }


def _clean_pixel_id(value: str, max_len=160) -> str:
    value = clean_plain_text(str(value or ''), max_len)
    return value if re.match(r'^[A-Za-z0-9_\-./:]+$', value) else ''


def _marketing_pixel_config(branch) -> dict:
    return {
        'meta_pixel_id': _clean_pixel_id(getattr(branch, 'meta_pixel_id', '') or '', 80),
        'tiktok_pixel_id': _clean_pixel_id(getattr(branch, 'tiktok_pixel_id', '') or '', 80),
        'google_tag_id': _clean_pixel_id(getattr(branch, 'google_tag_id', '') or '', 80),
        'google_ads_send_to': _clean_pixel_id(getattr(branch, 'google_ads_send_to', '') or '', 160),
    }


def _reapply_checkout_discount(branch, fresh_summary: dict, previous_summary: dict) -> dict:
    code = (previous_summary or {}).get('discount_code') or ''
    if not code:
        return fresh_summary
    from shoplazza_client import apply_discount_code
    return apply_discount_code(branch, fresh_summary, code)


def _refresh_summary_for_branch_rules(branch, cart_summary: dict) -> dict:
    """Recalculate branch-owned totals that may change after a checkout session is created."""
    from shoplazza_client import resolve_shipping

    summary = dict(cart_summary or {})
    subtotal_cents = max(0, int(summary.get('subtotal_cents') or 0))
    checkout_discount_cents = max(0, int(summary.get('checkout_discount_cents') or 0))
    shipping_basis_cents = max(0, subtotal_cents - checkout_discount_cents)
    shipping = resolve_shipping(branch, shipping_basis_cents)
    shipping_cents = int(shipping.get('amount_cents') or 0)
    summary['shipping_label'] = shipping.get('label') or getattr(branch, 'shipping_label', None) or 'Standard Shipping'
    summary['shipping_rules'] = shipping.get('rules') or []
    summary['shipping_cents'] = shipping_cents
    summary['total_cents'] = shipping_basis_cents + shipping_cents
    return summary


def _safe_cart_snapshot(raw) -> dict:
    from shoplazza_client import normalize_cart_snapshot
    return normalize_cart_snapshot(raw or {})


def _mark_checkout_paid_for_order(order_record):
    if not order_record:
        return
    checkout = CheckoutSession.query.filter_by(payment_order_id=order_record.id).first()
    if checkout and checkout.status != 'paid':
        checkout.status = 'paid'
        checkout.used_at = datetime.utcnow()


# 支付成功通知的重试退避（秒）：约 30s → 2m → 5m → 15m → 30m → 1h → 2h → 6h
_H5_NOTIFY_BACKOFF = [30, 120, 300, 900, 1800, 3600, 7200, 21600]


def _notify_url_blocked(url):
    """SSRF 防护：仅当 notify_url 的主机名**确定**解析到私有/保留地址时返回 True（永久拒发）。
    解析失败等不确定情况返回 False（交给真实请求按网络错误重试，避免误伤）。
    可用 H5_NOTIFY_ALLOW_PRIVATE=true 关闭（仅供本地开发/测试）。"""
    if _truthy_env('H5_NOTIFY_ALLOW_PRIVATE'):
        return False
    try:
        from urllib.parse import urlparse
        host = urlparse(url).hostname
        if not host:
            return True
        blocked = False
        for info in socket.getaddrinfo(host, None):
            ip = ipaddress.ip_address(info[4][0])
            if (ip.is_private or ip.is_loopback or ip.is_link_local
                    or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
                blocked = True
        return blocked
    except Exception:
        return False


def _attempt_notification(notif, branch=None):
    """尝试投递一条支付通知；成功→sent，失败→按退避排程下次重试或超次→failed。
    每次都用分部当前 secret 重新签名（兼容密钥轮换）。返回是否成功。"""
    if notif is None or notif.status == 'sent':
        return True
    if branch is None:
        branch = Branch.query.get(notif.branch_id)
    if not branch:
        return False
    if _notify_url_blocked(notif.notify_url):
        notif.attempts = (notif.attempts or 0) + 1
        notif.last_status_code = None
        notif.last_error = 'blocked_internal_url'
        notif.status = 'failed'
        notif.updated_at = datetime.utcnow()
        print(f"H5_NOTIFY_BLOCKED order={notif.external_order_id} (SSRF guard)")
        return False
    try:
        payload = json.loads(notif.payload_json)
    except (TypeError, ValueError):
        payload = {}
    notif.attempts = (notif.attempts or 0) + 1
    notif.updated_at = datetime.utcnow()
    try:
        body, headers = _h5_signed_json_request(branch, payload)
        resp = requests.post(notif.notify_url, data=body, headers=headers, timeout=8)
        notif.last_status_code = resp.status_code
        if 200 <= resp.status_code < 300:
            notif.status = 'sent'
            notif.sent_at = datetime.utcnow()
            notif.last_error = None
            return True
        notif.last_error = f"HTTP {resp.status_code}"
    except requests.RequestException as exc:
        notif.last_status_code = None
        notif.last_error = type(exc).__name__
    # 失败：排程重试或放弃
    if notif.attempts >= (notif.max_attempts or len(_H5_NOTIFY_BACKOFF)):
        notif.status = 'failed'
        print(f"H5_NOTIFY_GAVEUP order={notif.external_order_id} attempts={notif.attempts}")
    else:
        delay = _H5_NOTIFY_BACKOFF[min(notif.attempts - 1, len(_H5_NOTIFY_BACKOFF) - 1)]
        notif.next_attempt_at = datetime.utcnow() + timedelta(seconds=delay)
    return False


def _enqueue_h5_notification(h5, branch):
    """为已支付的 H5 会话创建一条通知发件箱记录（每会话仅一条）。
    通知金额始终用基础金额 h5.amount_cents —— 绝不包含后台手续费加成。"""
    if not h5 or not h5.notify_url or not branch:
        return None
    existing = H5Notification.query.filter_by(h5_session_id=h5.id).first()
    if existing:
        return existing
    payload = {
        'event': 'payment.paid',
        'external_order_id': h5.external_order_id,
        'merchant_order_id': h5.merchant_order_id,
        'status': 'paid',
        'amount_cents': h5.amount_cents,
        'currency': h5.currency,
        'items': h5.items(),
        'paid_at': (h5.paid_at or datetime.utcnow()).isoformat(),
    }
    notif = H5Notification(
        branch_id=branch.id,
        h5_session_id=h5.id,
        external_order_id=h5.external_order_id,
        merchant_order_id=h5.merchant_order_id,
        event='payment.paid',
        notify_url=h5.notify_url,
        payload_json=json.dumps(payload, ensure_ascii=False),
        status='pending',
        next_attempt_at=datetime.utcnow(),
    )
    try:
        # 用 SAVEPOINT 隔离唯一冲突：并发入队时仅回滚此插入，绝不回滚外层已暂存的支付状态变更
        with db.session.begin_nested():
            db.session.add(notif)
            db.session.flush()
    except IntegrityError:
        # 并发下另一个请求已入队同一会话的通知
        return H5Notification.query.filter_by(h5_session_id=h5.id).first()
    return notif


def _process_pending_notifications(limit=10):
    """重试发件箱里到期的待发通知。多 worker 安全：行级锁 + skip_locked。"""
    now = datetime.utcnow()
    due = (
        H5Notification.query
        .filter(H5Notification.status == 'pending', H5Notification.next_attempt_at <= now)
        .order_by(H5Notification.next_attempt_at.asc())
        .with_for_update(skip_locked=True)
        .limit(limit)
        .all()
    )
    processed = 0
    for notif in due:
        _attempt_notification(notif)
        processed += 1
    if processed:
        db.session.commit()
    return processed


def _dispatch_notifications_safe(limit=5):
    """在请求处理时机会式触发重试，绝不影响主流程。"""
    try:
        _process_pending_notifications(limit=limit)
    except Exception as exc:
        db.session.rollback()
        print(f"H5_NOTIFY_DISPATCH_ERR: {type(exc).__name__}")


def _mark_h5_paid_and_notify(order_record, branch=None):
    """标记关联 H5 会话为已支付，并把支付成功通知入队（带签名、可靠重试），且只入队一次。
    收银台页面即时成功、以及 3DS 异步完成（回跳/webhook 对账）两条路径共用，保证幂等。"""
    if not order_record:
        return
    h5 = H5PaymentSession.query.filter_by(payment_order_id=order_record.id).first()
    if not h5 or h5.status == 'paid':
        return
    h5.status = 'paid'
    h5.paid_at = datetime.utcnow()
    if branch is None:
        branch = Branch.query.get(h5.branch_id)
    # 仅入队（持久化 pending 发件箱记录）。实际投递交由外层事务提交后的 dispatch 触发，
    # 避免在持有支付行锁的事务内发起外部 HTTP（既防长锁，又保证"先持久化后投递"的可靠语义）。
    _enqueue_h5_notification(h5, branch)


def _flatten_payment_callback_payload(payload) -> dict:
    if payload is None:
        return {}
    if hasattr(payload, 'to_dict'):
        payload = payload.to_dict(flat=True)
    if not isinstance(payload, dict):
        return {}
    result = {}

    def merge(source):
        if isinstance(source, dict):
            for key, value in source.items():
                if isinstance(value, (dict, list)):
                    continue
                if value is not None and key not in result:
                    result[key] = value

    merge(payload)
    data = payload.get('data') if isinstance(payload.get('data'), dict) else {}
    merge(data)
    result_node = data.get('result') if isinstance(data.get('result'), dict) else payload.get('result')
    merge(result_node)
    return result


def _payment_callback_order_id(args: dict) -> str:
    return sanitize_text(
        args.get('merchant_order_id')
        or args.get('merchant_order')
        or args.get('source_order_no')
        or args.get('order_id')
        or args.get('order')
        or args.get('merchantOrderId')
        or '',
        64,
    )


def reconcile_payment_callback(payload, source='callback') -> PaymentOrder | None:
    """Idempotently reconcile browser returns and server-to-server webhooks."""
    args = _flatten_payment_callback_payload(payload)
    merchant_order_id = sanitize_text(
        _payment_callback_order_id(args),
        64,
    )
    if not merchant_order_id:
        return None
    order_record = PaymentOrder.query.filter_by(merchant_order_id=merchant_order_id).first()
    if not order_record:
        return None

    raw_status = sanitize_text(args.get('status') or args.get('payment_status') or '', 50).upper()
    raw_code = sanitize_text(args.get('result_code') or args.get('code') or args.get('resultCode') or raw_status or '', 50).upper()
    message = sanitize_text(args.get('message') or args.get('result_message') or '', 200)
    provider_order_id = sanitize_text(args.get('trade_no') or args.get('provider_order_id') or args.get('payment_id') or '', 128)
    if provider_order_id:
        order_record.provider_order_id = provider_order_id

    if raw_status in ('SUCCESS', 'SUCCEEDED', 'PAID', '3') or raw_code in ('SUCCESS', 'SUCCEEDED', 'PAID', '3'):
        order_record.status = 'SUCCEEDED'
        order_record.result_code = raw_code or raw_status or 'SUCCEEDED'
        order_record.result_message = message or 'Payment successful'
        _mark_checkout_paid_for_order(order_record)
        _mark_h5_paid_and_notify(order_record)
    elif raw_status in ('FAILED', 'FAILURE', 'DECLINED', 'CANCELLED', '-1', '0') or raw_code in ('FAILED', 'FAILURE', 'DECLINED', 'CANCELLED', '-1', '0'):
        order_record.status = 'FAILED'
        order_record.result_code = raw_code or raw_status or 'FAILED'
        order_record.result_message = message or 'Payment failed'
        order_record.error_details = message or order_record.error_details
    elif raw_status or raw_code:
        order_record.status = raw_code or raw_status or order_record.status
        order_record.result_code = raw_code or order_record.result_code
        if message:
            order_record.result_message = message

    try:
        existing = json.loads(order_record.gateway_response_raw or '{}')
        if not isinstance(existing, dict):
            existing = {}
    except ValueError:
        existing = {}
    existing[source] = {k: sanitize_text(v, 300) for k, v in args.items()}
    order_record.gateway_response_raw = json.dumps(existing, ensure_ascii=False)
    db.session.commit()
    # 提交后再投递通知：此时未持有支付行锁，且发件箱记录已持久化（先持久化后投递）
    _dispatch_notifications_safe(limit=5)
    return order_record


def update_order_from_payment_return(args) -> PaymentOrder | None:
    """Best-effort browser return reconciliation for 3DS flows."""
    return reconcile_payment_callback(args, source='browser_return')


def _checkout_session_response(session: CheckoutSession, branch) -> dict:
    cart_summary = _cart_summary_with_fee(_refresh_summary_for_branch_rules(branch, session.cart_summary()), branch)
    branch_name = _branch_checkout_name(branch)
    return {
        'session_id': session.token,
        'status': session.status,
        'branch': branch.slug,
        'branch_name': branch_name,
        'checkout_layout': branch.checkout_layout or 'single',
        'shipping': {
            'label': cart_summary.get('shipping_label') or branch.shipping_label or 'Standard Shipping',
            'amount_cents': int(cart_summary.get('shipping_cents') or 0),
            'rules': cart_summary.get('shipping_rules') or [],
            'note': clean_plain_text(getattr(branch, 'shipping_note', '') or 'Tracked delivery after payment confirmation', 180),
            'free_hint': clean_plain_text(getattr(branch, 'free_shipping_hint', '') or 'Add {amount} more for free shipping', 180),
        },
        'branding': {
            'logo': branch.branch_logo_url or branch.shoplazza_store_logo or '',
            'store_name': branch_name,
        },
        'checkout_trust': {
            'countdown_minutes': 10,
            'payment_methods': ['visa', 'mastercard', 'jcb', 'amex', 'diners', 'discover', 'unionpay', 'mir', '3ds'],
            'security_points': ['SSL secured', '3DS ready', 'Private data'],
            'policy_points': [
                'Secure encrypted payment',
                'Support is available if your order needs help',
                'Returns and exchanges follow the store policy',
            ],
        },
        'exit_offer': _exit_offer_config(branch),
        'marketing_pixels': _marketing_pixel_config(branch),
        'cart': cart_summary,
        'customer': session.customer_snapshot(),
        'shoplazza_pending_order_id': session.shoplazza_pending_order_id or '',
        'return_url': session.return_url or '',
        'expires_at': session.expires_at.isoformat() if session.expires_at else None,
    }


def _checkout_customer_snapshot(data: dict) -> dict:
    customer = data.get('customer') if isinstance(data.get('customer'), dict) else {}
    address = data.get('shipping_address') if isinstance(data.get('shipping_address'), dict) else {}
    full_name = sanitize_text(str(customer.get('full_name') or customer.get('name') or data.get('name') or ''), 120)
    names = full_name.split()
    first_name = sanitize_text(str(customer.get('first_name') or (names[0] if names else '')), 50)
    last_name = sanitize_text(str(customer.get('last_name') or (' '.join(names[1:]) if len(names) > 1 else '')), 50)
    email = sanitize_text(str(customer.get('email') or data.get('email') or ''), 100)
    phone = sanitize_text(str(customer.get('phone') or data.get('phone') or ''), 20)
    country = sanitize_text(str(address.get('country') or data.get('country') or 'US'), 10) or 'US'
    snapshot = {
        'customer': {
            'first_name': first_name,
            'last_name': last_name,
            'full_name': full_name,
            'email': email,
            'phone': phone,
        },
        'shipping_address': {
            'address1': sanitize_text(str(address.get('address1') or address.get('address') or data.get('address') or ''), 100),
            'city': sanitize_text(str(address.get('city') or data.get('city') or ''), 100),
            'state': sanitize_text(str(address.get('state') or address.get('province') or data.get('province') or ''), 100),
            'country': country,
            'zip_code': sanitize_text(str(address.get('zip_code') or address.get('zip') or data.get('zip') or ''), 30),
        },
    }
    return snapshot


def _checkout_snapshot_ready_for_pending(snapshot: dict) -> bool:
    customer = snapshot.get('customer') or {}
    address = snapshot.get('shipping_address') or {}
    return bool(
        customer.get('email')
        and customer.get('full_name')
        and address.get('address1')
        and address.get('city')
        and address.get('zip_code')
    )


def _payment_order_from_checkout_snapshot(session: CheckoutSession, snapshot: dict) -> dict:
    customer = snapshot.get('customer') or {}
    address = snapshot.get('shipping_address') or {}
    holder = {
        'first_name': customer.get('first_name') or '',
        'last_name': customer.get('last_name') or '',
        'full_name': customer.get('full_name') or '',
    }
    return {
        'merchant_order_id': f'CHK-{session.token[:18]}',
        'shipping': {
            'email': customer.get('email') or '',
            'phone': customer.get('phone') or '',
            'shipping_name': holder,
            'shipping_address': address,
        },
        'payment_method': {
            'payment_data': {
                'card_holder_name': holder,
                'billing_address': address,
                'country': address.get('country') or 'US',
            },
        },
    }


def _safe_gateway_response(raw) -> dict:
    """Keep gateway diagnostics while stripping card/CVV-like fields."""
    blocked = {'card_number', 'cardnumber', 'cvv', 'cvc', 'security_code', 'securitycode'}

    def scrub(value):
        if isinstance(value, dict):
            return {
                str(k): scrub(v)
                for k, v in value.items()
                if str(k).lower() not in blocked
            }
        if isinstance(value, list):
            return [scrub(v) for v in value[:50]]
        if isinstance(value, str):
            return sanitize_text(value, 1000)
        if isinstance(value, (int, float, bool)) or value is None:
            return value
        return sanitize_text(str(value), 1000)

    cleaned = scrub(raw if isinstance(raw, dict) else {'raw': raw})
    return cleaned if isinstance(cleaned, dict) else {'raw': cleaned}


def _normalize_cart_session_items(items) -> list[dict]:
    normalized = {}
    if not isinstance(items, list):
        return []
    def cents_value(*keys, source=None):
        source = source or {}
        for key in keys:
            value = source.get(key)
            if value is None or value == '':
                continue
            try:
                raw_value = str(value).replace(',', '').strip()
                number = float(raw_value)
                cents = int(round(number * 100)) if '.' in raw_value else int(round(number))
                if cents > 0:
                    return min(1000000000, cents)
            except (TypeError, ValueError):
                continue
        return 0
    for raw in items[:80]:
        if not isinstance(raw, dict):
            continue
        handle = str(raw.get('product_handle') or raw.get('handle') or '').strip().strip('/')
        product_id = str(raw.get('product_id') or raw.get('productId') or '').strip()
        variant_id = str(raw.get('variant_id') or raw.get('variantId') or '').strip()
        try:
            qty = min(100000, int(raw.get('qty') or raw.get('quantity') or 1))
        except (TypeError, ValueError):
            qty = 1
        if qty <= 0:
            continue
        if not variant_id:
            continue
        if not (product_id or handle):
            continue
        key = f'v:{variant_id}' if variant_id else f'h:{handle}' if handle else f'p:{product_id}'
        if handle and variant_id and key not in normalized:
            fallback_key = f'h:{handle}'
            normalized.pop(fallback_key, None)
        item = normalized.get(key)
        if item:
            item['qty'] = min(100000, qty)
            if handle:
                item['product_handle'] = handle
            if product_id:
                item['product_id'] = product_id
            currency = sanitize_text(str(raw.get('currency') or raw.get('currency_code') or ''), 3).upper()
            if re.match(r'^[A-Z]{3}$', currency):
                item['currency'] = currency
            money_aliases = {
                'price_cents': ('price_cents', 'priceCents', 'price', 'amount'),
                'line_cents': ('line_cents', 'lineCents', 'final_line_price', 'finalLinePrice', 'discounted_line_price', 'discountedLinePrice'),
                'original_line_cents': ('original_line_cents', 'originalLineCents', 'original_line_price', 'originalLinePrice', 'line_price', 'linePrice'),
                'discount_cents': ('discount_cents', 'discountCents', 'total_discount', 'totalDiscount'),
                'discounted_price_cents': ('discounted_price_cents', 'discountedPriceCents', 'discounted_price', 'discountedPrice', 'final_price', 'finalPrice'),
            }
            for key, aliases in money_aliases.items():
                value = cents_value(*aliases, source=raw)
                if value:
                    item[key] = value
        else:
            price_cents = cents_value('price_cents', 'priceCents', 'price', 'amount', source=raw)
            line_cents = cents_value('line_cents', 'lineCents', 'final_line_price', 'finalLinePrice', 'discounted_line_price', 'discountedLinePrice', source=raw)
            original_line_cents = cents_value('original_line_cents', 'originalLineCents', 'original_line_price', 'originalLinePrice', 'line_price', 'linePrice', source=raw)
            discount_cents = cents_value('discount_cents', 'discountCents', 'total_discount', 'totalDiscount', source=raw)
            discounted_price_cents = cents_value('discounted_price_cents', 'discountedPriceCents', 'discounted_price', 'discountedPrice', 'final_price', 'finalPrice', source=raw)
            normalized[key] = {
                'product_id': product_id,
                'product_handle': handle,
                'variant_id': variant_id,
                'qty': qty,
                'name': sanitize_text(str(raw.get('name') or raw.get('title') or ''), 200),
                'variant': sanitize_text(str(raw.get('variant') or ''), 200),
                'image': sanitize_text(str(raw.get('image') or raw.get('image_url') or ''), 500),
            }
            currency = sanitize_text(str(raw.get('currency') or raw.get('currency_code') or ''), 3).upper()
            if re.match(r'^[A-Z]{3}$', currency):
                normalized[key]['currency'] = currency
            if price_cents:
                normalized[key]['price_cents'] = price_cents
            if line_cents:
                normalized[key]['line_cents'] = line_cents
            if original_line_cents:
                normalized[key]['original_line_cents'] = original_line_cents
            if discount_cents:
                normalized[key]['discount_cents'] = discount_cents
            if discounted_price_cents:
                normalized[key]['discounted_price_cents'] = discounted_price_cents
    return list(normalized.values())


def _public_base_url() -> str:
    proto = request.headers.get('X-Forwarded-Proto') or request.scheme or 'http'
    host = request.headers.get('X-Forwarded-Host') or request.host
    if host.endswith('.trycloudflare.com'):
        proto = 'https'
    return f'{proto}://{host}'.rstrip('/')


@app.route('/api/v1/checkout/session', methods=['POST'])
def create_checkout_session():
    """成熟版结账入口：前台传购物意图，服务端验证店匠价格并创建短 session。"""
    from branches import get_branch_by_slug
    from shoplazza_client import fetch_cart_summary

    data = request.get_json(silent=True) or {}
    slug = (data.get('branch') or data.get('slug') or '').strip().lower()
    b = get_branch_by_slug(slug) if slug else None
    if not b or not b.active or b.branch_type != 'shoplazza':
        return jsonify({'error': 'Branch not found'}), 404

    cart_token = (data.get('cart_session_id') or data.get('cart_session') or '').strip()
    cart = None
    claimed_cart = None
    if cart_token:
        cart = ShoplazzaCartSession.query.filter_by(token=cart_token).first()
        if cart and cart.branch_id == b.id and cart.status == 'checked_out' and cart.checkout_session_id:
            existing_session = db.session.get(CheckoutSession, cart.checkout_session_id)
            if existing_session and existing_session.branch_id == b.id:
                if existing_session.status == 'open' and existing_session.expires_at and existing_session.expires_at < datetime.utcnow():
                    existing_session.status = 'expired'
                    db.session.commit()
                if existing_session.status == 'open':
                    payload = _checkout_session_response(existing_session, b)
                    payload['checkout_url'] = _public_base_url() + f'/b/{b.slug}/?session={existing_session.token}'
                    payload['session_id'] = existing_session.token
                    payload['reused'] = True
                    return jsonify(payload)
                if existing_session.status == 'expired':
                    cart.status = 'active'
                    cart.checkout_session_id = None
                    cart.updated_at = datetime.utcnow()
                    db.session.commit()
        if cart and cart.branch_id == b.id and cart.status == 'checking_out':
            updated_at = cart.updated_at or cart.created_at
            if updated_at and updated_at < datetime.utcnow() - timedelta(minutes=10):
                cart.status = 'active'
                cart.updated_at = datetime.utcnow()
                db.session.commit()
            else:
                # Idempotent double-click/retry handling: another request may be
                # building the checkout session. Wait briefly and return it.
                for _ in range(20):
                    db.session.rollback()
                    time.sleep(0.1)
                    latest = ShoplazzaCartSession.query.filter_by(token=cart_token).first()
                    if not latest or latest.branch_id != b.id:
                        break
                    if latest.status == 'checked_out' and latest.checkout_session_id:
                        existing_session = db.session.get(CheckoutSession, latest.checkout_session_id)
                        if existing_session and existing_session.branch_id == b.id:
                            if existing_session.status == 'open' and existing_session.expires_at and existing_session.expires_at < datetime.utcnow():
                                existing_session.status = 'expired'
                                db.session.commit()
                            if existing_session.status == 'open':
                                payload = _checkout_session_response(existing_session, b)
                                payload['checkout_url'] = _public_base_url() + f'/b/{b.slug}/?session={existing_session.token}'
                                payload['session_id'] = existing_session.token
                                payload['reused'] = True
                                return jsonify(payload)
                    if latest.status == 'active':
                        cart = latest
                        break
                else:
                    return jsonify({'error': 'Cart is already checking out. Please wait.'}), 409
        if not cart or cart.branch_id != b.id or cart.status != 'active':
            return jsonify({'error': 'Cart session not found'}), 404
        if cart.expires_at and cart.expires_at < datetime.utcnow():
            cart.status = 'expired'
            db.session.commit()
            return jsonify({'error': 'Cart session expired'}), 410

    items = cart.items() if cart else (data.get('items') or [])
    cart_snapshot = cart.cart_snapshot() if cart else _safe_cart_snapshot(data.get('cart_snapshot') or {})
    if not isinstance(items, list) or not items:
        return jsonify({'error': 'No cart items provided'}), 400
    if not all(isinstance(item, dict) and str(item.get('variant_id') or item.get('variantId') or '').strip() for item in items):
        return jsonify({'error': 'Official cart data required. Please refresh the store page and try checkout again.'}), 400
    if cart:
        claimed = ShoplazzaCartSession.query.filter_by(
            id=cart.id,
            status='active',
            checkout_session_id=None,
        ).update({
            'status': 'checking_out',
            'updated_at': datetime.utcnow(),
        }, synchronize_session=False)
        if claimed != 1:
            db.session.rollback()
            return jsonify({'error': 'Cart is already checking out. Please wait.'}), 409
        db.session.commit()
        claimed_cart = ShoplazzaCartSession.query.filter_by(id=cart.id).first()
    try:
        cart_summary = fetch_cart_summary(b, items, cart_snapshot)
    except ValueError as e:
        if claimed_cart:
            claimed_cart.status = 'active'
            claimed_cart.updated_at = datetime.utcnow()
            db.session.commit()
        return jsonify({'error': str(e)}), 400

    token = secrets.token_urlsafe(24)
    while CheckoutSession.query.filter_by(token=token).first():
        token = secrets.token_urlsafe(24)
    session_record = CheckoutSession(
        token=token,
        branch_id=b.id,
        source=(data.get('source') or 'shoplazza').strip()[:50] or 'shoplazza',
        status='open',
        raw_items_json=json.dumps(items[:50], ensure_ascii=False),
        cart_summary_json=json.dumps(cart_summary, ensure_ascii=False),
        return_url=(data.get('return_url') or '').strip()[:2000],
        expires_at=datetime.utcnow() + timedelta(minutes=45),
    )
    db.session.add(session_record)
    if claimed_cart:
        db.session.flush()
        claimed_cart.checkout_session_id = session_record.id
        claimed_cart.status = 'checked_out'
        claimed_cart.updated_at = datetime.utcnow()
    db.session.commit()
    payload = _checkout_session_response(session_record, b)
    payload['checkout_url'] = _public_base_url() + f'/b/{b.slug}/?session={token}'
    return jsonify(payload)


@app.route('/api/v1/checkout/discount', methods=['POST'])
def apply_checkout_discount():
    """Apply a backend-verified checkout discount code to an open checkout session."""
    from branches import get_branch_by_id
    from shoplazza_client import apply_discount_code

    data = request.get_json(silent=True) or {}
    token = (data.get('session_id') or data.get('checkout_session_id') or '').strip()
    code = (data.get('code') or data.get('discount_code') or '').strip()
    if not token:
        return jsonify({'error': 'Checkout session is required to apply a discount code'}), 400
    session_row = CheckoutSession.query.filter_by(token=token).first()
    if not session_row:
        return jsonify({'error': 'Checkout session not found'}), 404
    if session_row.status != 'open':
        return jsonify({'error': f'Checkout session is {session_row.status}'}), 400
    if session_row.expires_at and session_row.expires_at < datetime.utcnow():
        session_row.status = 'expired'
        db.session.commit()
        return jsonify({'error': 'Checkout session expired'}), 400
    branch = get_branch_by_id(session_row.branch_id)
    if not branch or not branch.active:
        return jsonify({'error': 'Branch not found'}), 404
    try:
        base_summary = _refresh_summary_for_branch_rules(branch, session_row.cart_summary())
        if not base_summary.get('items'):
            return jsonify({'error': 'Checkout session has no cart items'}), 400
        discounted = apply_discount_code(branch, base_summary, code)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    session_row.cart_summary_json = json.dumps(discounted, ensure_ascii=False)
    db.session.commit()
    return jsonify(_checkout_session_response(session_row, branch))


@app.route('/api/v1/checkout/session/<token>/customer', methods=['POST'])
def save_checkout_customer(token):
    """Save checkout contact/address and create one Shoplazza pending order when ready."""
    from branches import get_branch_by_id
    from shoplazza_client import create_pending_order

    session_row = CheckoutSession.query.filter_by(token=(token or '').strip()).first()
    if not session_row:
        return jsonify({'error': 'Checkout session not found'}), 404
    if session_row.status != 'open':
        return jsonify({'error': f'Checkout session is {session_row.status}'}), 400
    if session_row.expires_at and session_row.expires_at < datetime.utcnow():
        session_row.status = 'expired'
        db.session.commit()
        return jsonify({'error': 'Checkout session expired'}), 400
    branch = get_branch_by_id(session_row.branch_id)
    if not branch or not branch.active or branch.branch_type != 'shoplazza':
        return jsonify({'error': 'Branch not found'}), 404

    data = request.get_json(silent=True) or {}
    snapshot = _checkout_customer_snapshot(data)
    session_row.customer_snapshot_json = json.dumps(snapshot, ensure_ascii=False)
    pending_ready = _checkout_snapshot_ready_for_pending(snapshot)
    if not pending_ready:
        db.session.commit()
        return jsonify({
            'ok': True,
            'pending_ready': False,
            'shoplazza_pending_order_id': session_row.shoplazza_pending_order_id or '',
        })

    if not session_row.shoplazza_pending_order_id:
        try:
            cart_summary = _cart_summary_with_fee(_refresh_summary_for_branch_rules(branch, session_row.cart_summary()), branch)
            spz_pending = create_pending_order(
                branch,
                cart_summary,
                _payment_order_from_checkout_snapshot(session_row, snapshot),
                f'CHK-{session_row.token[:18]}',
            )
            session_row.shoplazza_pending_order_id = spz_pending.get('order_id') or ''
            session_row.shoplazza_pending_created_at = datetime.utcnow()
        except Exception as exc:
            db.session.commit()
            return jsonify({
                'ok': False,
                'pending_ready': True,
                'error': f'Shoplazza pending order failed: {type(exc).__name__}',
            }), 202
    db.session.commit()
    return jsonify({
        'ok': True,
        'pending_ready': True,
        'shoplazza_pending_order_id': session_row.shoplazza_pending_order_id or '',
    })


@app.route('/api/v1/shoplazza/cart-session', methods=['POST'])
def upsert_shoplazza_cart_session():
    """成熟版购物车：从加购/数量变化开始，同步维护我们自己的服务端 cart session。"""
    from branches import get_branch_by_slug
    from shoplazza_client import normalize_cart_snapshot

    data = request.get_json(silent=True) or {}
    slug = (data.get('branch') or data.get('slug') or '').strip().lower()
    b = get_branch_by_slug(slug) if slug else None
    if not b or not b.active or b.branch_type != 'shoplazza':
        return jsonify({'error': 'Branch not found'}), 404

    mode = (data.get('mode') or 'replace').strip().lower()
    incoming = _normalize_cart_session_items(data.get('items') or [])
    cart_snapshot = normalize_cart_snapshot(data.get('cart_snapshot') or {})
    if not incoming and mode != 'replace':
        return jsonify({'error': 'Official cart items with variant_id are required'}), 400

    token = (data.get('cart_session_id') or data.get('cart_token') or '').strip()
    cart = ShoplazzaCartSession.query.filter_by(token=token).first() if token else None
    if cart and (cart.branch_id != b.id or cart.status != 'active'):
        cart = None
    if cart and cart.expires_at and cart.expires_at < datetime.utcnow():
        cart.status = 'expired'
        db.session.commit()
        cart = None
    if not cart and not incoming:
        return jsonify({
            'cart_session_id': '',
            'status': 'empty',
            'items': [],
            'count': 0,
            'checkout_start_url': '',
        })
    if not cart:
        token = secrets.token_urlsafe(24)
        while ShoplazzaCartSession.query.filter_by(token=token).first():
            token = secrets.token_urlsafe(24)
        cart = ShoplazzaCartSession(
            token=token,
            branch_id=b.id,
            status='active',
            source=(data.get('source') or 'storefront').strip()[:50] or 'storefront',
            return_url=(data.get('return_url') or '').strip()[:2000],
            expires_at=datetime.utcnow() + timedelta(days=7),
            items_json='[]',
        )
        db.session.add(cart)

    if mode == 'merge':
        existing = cart.items()
        incoming = _normalize_cart_session_items(existing + incoming)
    cart.items_json = json.dumps(incoming, ensure_ascii=False)
    cart.cart_snapshot_json = json.dumps(cart_snapshot, ensure_ascii=False) if cart_snapshot else None
    cart.return_url = (data.get('return_url') or cart.return_url or '').strip()[:2000]
    cart.updated_at = datetime.utcnow()
    cart.expires_at = datetime.utcnow() + timedelta(days=7)
    db.session.commit()
    return jsonify({
        'cart_session_id': cart.token,
        'status': cart.status,
        'items': incoming,
        'cart_snapshot': cart_snapshot,
        'count': sum(int(i.get('qty') or 1) for i in incoming),
        'checkout_start_url': _public_base_url() + f'/b/{b.slug}/checkout-start?cart_session={cart.token}',
    })


@app.route('/api/v1/shoplazza/cart-session/<token>', methods=['GET'])
def get_shoplazza_cart_session(token):
    from branches import get_branch_by_id

    cart = ShoplazzaCartSession.query.filter_by(token=(token or '').strip()).first()
    if not cart:
        return jsonify({'error': 'Cart session not found'}), 404
    if cart.status != 'active' or (cart.expires_at and cart.expires_at < datetime.utcnow()):
        if cart.status == 'active':
            cart.status = 'expired'
            db.session.commit()
        return jsonify({'error': f'Cart session is {cart.status}'}), 410
    branch = get_branch_by_id(cart.branch_id)
    checkout_start_url = ''
    if branch:
        checkout_start_url = _public_base_url() + f'/b/{branch.slug}/checkout-start?cart_session={cart.token}'
    return jsonify({
        'cart_session_id': cart.token,
        'items': cart.items(),
        'cart_snapshot': cart.cart_snapshot(),
        'count': sum(int(i.get('qty') or 1) for i in cart.items()),
        'checkout_start_url': checkout_start_url,
        'expires_at': cart.expires_at.isoformat() if cart.expires_at else None,
    })


@app.route('/api/v1/checkout/session/<token>', methods=['GET'])
def get_checkout_session(token):
    """结账页读取服务端 session；过期或已支付则不允许继续支付。"""
    from branches import get_branch_by_id

    session_record = CheckoutSession.query.filter_by(token=(token or '').strip()).first()
    if not session_record:
        return jsonify({'error': 'Checkout session not found'}), 404
    b = get_branch_by_id(session_record.branch_id)
    if not b or not b.active:
        return jsonify({'error': 'Branch not found'}), 404
    if session_record.status == 'open' and session_record.expires_at and session_record.expires_at < datetime.utcnow():
        session_record.status = 'expired'
        db.session.commit()
    if session_record.status != 'open':
        return jsonify({'error': f'Checkout session is {session_record.status}'}), 410
    return jsonify(_checkout_session_response(session_record, b))


def _h5_amount_cents(value, *, allow_zero=False) -> int:
    if isinstance(value, bool):
        raise ValueError('amount must be integer cents or decimal amount')
    if isinstance(value, int):
        cents = value
    else:
        raw = str(value or '').strip()
        if not re.match(r'^\d+(\.\d{1,2})?$', raw):
            raise ValueError('amount must be integer cents or decimal amount')
        cents = int(round(float(raw) * 100)) if '.' in raw else int(raw)
    if (cents < 0 or (cents == 0 and not allow_zero)) or cents > 100000000:
        raise ValueError('amount is out of range')
    return cents


def _h5_clean_item_text(value, max_len=180) -> str:
    return clean_plain_text(str(value or ''), max_len)


def _h5_item_cents(item: dict, *keys, required=False) -> int | None:
    for key in keys:
        if key in item and item.get(key) not in (None, ''):
            return _h5_amount_cents(item.get(key), allow_zero=True)
    if required:
        raise ValueError(f'missing item amount field: {keys[0]}')
    return None


def _normalize_h5_items(raw_items, expected_amount_cents: int) -> list[dict]:
    """Validate authoritative H5/App product lines and ensure their total matches amount."""
    if not isinstance(raw_items, list) or not raw_items:
        raise ValueError('items must be a non-empty array')
    if len(raw_items) > 100:
        raise ValueError('items cannot exceed 100 lines')

    normalized = []
    total_cents = 0
    for idx, item in enumerate(raw_items, start=1):
        if not isinstance(item, dict):
            raise ValueError(f'items[{idx}] must be an object')
        title = _h5_clean_item_text(item.get('title') or item.get('name') or item.get('product_title'), 180)
        if not title:
            raise ValueError(f'items[{idx}].title is required')
        try:
            quantity = int(item.get('quantity') or item.get('qty') or 1)
        except (TypeError, ValueError):
            raise ValueError(f'items[{idx}].quantity must be integer')
        if quantity <= 0 or quantity > 999:
            raise ValueError(f'items[{idx}].quantity is out of range')

        unit_cents = _h5_item_cents(item, 'unit_amount_cents', 'price_cents', 'unit_price_cents', 'price', required=False)
        line_cents = _h5_item_cents(item, 'line_amount_cents', 'line_cents', 'total_cents', 'line_total', required=False)
        if line_cents is None:
            if unit_cents is None:
                raise ValueError(f'items[{idx}] requires unit_amount_cents or line_amount_cents')
            line_cents = unit_cents * quantity
        if unit_cents is None:
            unit_cents = int(round(line_cents / quantity))

        original_unit_cents = _h5_item_cents(item, 'original_unit_amount_cents', 'original_price_cents', 'compare_at_price_cents', required=False)
        original_line_cents = _h5_item_cents(item, 'original_line_amount_cents', 'original_line_cents', 'compare_at_line_cents', required=False)
        if original_line_cents is None and original_unit_cents is not None:
            original_line_cents = original_unit_cents * quantity
        if original_unit_cents is None and original_line_cents is not None:
            original_unit_cents = int(round(original_line_cents / quantity))
        if original_line_cents is not None and original_line_cents < line_cents:
            raise ValueError(f'items[{idx}].original_line_amount_cents cannot be below line_amount_cents')

        image_url = _h5_clean_item_text(item.get('image_url') or item.get('image'), 500)
        if image_url and not re.match(r'^https?://', image_url, flags=re.IGNORECASE):
            raise ValueError(f'items[{idx}].image_url must be http or https URL')

        total_cents += line_cents
        normalized.append({
            'title': title,
            'quantity': quantity,
            'unit_amount_cents': unit_cents,
            'line_amount_cents': line_cents,
            'original_unit_amount_cents': original_unit_cents,
            'original_line_amount_cents': original_line_cents,
            'sku': _h5_clean_item_text(item.get('sku'), 100),
            'product_id': _h5_clean_item_text(item.get('product_id'), 100),
            'variant_id': _h5_clean_item_text(item.get('variant_id'), 100),
            'image_url': image_url,
        })

    if total_cents != expected_amount_cents:
        raise ValueError('items total must equal amount_cents')
    return normalized


def _verify_h5_api_request(raw_body: bytes):
    from branches import get_h5_app_secret

    app_id = (request.headers.get('X-App-Id') or '').strip()
    timestamp = (request.headers.get('X-Timestamp') or '').strip()
    nonce = (request.headers.get('X-Nonce') or '').strip()
    signature = (request.headers.get('X-Signature') or '').strip().lower()
    if not app_id or not timestamp or not nonce or not signature:
        return None, jsonify({'error': 'Missing H5 API authentication headers'}), 401
    try:
        ts = int(timestamp)
    except ValueError:
        return None, jsonify({'error': 'Invalid X-Timestamp'}), 401
    if abs(int(time.time()) - ts) > 300:
        return None, jsonify({'error': 'X-Timestamp expired'}), 401
    branch = Branch.query.filter_by(h5_app_id=app_id, branch_type='h5_app', active=True).first()
    if not branch:
        return None, jsonify({'error': 'Invalid app_id'}), 401
    secret = get_h5_app_secret(branch)
    if not secret:
        return None, jsonify({'error': 'H5 API secret is not configured'}), 401
    payload = timestamp.encode('utf-8') + b'.' + nonce.encode('utf-8') + b'.' + raw_body
    expected = hmac.new(secret.encode('utf-8'), payload, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return None, jsonify({'error': 'Invalid signature'}), 401
    rl_resp, rl_code = _enforce_h5_rate_and_replay(app_id, nonce)
    if rl_resp is not None:
        return None, rl_resp, rl_code
    return branch, None, None


# 每个 app_id 每分钟最大请求数（可用环境变量覆盖）
_H5_RATE_LIMIT_PER_MIN = int(os.environ.get('H5_API_RATE_LIMIT_PER_MIN', '120') or '120')


def _enforce_h5_rate_and_replay(app_id, nonce):
    """对已通过签名校验的请求做：① 限流（按 app_id 60s 窗口计数）② 防重放（nonce 去重）。
    基础设施异常时 fail-open（放行），避免误伤正常流量。返回 (响应, 状态码) 或 (None, None)。"""
    now = datetime.utcnow()
    window_start = now - timedelta(seconds=60)
    try:
        recent = H5ApiNonce.query.filter(
            H5ApiNonce.app_id == app_id,
            H5ApiNonce.created_at >= window_start,
        ).count()
        if recent >= _H5_RATE_LIMIT_PER_MIN:
            return jsonify({'error': 'rate limit exceeded, slow down'}), 429
        db.session.add(H5ApiNonce(app_id=app_id, nonce=nonce, created_at=now))
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify({'error': 'duplicate request (nonce already used)'}), 409
    except Exception as exc:
        db.session.rollback()
        print(f"H5_RATE_REPLAY_ERR: {type(exc).__name__}")
        return None, None
    # 机会式清理：偶尔删掉 15 分钟前的旧 nonce，控制表大小
    if random.random() < 0.02:
        try:
            H5ApiNonce.query.filter(H5ApiNonce.created_at < now - timedelta(minutes=15)).delete(synchronize_session=False)
            db.session.commit()
        except Exception:
            db.session.rollback()
    return None, None


def _h5_signed_json_request(branch, payload: dict) -> tuple[bytes, dict]:
    from branches import get_h5_app_secret

    raw_body = json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    timestamp = str(int(time.time()))
    nonce = secrets.token_urlsafe(12)
    secret = get_h5_app_secret(branch)
    signature_payload = timestamp.encode('utf-8') + b'.' + nonce.encode('utf-8') + b'.' + raw_body
    signature = hmac.new(secret.encode('utf-8'), signature_payload, hashlib.sha256).hexdigest()
    return raw_body, {
        'Content-Type': 'application/json',
        'X-App-Id': branch.h5_app_id or '',
        'X-Timestamp': timestamp,
        'X-Nonce': nonce,
        'X-Signature': signature,
    }


def _new_h5_merchant_order_id() -> str:
    merchant_order_id = 'H5-' + secrets.token_urlsafe(18).replace('-', '').replace('_', '')[:28]
    while PaymentOrder.query.filter_by(merchant_order_id=merchant_order_id).first() or H5PaymentSession.query.filter_by(merchant_order_id=merchant_order_id).first():
        merchant_order_id = 'H5-' + secrets.token_urlsafe(18).replace('-', '').replace('_', '')[:28]
    return merchant_order_id


def _h5_session_payload(row: H5PaymentSession, branch) -> dict:
    pay_url = (
        f"{_public_base_url()}/b/{branch.slug}/"
        f"?amount={row.amount_cents / 100:.2f}&currency={row.currency}"
        f"&order={quote(row.external_order_id, safe='')}&h5_session={quote(row.token, safe='')}"
    )
    if row.return_url:
        pay_url += '&return_url=' + quote(row.return_url, safe='')
    return {
        'session_id': row.token,
        'external_order_id': row.external_order_id,
        'merchant_order_id': row.merchant_order_id,
        'status': row.status,
        'amount_cents': row.amount_cents,
        'currency': row.currency,
        'items': row.items(),
        'pay_url': pay_url,
        'expires_at': row.expires_at.isoformat() if row.expires_at else None,
    }


@app.route('/api/v1/h5/payment-sessions', methods=['POST'])
def h5_create_payment_session():
    raw_body = request.get_data() or b'{}'
    if len(raw_body) > 128 * 1024:
        return jsonify({'error': 'request body too large'}), 413
    branch, error_resp, status_code = _verify_h5_api_request(raw_body)
    if error_resp:
        return error_resp, status_code
    data = request.get_json(silent=True) or {}
    try:
        external_order_id = sanitize_text(str(data.get('external_order_id') or ''), 128)
        if not re.match(r'^[A-Za-z0-9._\-]{1,128}$', external_order_id):
            raise ValueError('external_order_id must be 1-128 chars: letters, numbers, dot, underscore or hyphen')
        currency = sanitize_text(str(data.get('currency') or 'USD'), 3).upper()
        if not re.match(r'^[A-Z]{3}$', currency):
            raise ValueError('currency must be ISO 4217 code')
        amount_cents = _h5_amount_cents(data.get('amount_cents') if data.get('amount_cents') is not None else data.get('amount'))
        items = _normalize_h5_items(data.get('items'), amount_cents)
        notify_url = sanitize_text(str(data.get('notify_url') or branch.h5_notify_url or ''), 500)
        return_url = sanitize_text(str(data.get('return_url') or branch.h5_return_url or ''), 500)
        for label, url in (('notify_url', notify_url), ('return_url', return_url)):
            if url and not re.match(r'^https?://', url, flags=re.IGNORECASE):
                raise ValueError(f'{label} must be http or https URL')
        customer = data.get('customer') or {}
        metadata = data.get('metadata') or {}
        if not isinstance(customer, dict):
            raise ValueError('customer must be an object')
        if not isinstance(metadata, dict):
            raise ValueError('metadata must be an object')
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400

    existing = H5PaymentSession.query.filter_by(branch_id=branch.id, external_order_id=external_order_id).first()
    if existing:
        existing_items_json = json.dumps(existing.items(), ensure_ascii=False, sort_keys=True)
        incoming_items_json = json.dumps(items, ensure_ascii=False, sort_keys=True)
        if existing.amount_cents != amount_cents or existing.currency != currency or existing_items_json != incoming_items_json:
            return jsonify({'error': 'external_order_id already exists with different amount, currency or items'}), 409
        return jsonify(_h5_session_payload(existing, branch))

    token = secrets.token_urlsafe(24)
    while H5PaymentSession.query.filter_by(token=token).first():
        token = secrets.token_urlsafe(24)
    row = H5PaymentSession(
        token=token,
        branch_id=branch.id,
        external_order_id=external_order_id,
        merchant_order_id=_new_h5_merchant_order_id(),
        status='open',
        amount_cents=amount_cents,
        currency=currency,
        items_json=json.dumps(items, ensure_ascii=False),
        notify_url=notify_url or None,
        return_url=return_url or None,
        customer_json=json.dumps(customer, ensure_ascii=False),
        metadata_json=json.dumps(metadata, ensure_ascii=False),
        expires_at=datetime.utcnow() + timedelta(minutes=45),
    )
    db.session.add(row)
    try:
        db.session.commit()
    except Exception as db_err:
        db.session.rollback()
        if db_err.__class__.__name__ == 'IntegrityError':
            existing = H5PaymentSession.query.filter_by(branch_id=branch.id, external_order_id=external_order_id).first()
            if existing:
                existing_items_json = json.dumps(existing.items(), ensure_ascii=False, sort_keys=True)
                incoming_items_json = json.dumps(items, ensure_ascii=False, sort_keys=True)
                if existing.amount_cents == amount_cents and existing.currency == currency and existing_items_json == incoming_items_json:
                    return jsonify(_h5_session_payload(existing, branch))
                return jsonify({'error': 'external_order_id already exists with different amount, currency or items'}), 409
            return jsonify({'error': 'external_order_id already exists'}), 409
        raise
    return jsonify(_h5_session_payload(row, branch)), 201


@app.route('/api/v1/h5/charge', methods=['POST'])
def h5_direct_charge():
    """H5/App 直连扣款（server-to-server）：对方系统直接通过 API 传卡号扣款，不跳转收银台页面。

    鉴权：与创建会话相同的 HMAC 签名（X-App-Id / X-Timestamp / X-Nonce / X-Signature）。
    安全：CVV 永不入库；卡号仅存后4位+BIN，完整卡号加密存储（与收银台一致）。
    3DS：若网关返回需要验证，响应 data.result.next_action.redirect_url 会带回 3DS 验证地址，
         对方系统需把该 URL 交给终端用户在浏览器/WebView 中完成验证，回跳到 return_url。
    幂等：同一 external_order_id 已有进行中/成功的扣款时返回 409，不重复扣款。
    """
    raw_body = request.get_data() or b'{}'
    if len(raw_body) > 128 * 1024:
        return jsonify({'error': 'request body too large'}), 413
    branch, error_resp, status_code = _verify_h5_api_request(raw_body)
    if error_resp:
        return error_resp, status_code
    data = request.get_json(silent=True) or {}

    try:
        external_order_id = sanitize_text(str(data.get('external_order_id') or ''), 128)
        if not re.match(r'^[A-Za-z0-9._\-]{1,128}$', external_order_id):
            raise ValueError('external_order_id must be 1-128 chars: letters, numbers, dot, underscore or hyphen')
        currency = sanitize_text(str(data.get('currency') or 'USD'), 3).upper()
        if not re.match(r'^[A-Z]{3}$', currency):
            raise ValueError('currency must be ISO 4217 code')
        amount_cents = _h5_amount_cents(data.get('amount_cents') if data.get('amount_cents') is not None else data.get('amount'))
        items = _normalize_h5_items(data.get('items'), amount_cents)
        notify_url = sanitize_text(str(data.get('notify_url') or branch.h5_notify_url or ''), 500)
        return_url = sanitize_text(str(data.get('return_url') or branch.h5_return_url or ''), 500)
        for label, url in (('notify_url', notify_url), ('return_url', return_url)):
            if url and not re.match(r'^https?://', url, flags=re.IGNORECASE):
                raise ValueError(f'{label} must be http or https URL')

        # ---- 卡片信息（直连扣款必填）----
        card = data.get('card') or data.get('payment_data') or {}
        if not isinstance(card, dict):
            raise ValueError('card must be an object')
        card_number = re.sub(r'[\s\-]', '', str(card.get('card_number') or card.get('number') or ''))
        if not validate_card_number(card_number):
            raise ValueError('invalid card_number')
        cvv = str(card.get('cvv') or card.get('cvc') or '').strip()
        if not validate_cvv(cvv):
            raise ValueError('invalid cvv')
        expiry_month = str(card.get('expiry_month') or card.get('exp_month') or '').strip().zfill(2)
        if not validate_expiry_month(expiry_month):
            raise ValueError('invalid expiry_month (MM)')
        expiry_year = str(card.get('expiry_year') or card.get('exp_year') or '').strip()
        if len(expiry_year) == 4:
            expiry_year = expiry_year[-2:]
        if not validate_expiry_year(expiry_year, expiry_month):
            raise ValueError('invalid or expired expiry_year (YY)')
        holder = card.get('card_holder_name') or card.get('holder_name') or {}
        if isinstance(holder, str):
            holder = {'full_name': holder}
        if not isinstance(holder, dict):
            raise ValueError('card_holder_name must be an object or string')
        first_name = sanitize_text(str(holder.get('first_name') or ''), 50)
        last_name = sanitize_text(str(holder.get('last_name') or ''), 50)
        full_name = sanitize_text(str(holder.get('full_name') or f"{first_name} {last_name}".strip()), 120)
        if not full_name:
            raise ValueError('card_holder_name is required')
        billing_address = card.get('billing_address') if isinstance(card.get('billing_address'), dict) else {}
        country = sanitize_text(str(card.get('country') or billing_address.get('country') or ''), 10)

        customer = data.get('customer') or {}
        if not isinstance(customer, dict):
            raise ValueError('customer must be an object')
        metadata = data.get('metadata') or {}
        if not isinstance(metadata, dict):
            raise ValueError('metadata must be an object')
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400

    # 幂等：同 external_order_id 复用会话；已有进行中/成功扣款则拒绝重复扣
    existing = H5PaymentSession.query.filter_by(branch_id=branch.id, external_order_id=external_order_id).first()
    if existing:
        existing_items_json = json.dumps(existing.items(), ensure_ascii=False, sort_keys=True)
        incoming_items_json = json.dumps(items, ensure_ascii=False, sort_keys=True)
        if existing.amount_cents != amount_cents or existing.currency != currency or existing_items_json != incoming_items_json:
            return jsonify({'error': 'external_order_id already exists with different amount, currency or items'}), 409
        if existing.payment_order_id:
            prev = PaymentOrder.query.get(existing.payment_order_id)
            if prev and (prev.status == 'SUCCEEDED' or prev.requires_3ds or prev.status in ('PENDING', 'PROCESSING', 'UNKNOWN', 'THREEDS_REQUIRED')):
                return jsonify({
                    'error': 'external_order_id already has a payment attempt',
                    'status': prev.status,
                    'merchant_order_id': prev.merchant_order_id,
                }), 409
        session_row = existing
        if session_row.status != 'open':
            session_row.status = 'open'
        session_row.expires_at = datetime.utcnow() + timedelta(minutes=45)
        db.session.commit()
    else:
        token = secrets.token_urlsafe(24)
        while H5PaymentSession.query.filter_by(token=token).first():
            token = secrets.token_urlsafe(24)
        session_row = H5PaymentSession(
            token=token,
            branch_id=branch.id,
            external_order_id=external_order_id,
            merchant_order_id=_new_h5_merchant_order_id(),
            status='open',
            amount_cents=amount_cents,
            currency=currency,
            items_json=json.dumps(items, ensure_ascii=False),
            notify_url=notify_url or None,
            return_url=return_url or None,
            customer_json=json.dumps(customer, ensure_ascii=False),
            metadata_json=json.dumps(metadata, ensure_ascii=False),
            expires_at=datetime.utcnow() + timedelta(minutes=45),
        )
        db.session.add(session_row)
        try:
            db.session.commit()
        except Exception as db_err:
            db.session.rollback()
            existing = H5PaymentSession.query.filter_by(branch_id=branch.id, external_order_id=external_order_id).first()
            if not existing:
                return jsonify({'error': 'failed to create payment session'}), 500
            existing_items_json = json.dumps(existing.items(), ensure_ascii=False, sort_keys=True)
            incoming_items_json = json.dumps(items, ensure_ascii=False, sort_keys=True)
            if existing.amount_cents != amount_cents or existing.currency != currency or existing_items_json != incoming_items_json:
                return jsonify({'error': 'external_order_id already exists with different amount, currency or items'}), 409
            if existing.payment_order_id:
                prev = PaymentOrder.query.get(existing.payment_order_id)
                if prev and (prev.status == 'SUCCEEDED' or prev.requires_3ds or prev.status in ('PENDING', 'PROCESSING', 'UNKNOWN', 'THREEDS_REQUIRED')):
                    return jsonify({
                        'error': 'external_order_id already has a payment attempt',
                        'status': prev.status,
                        'merchant_order_id': prev.merchant_order_id,
                    }), 409
            session_row = existing

    # 组装内部支付请求，复用 /api/v1/payment 全部扣款/记单/3DS/回调逻辑
    shipping_in = data.get('shipping') if isinstance(data.get('shipping'), dict) else {}
    shipping_addr = shipping_in.get('shipping_address') if isinstance(shipping_in.get('shipping_address'), dict) else (billing_address or {})
    payment_payload = {
        'branch_slug': branch.slug,
        'h5_session_id': session_row.token,
        'external_order_id': external_order_id,
        'external_source': 'h5_app',
        'redirect_url': return_url or '',
        'order': {
            'merchant_order_id': session_row.merchant_order_id,
            'payment_amount': {'value': amount_cents, 'currency': currency},
            'payment_method': {
                'payment_data': {
                    'card_number': card_number,
                    'cvv': cvv,
                    'expiry_month': expiry_month,
                    'expiry_year': expiry_year,
                    'card_holder_name': {'first_name': first_name, 'last_name': last_name, 'full_name': full_name},
                    'billing_address': billing_address,
                    'country': country,
                },
            },
            'shipping': {
                'email': sanitize_text(str(shipping_in.get('email') or customer.get('email') or ''), 100),
                'phone': sanitize_text(str(shipping_in.get('phone') or customer.get('phone') or ''), 20),
                'shipping_name': {'full_name': full_name},
                'shipping_address': shipping_addr,
            },
        },
        'env': data.get('env') if isinstance(data.get('env'), dict) else {},
    }

    return _run_payment(payment_payload)


@app.route('/api/v1/h5/payment-sessions/<token>', methods=['GET'])
def h5_get_payment_session(token):
    _dispatch_notifications_safe(limit=2)
    row = H5PaymentSession.query.filter_by(token=(token or '').strip()).first()
    if not row:
        return jsonify({'error': 'H5 payment session not found'}), 404
    branch = Branch.query.get(row.branch_id)
    if not branch or not branch.active:
        return jsonify({'error': 'Branch not found'}), 404
    if row.status == 'open' and row.expires_at and row.expires_at < datetime.utcnow():
        row.status = 'expired'
        db.session.commit()
    payload = _h5_session_payload(row, branch)
    if row.payment_order_id:
        order = PaymentOrder.query.get(row.payment_order_id)
        if order:
            payload['payment_status'] = order.status
            payload['result_code'] = order.result_code or ''
    return jsonify(payload)


@app.route('/api/v1/h5/orders/<external_order_id>', methods=['GET'])
def h5_get_order_status(external_order_id):
    raw_body = b''
    branch, error_resp, status_code = _verify_h5_api_request(raw_body)
    if error_resp:
        return error_resp, status_code
    _dispatch_notifications_safe(limit=2)
    external_order_id = sanitize_text(str(external_order_id or ''), 128)
    if not re.match(r'^[A-Za-z0-9._\-]{1,128}$', external_order_id):
        return jsonify({'error': 'Invalid external_order_id'}), 400
    row = H5PaymentSession.query.filter_by(branch_id=branch.id, external_order_id=external_order_id).first()
    if not row:
        return jsonify({'error': 'Order not found'}), 404
    if row.status == 'open' and row.expires_at and row.expires_at < datetime.utcnow():
        row.status = 'expired'
        db.session.commit()
    payload = _h5_session_payload(row, branch)
    if row.payment_order_id:
        order = PaymentOrder.query.get(row.payment_order_id)
        if order:
            payload['payment_status'] = order.status
            payload['result_code'] = order.result_code or ''
    return jsonify(payload)


def cleanup_stale_sessions(now=None) -> dict:
    """Prune stale checkout/cart sessions for high-volume stores."""
    now = now or datetime.utcnow()
    checkout_expired = CheckoutSession.query.filter(
        CheckoutSession.status == 'open',
        CheckoutSession.expires_at < now,
    ).update({'status': 'expired'}, synchronize_session=False)
    cart_expired = ShoplazzaCartSession.query.filter(
        ShoplazzaCartSession.status == 'active',
        ShoplazzaCartSession.expires_at < now,
    ).update({'status': 'expired'}, synchronize_session=False)
    checking_recovered = ShoplazzaCartSession.query.filter(
        ShoplazzaCartSession.status == 'checking_out',
        ShoplazzaCartSession.updated_at < now - timedelta(minutes=10),
    ).update({'status': 'active', 'updated_at': now}, synchronize_session=False)

    delete_before = now - timedelta(days=30)
    cart_deleted = ShoplazzaCartSession.query.filter(
        ShoplazzaCartSession.status.in_(('checked_out', 'expired')),
        ShoplazzaCartSession.created_at < delete_before,
    ).delete(synchronize_session=False)
    checkout_deleted = CheckoutSession.query.filter(
        CheckoutSession.status.in_(('paid', 'expired')),
        CheckoutSession.created_at < delete_before,
    ).delete(synchronize_session=False)
    db.session.commit()
    return {
        'checkout_expired': checkout_expired,
        'cart_expired': cart_expired,
        'checking_recovered': checking_recovered,
        'checkout_deleted': checkout_deleted,
        'cart_deleted': cart_deleted,
    }


@app.route('/api/v1/maintenance/cleanup-sessions', methods=['POST'])
def cleanup_sessions_endpoint():
    token = os.environ.get('MAINTENANCE_TOKEN', '').strip()
    provided = (request.headers.get('X-Maintenance-Token') or request.args.get('token') or '').strip()
    if token:
        if provided != token:
            return jsonify({'error': 'Forbidden'}), 403
    elif not session.get('admin_logged_in'):
        return jsonify({'error': 'Forbidden'}), 403
    return jsonify({'ok': True, **cleanup_stale_sessions()})


@app.route('/api/v1/maintenance/dispatch-notifications', methods=['POST'])
def dispatch_notifications_endpoint():
    """重试发件箱里所有到期的待发支付通知（供外部 cron 周期调用，兜底机会式触发）。"""
    token = os.environ.get('MAINTENANCE_TOKEN', '').strip()
    provided = (request.headers.get('X-Maintenance-Token') or request.args.get('token') or '').strip()
    if token:
        if provided != token:
            return jsonify({'error': 'Forbidden'}), 403
    elif not session.get('admin_logged_in'):
        return jsonify({'error': 'Forbidden'}), 403
    try:
        limit = min(max(int(request.args.get('limit', 50)), 1), 200)
    except (TypeError, ValueError):
        limit = 50
    processed = _process_pending_notifications(limit=limit)
    return jsonify({'ok': True, 'processed': processed})


@app.route('/api/v1/checkout/script-event', methods=['GET', 'POST'])
def checkout_script_event():
    """店匠前台脚本轻量诊断：确认脚本是否加载、点击是否被捕获。"""
    from branches import get_branch_by_slug
    from shoplazza_monitor import record_checkout_script_event

    data = request.get_json(silent=True) or request.args or {}
    event = sanitize_text(str(data.get('event') or ''), 40)
    branch_slug = sanitize_text(str(data.get('branch') or ''), 40)
    href = sanitize_text(str(data.get('href') or ''), 300)
    detail = sanitize_text(str(data.get('detail') or ''), 300)
    print(f"SHOPLAZZA_SCRIPT_EVENT branch={branch_slug} event={event} href={href} detail={detail}")
    if branch_slug and event:
        branch = get_branch_by_slug(branch_slug)
        if branch and branch.active and branch.branch_type == 'shoplazza':
            try:
                record_checkout_script_event(branch.id, event, detail, href)
            except Exception as exc:
                db.session.rollback()
                print(f"SHOPLAZZA_SCRIPT_EVENT persist failed: {type(exc).__name__}")
    return jsonify({'ok': True})


@app.route('/api/v1/shoplazza/app-proxy/<slug>/go', methods=['GET', 'POST'])
def shoplazza_app_proxy_go(slug):
    """店匠 App Proxy 同源入口：/apps/zf-checkout → 302 到 checkout-start。"""
    from branches import get_branch_by_slug
    from shoplazza_client import normalize_store_host, verify_app_proxy_request

    b = get_branch_by_slug(slug)
    if not b or not b.active or b.branch_type != 'shoplazza':
        return app.response_class('Not found\n', mimetype='text/plain', status=404)
    if not verify_app_proxy_request(b, request.args):
        return app.response_class('Forbidden\n', mimetype='text/plain', status=403)

    cart_session = sanitize_text(
        str(request.args.get('cart_session') or request.form.get('cart_session') or ''),
        80,
    )
    return_url = sanitize_text(
        str(request.args.get('return_url') or request.form.get('return_url') or ''),
        500,
    )
    store_host = normalize_store_host(b.shoplazza_store_host or '')
    if not return_url and store_host:
        return_url = f'https://{store_host}'

    start_path = f'/b/{b.slug}/checkout-start'
    params = {}
    if cart_session:
        params['cart_session'] = cart_session
    if return_url:
        params['return_url'] = return_url
    target = start_path + ('?' + urlencode(params) if params else '')
    resp = redirect(target, code=302)
    resp.headers['Cache-Control'] = 'no-store'
    return resp


@app.route('/b/<slug>/checkout-start', methods=['GET', 'POST'])
def shoplazza_checkout_start(slug):
    """快速中转页：先离开店匠，减少跨域等待，再同域创建 checkout session。"""
    from branches import get_branch_by_slug

    b = get_branch_by_slug(slug)
    if not b or not b.active or b.branch_type != 'shoplazza':
        return '<!doctype html><meta charset="utf-8"><p>Checkout branch not found.</p>', 404
    if (b.shoplazza_script_status or 'unbound') != 'bound':
        return_url = request.form.get('return_url') or request.args.get('return_url') or ''
        store_url = f"https://{b.shoplazza_store_host}" if b.shoplazza_store_host else ''
        fallback_url = return_url if str(return_url).startswith(('http://', 'https://')) else (store_url + '/cart' if store_url else '/')
        html_body = f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Checkout disabled</title></head>
<body>
  <p>Headless checkout is unbound for this store. Returning to the store...</p>
  <script>
    try {{
      localStorage.removeItem({json.dumps('__zfShoplazzaCartSessionV2_' + b.slug)});
      sessionStorage.removeItem({json.dumps('__zfShoplazzaCart_' + b.slug)});
      localStorage.removeItem({json.dumps('__zfShoplazzaLastReturnUrl_' + b.slug)});
      sessionStorage.removeItem({json.dumps('__zfShoplazzaLastReturnUrl_' + b.slug)});
    }} catch (_) {{}}
    window.location.replace({json.dumps(fallback_url)});
  </script>
</body>
</html>"""
        resp = app.response_class(html_body, mimetype='text/html; charset=utf-8', status=410)
        resp.headers['Cache-Control'] = 'no-store'
        return resp
    raw_items = request.form.get('items') or request.args.get('items') or '[]'
    cart_session_token = (request.form.get('cart_session') or request.args.get('cart_session') or '').strip()
    return_url = request.form.get('return_url') or request.args.get('return_url') or ''
    try:
        parsed_items = json.loads(raw_items)
        if not isinstance(parsed_items, list):
            parsed_items = []
    except ValueError:
        parsed_items = []
    if cart_session_token:
        cart = ShoplazzaCartSession.query.filter_by(token=cart_session_token).first()
        if not cart or cart.branch_id != b.id:
            return '<!doctype html><meta charset="utf-8"><p>Cart session not found.</p>', 404
        if cart.status == 'checked_out' and cart.checkout_session_id:
            existing_session = db.session.get(CheckoutSession, cart.checkout_session_id)
            if existing_session and existing_session.branch_id == b.id:
                if existing_session.status == 'open' and existing_session.expires_at and existing_session.expires_at < datetime.utcnow():
                    existing_session.status = 'expired'
                    db.session.commit()
                if existing_session.status == 'open':
                    requested_back_url = sanitize_text(str(return_url or ''), 2000).strip()
                    back_url = (requested_back_url or existing_session.return_url or cart.return_url or '').strip()
                    target = back_url if request.method == 'GET' and back_url else f'/b/{b.slug}/?session={existing_session.token}'
                    resp = redirect(target, code=302)
                    resp.headers['Cache-Control'] = 'no-store'
                    return resp
                if existing_session.status == 'expired':
                    cart.status = 'active'
                    cart.checkout_session_id = None
                    cart.updated_at = datetime.utcnow()
                    db.session.commit()
        if cart.status != 'active':
            return '<!doctype html><meta charset="utf-8"><p>Checkout session already started. Please return to the checkout tab.</p>', 409
        parsed_items = cart.items()

    html_body = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Loading checkout</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      background: #fff;
      color: #111827;
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Arial, sans-serif;
    }}
    .spinner {{
      width: 42px;
      height: 42px;
      margin: 0 auto;
      border: 3px solid #e5e7eb;
      border-top-color: #111827;
      border-radius: 999px;
      animation: spin .8s linear infinite;
    }}
    .error {{ color: #b91c1c; margin-top: 18px; font: 14px/1.5 Arial, sans-serif; text-align: center; max-width: 360px; }}
    @keyframes spin {{ to {{ transform: rotate(360deg); }} }}
  </style>
</head>
<body>
  <div>
    <div class="spinner" aria-label="Loading checkout"></div>
    <p class="error" id="err"></p>
  </div>
  <script>
    const branch = {json.dumps(b.slug)};
    const items = {json.dumps(parsed_items, ensure_ascii=False)};
    const cartSession = {json.dumps(cart_session_token)};
    const returnUrl = {json.dumps(return_url)};
    const err = document.getElementById('err');
    function sleep(ms) {{
      return new Promise(function (resolve) {{ setTimeout(resolve, ms); }});
    }}
    async function createCheckoutSession(attempt) {{
      attempt = attempt || 1;
      const response = await fetch('/api/v1/checkout/session', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json', 'Accept': 'application/json' }},
        body: JSON.stringify({{ branch, items, cart_session_id: cartSession, source: 'shoplazza_cart', return_url: returnUrl }})
      }});
      const rawText = await response.text().catch(function () {{ return ''; }});
      let data = {{}};
      try {{
        data = rawText ? JSON.parse(rawText) : {{}};
      }} catch (_) {{
        data = {{ error: rawText.slice(0, 220) }};
      }}
      if (!response.ok) {{
        if (attempt < 3 && response.status >= 500) {{
          await sleep(600 * attempt);
          return createCheckoutSession(attempt + 1);
        }}
        throw new Error(data.error || ('Unable to prepare checkout (HTTP ' + response.status + ')'));
      }}
      window.location.replace(data.checkout_url || ('/b/' + branch + '/?session=' + encodeURIComponent(data.session_id || '')));
    }}
    createCheckoutSession(1).catch(function (e) {{
      err.textContent = e.message || 'Unable to prepare checkout. Please return to the store and try again.';
    }});
  </script>
</body>
</html>"""
    return html_body


@app.route('/b/<slug>/shoplazza-custom-code.txt')
def shoplazza_custom_code_snippet(slug):
    """店匠 Custom Code App → Cart 页粘贴用的兜底 bootstrap。"""
    return _shoplazza_custom_code_response(slug, scope='cart')


@app.route('/b/<slug>/shoplazza-custom-code-pdp.txt')
def shoplazza_custom_code_pdp_snippet(slug):
    """店匠 Custom Code App → Product landing 页（Buy Now）粘贴用。"""
    return _shoplazza_custom_code_response(slug, scope='pdp')


def _shoplazza_custom_code_response(slug, scope: str = 'cart'):
    from branches import get_branch_by_slug
    from shoplazza_client import build_custom_code_snippet, storefront_app_proxy_checkout_url

    b = get_branch_by_slug(slug)
    if not b or not b.active or b.branch_type != 'shoplazza':
        return app.response_class('Not found\n', mimetype='text/plain', status=404)
    public_base_url = _public_base_url()
    script_src = public_base_url + f'/b/{b.slug}/shoplazza-cart.js'
    checkout_start = public_base_url + f'/b/{b.slug}/checkout-start'
    app_proxy_url = storefront_app_proxy_checkout_url(b)
    body = build_custom_code_snippet(
        script_src, b.slug, checkout_start, scope=scope, app_proxy_checkout_url=app_proxy_url,
    )
    resp = app.response_class(body + '\n', mimetype='text/plain; charset=utf-8')
    resp.headers['Cache-Control'] = 'no-store'
    return resp


@app.route('/b/<slug>/shoplazza-cart.js')
def shoplazza_cart_script(slug):
    """店匠前台粘贴脚本：拦截 Cart Checkout，并跳到当前分部独立结账页。"""
    from branches import get_branch_by_slug
    from shoplazza_client import storefront_app_proxy_checkout_url

    b = get_branch_by_slug(slug)
    if not b or not b.active or b.branch_type != 'shoplazza':
        return app.response_class('// Shoplazza checkout branch not found.\n', mimetype='application/javascript', status=404)
    if (b.shoplazza_script_status or 'unbound') != 'bound':
        script = f"""
(function () {{
  try {{
    localStorage.removeItem({json.dumps('__zfShoplazzaCartSessionV2_' + b.slug)});
    sessionStorage.removeItem({json.dumps('__zfShoplazzaCart_' + b.slug)});
    localStorage.removeItem({json.dumps('__zfShoplazzaLastReturnUrl_' + b.slug)});
    sessionStorage.removeItem({json.dumps('__zfShoplazzaLastReturnUrl_' + b.slug)});
  }} catch (_) {{}}
  window.__zfShoplazzaCheckoutDisabled = true;
}})();
"""
        resp = app.response_class(script, mimetype='application/javascript; charset=utf-8')
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    public_base_url = _public_base_url()
    checkout_url = public_base_url + f'/b/{b.slug}/'
    start_url = public_base_url + f'/b/{b.slug}/checkout-start'
    session_url = public_base_url + '/api/v1/checkout/session'
    cart_session_url = public_base_url + '/api/v1/shoplazza/cart-session'
    event_url = public_base_url + '/api/v1/checkout/script-event'
    app_proxy_checkout_url = storefront_app_proxy_checkout_url(b)
    script = f"""
(function () {{
  var CHECKOUT_URL = {json.dumps(checkout_url)};
  var START_URL = {json.dumps(start_url)};
  var APP_PROXY_CHECKOUT_URL = {json.dumps(app_proxy_checkout_url)};
  var SESSION_URL = {json.dumps(session_url)};
  var CART_SESSION_URL = {json.dumps(cart_session_url)};
  var EVENT_URL = {json.dumps(event_url)};
  var BRANCH_SLUG = {json.dumps(b.slug)};
  var INSTALLED_FLAG = '__zfShoplazzaCheckout_{b.slug}';
  if (window[INSTALLED_FLAG]) return;
  window[INSTALLED_FLAG] = true;
  var cartCache = null;
  var cartCacheAt = 0;
  var cartSnapshotCache = null;
  var cartSessionId = '';
  var lastProductSyncKey = '';
  var lastProductSyncAt = 0;
  var CART_SESSION_STORAGE_KEY = '__zfShoplazzaCartSessionV2_' + BRANCH_SLUG;
  var serverCartHydrated = false;
  var checkoutOverlayShownAt = 0;
  var checkoutInFlight = false;
  var cartSessionCount = 0;
  var checkoutStartUrl = '';
  var lastCartSyncAt = 0;
  var checkoutTraceId = '';
  var RETURN_URL_STORAGE_KEY = '__zfShoplazzaLastReturnUrl_' + BRANCH_SLUG;

  function report(event, detail) {{
    try {{
      if (!checkoutTraceId) {{
        checkoutTraceId = String(Date.now()) + '-' + Math.random().toString(36).slice(2, 10);
      }}
      var payload =
        '?branch=' + encodeURIComponent(BRANCH_SLUG) +
        '&event=' + encodeURIComponent(event) +
        '&detail=' + encodeURIComponent((checkoutTraceId + ' ' + String(detail || '')).slice(0, 300)) +
        '&href=' + encodeURIComponent(window.location.href) +
        '&t=' + Date.now();
      var url = EVENT_URL + payload;
      if (navigator.sendBeacon) {{
        try {{
          if (navigator.sendBeacon(url)) return;
        }} catch (_) {{}}
      }}
      if (window.fetch) {{
        try {{
          fetch(url, {{ method: 'GET', mode: 'no-cors', keepalive: true, credentials: 'omit' }}).catch(function () {{}});
          return;
        }} catch (_) {{}}
      }}
      (new Image()).src = url;
    }} catch (_) {{}}
  }}

  report('load', document.readyState);
  try {{
    cartSessionId = localStorage.getItem(CART_SESSION_STORAGE_KEY) || '';
    localStorage.removeItem('__zfShoplazzaCartSession_' + BRANCH_SLUG);
  }} catch (_) {{}}

  function pick(obj) {{
    for (var i = 1; i < arguments.length; i++) {{
      var key = arguments[i];
      if (obj && obj[key] !== undefined && obj[key] !== null && obj[key] !== '') return obj[key];
    }}
    return '';
  }}

  function isCheckoutLikePath(path) {{
    path = String(path || '').toLowerCase();
    var appProxyPath = '';
    try {{
      if (APP_PROXY_CHECKOUT_URL) appProxyPath = new URL(APP_PROXY_CHECKOUT_URL, window.location.origin).pathname.toLowerCase().replace(/\\/+$/, '');
    }} catch (_) {{}}
    return path.indexOf('/checkout') >= 0 ||
      path.indexOf('/checkout-cougar') >= 0 ||
      path.indexOf('checkout-start') >= 0 ||
      path.replace(/\/+$/, '') === '/apps/zf-checkout' ||
      (appProxyPath && path.replace(/\/+$/, '') === appProxyPath);
  }}

  function rememberStoreReturnUrl(url) {{
    try {{
      var parsed = new URL(String(url || ''), window.location.origin);
      if (parsed.origin !== window.location.origin || isCheckoutLikePath(parsed.pathname)) return '';
      var href = parsed.href;
      try {{ sessionStorage.setItem(RETURN_URL_STORAGE_KEY, href); }} catch (_) {{}}
      try {{ localStorage.setItem(RETURN_URL_STORAGE_KEY, href); }} catch (_) {{}}
      return href;
    }} catch (_) {{
      return '';
    }}
  }}

  function storedStoreReturnUrl() {{
    try {{
      var saved = sessionStorage.getItem(RETURN_URL_STORAGE_KEY) || '';
      if (saved) {{
        var parsed = new URL(saved, window.location.origin);
        if (parsed.origin === window.location.origin && !isCheckoutLikePath(parsed.pathname)) return parsed.href;
      }}
    }} catch (_) {{}}
    try {{
      var persisted = localStorage.getItem(RETURN_URL_STORAGE_KEY) || '';
      if (persisted) {{
        var stored = new URL(persisted, window.location.origin);
        if (stored.origin === window.location.origin && !isCheckoutLikePath(stored.pathname)) return stored.href;
      }}
    }} catch (_) {{}}
    return '';
  }}

  function storeReturnUrl() {{
    try {{
      var current = new URL(window.location.href);
      if (!isCheckoutLikePath(current.pathname)) return rememberStoreReturnUrl(current.href) || current.href;
      if (document.referrer) {{
        var ref = new URL(document.referrer, window.location.origin);
        if (ref.origin === window.location.origin && !isCheckoutLikePath(ref.pathname)) return rememberStoreReturnUrl(ref.href) || ref.href;
      }}
    }} catch (_) {{}}
    return storedStoreReturnUrl() || window.location.origin;
  }}

  storeReturnUrl();

  function imageFrom(value) {{
    if (!value) return '';
    if (typeof value === 'string') return value;
    return pick(value, 'src', 'url', 'image_url', 'imageUrl');
  }}

  function firstImage(item, product, variant) {{
    var direct = imageFrom(pick(item, 'image', 'image_url', 'imageUrl', 'featured_image')) ||
      imageFrom(pick(variant, 'image', 'image_src', 'image_url', 'imageUrl')) ||
      imageFrom(pick(product, 'image', 'featured_image'));
    if (direct) return direct;
    var images = pick(item, 'images') || pick(product, 'images');
    if (Array.isArray(images) && images.length) return imageFrom(images[0]);
    return '';
  }}

  function centsFrom(value) {{
    if (value === undefined || value === null || value === '') return 0;
    if (typeof value === 'number' && value > 1000 && Math.floor(value) === value) return value;
    var n = parseFloat(String(value).replace(/[^0-9.]/g, ''));
    return isNaN(n) ? 0 : Math.round(n * 100);
  }}

  function centsFromMinor(value) {{
    if (value === undefined || value === null || value === '') return 0;
    var raw = String(value).trim();
    if (!raw) return 0;
    var n = parseFloat(raw.replace(/[^0-9.]/g, ''));
    if (isNaN(n)) return 0;
    return raw.indexOf('.') >= 0 ? Math.round(n * 100) : Math.round(n);
  }}

  function firstCents() {{
    for (var i = 0; i < arguments.length; i++) {{
      var cents = centsFrom(arguments[i]);
      if (cents > 0) return cents;
    }}
    return 0;
  }}

  function firstMinorCents() {{
    for (var i = 0; i < arguments.length; i++) {{
      var cents = centsFromMinor(arguments[i]);
      if (cents > 0) return cents;
    }}
    return 0;
  }}

  function normalizeItem(item) {{
    var product = item.product || {{}};
    var variant = item.variant || {{}};
    var handle = pick(item, 'product_handle', 'productHandle', 'handle') || pick(product, 'handle');
    var productId = pick(item, 'product_id', 'productId', 'productID') ||
      pick(variant, 'product_id', 'productId') ||
      pick(product, 'id', 'product_id', 'productId');
    var variantId = pick(item, 'variant_id', 'variantId', 'variantID') ||
      pick(variant, 'id', 'variant_id', 'variantId');
    var qty = parseInt(pick(item, 'quantity', 'qty') || 1, 10);
    var name = pick(item, 'product_title', 'product_name', 'title', 'name') ||
      pick(product, 'title', 'name') ||
      'Selected item';
    var variantName = pick(item, 'variant_title', 'variant_name', 'variant') ||
      pick(variant, 'title', 'name', 'sku');
    var qtySafe = Math.max(1, qty || 1);
    var originalLineCents = firstMinorCents(
      pick(item, 'original_line_cents', 'originalLineCents'),
      pick(item, 'original_line_price', 'originalLinePrice'),
      pick(item, 'line_price', 'linePrice')
    );
    var discountCents = firstMinorCents(
      pick(item, 'discount_cents', 'discountCents'),
      pick(item, 'total_discount', 'totalDiscount')
    );
    var lineCents = firstMinorCents(
      pick(item, 'line_cents', 'lineCents'),
      pick(item, 'final_line_price', 'finalLinePrice'),
      pick(item, 'discounted_line_price', 'discountedLinePrice')
    );
    var discountedUnitCents = firstMinorCents(
      pick(item, 'discounted_price_cents', 'discountedPriceCents'),
      pick(item, 'discounted_price', 'discountedPrice'),
      pick(item, 'final_price_cents', 'finalPriceCents'),
      pick(item, 'final_price', 'finalPrice')
    );
    var rawUnitPriceCents = firstMinorCents(
      pick(item, 'price_cents', 'priceCents'),
      pick(item, 'price', 'amount')
    ) || firstCents(
      pick(variant, 'price')
    );
    if (!lineCents && discountedUnitCents) {{
      lineCents = discountedUnitCents * qtySafe;
    }}
    if (!lineCents && originalLineCents && discountCents) {{
      lineCents = Math.max(0, originalLineCents - discountCents);
    }}
    if (!lineCents && rawUnitPriceCents) {{
      lineCents = rawUnitPriceCents * qtySafe;
    }}
    if (!originalLineCents) {{
      var linePriceCents = firstMinorCents(pick(item, 'line_price', 'linePrice'));
      originalLineCents = linePriceCents && linePriceCents >= lineCents ? linePriceCents : lineCents;
    }}
    if (!discountCents) {{
      discountCents = Math.max(0, originalLineCents - lineCents);
    }}
    var priceCents = lineCents ? Math.round(lineCents / qtySafe) : rawUnitPriceCents;
    if (!productId && !variantId && !handle && !name) return null;
    var currency = pick(item, 'currency', 'currency_code', 'currencyCode', 'presentment_currency') ||
      pick(product, 'currency', 'currency_code', 'currencyCode');
    return {{
      product_id: productId ? String(productId) : '',
      product_handle: handle ? String(handle).replace(/^\\/products\\//, '').split('?')[0].replace(/^\\//, '').replace(/\\/$/, '') : '',
      variant_id: variantId ? String(variantId) : '',
      name: String(name),
      variant: variantName ? String(variantName) : '',
      qty: qtySafe,
      price_cents: priceCents,
      line_cents: lineCents,
      original_line_cents: originalLineCents,
      discounted_price_cents: discountedUnitCents,
      discount_cents: discountCents,
      currency: currency ? String(currency).toUpperCase().slice(0, 3) : '',
      image: firstImage(item, product, variant)
    }};
  }}

  function cartCurrency(cart) {{
    var dataCart = cart && cart.data && cart.data.cart;
    var rootCart = cart && cart.cart;
    return String(
      pick(cart || {{}}, 'currency', 'currency_code', 'currencyCode', 'presentment_currency') ||
      pick(rootCart || {{}}, 'currency', 'currency_code', 'currencyCode', 'presentment_currency') ||
      pick(dataCart || {{}}, 'currency', 'currency_code', 'currencyCode', 'presentment_currency') ||
      ''
    ).toUpperCase().slice(0, 3);
  }}

  function firstCartTotal(root, keys) {{
    root = root || {{}};
    for (var i = 0; i < keys.length; i++) {{
      var cents = centsFromMinor(pick(root, keys[i]));
      if (cents > 0) return cents;
    }}
    return 0;
  }}

  function normalizeCartSnapshot(cart) {{
    if (!cart || typeof cart !== 'object') return null;
    var dataCart = cart.data && cart.data.cart;
    var rootCart = cart.cart;
    var root = (rootCart && typeof rootCart === 'object' && !Array.isArray(rootCart)) ? rootCart :
      (dataCart && typeof dataCart === 'object' && !Array.isArray(dataCart)) ? dataCart : cart;
    var total = firstCartTotal(root, ['total_price', 'totalPrice', 'final_total_price', 'finalTotalPrice', 'final_total', 'finalTotal', 'total', 'amount_due']);
    var original = firstCartTotal(root, ['original_total_price', 'originalTotalPrice', 'items_subtotal_price', 'itemsSubtotalPrice', 'line_items_subtotal_price', 'lineItemsSubtotalPrice', 'subtotal_price', 'subtotalPrice', 'subtotal', 'sub_total', 'subTotal']);
    var discount = firstCartTotal(root, ['total_discount', 'totalDiscount', 'discount_total', 'discountTotal', 'total_discounts', 'totalDiscounts', 'discount_amount', 'discountAmount']);
    if (!total) total = firstCartTotal(root, ['subtotal_price', 'subtotalPrice', 'subtotal', 'sub_total', 'subTotal']);
    if (!original && total && discount) original = total + discount;
    var currency = cartCurrency(cart);
    var out = {{}};
    if (currency) out.currency = currency;
    if (total) out.subtotal_cents = total;
    if (original) out.original_subtotal_cents = original;
    if (discount) out.total_discount_cents = discount;
    var labels = [];
    ['discounts', 'discount_applications', 'discountApplications', 'automatic_discounts', 'automaticDiscounts'].forEach(function (key) {{
      var rows = root && root[key];
      if (!Array.isArray(rows)) return;
      rows.slice(0, 20).forEach(function (row) {{
        var label = row && (row.title || row.name || row.code || row.label);
        if (label && labels.indexOf(String(label)) < 0) labels.push(String(label).slice(0, 100));
      }});
    }});
    if (labels.length) out.discount_labels = labels;
    return Object.keys(out).length ? out : null;
  }}

  function normalizeCart(cart) {{
    var dataCart = cart && cart.data && cart.data.cart;
    var rootCart = cart && cart.cart;
    var currency = cartCurrency(cart);
    var source = Array.isArray(cart) ? cart : cart && (
      cart.items ||
      cart.line_items ||
      cart.cart_items ||
      (rootCart && (rootCart.items || rootCart.line_items || rootCart.cart_items)) ||
      (cart.data && (cart.data.items || cart.data.line_items || cart.data.cart_items)) ||
      (dataCart && (dataCart.items || dataCart.line_items || dataCart.cart_items)) ||
      dataCart ||
      cart.cart
    );
    if (!Array.isArray(source)) return [];
    var out = [];
    source.forEach(function (item) {{
      if (currency && item && typeof item === 'object' && !item.currency && !item.currency_code) item.currency = currency;
      var normalized = normalizeItem(item);
      if (normalized && normalized.variant_id) out.push(normalized);
    }});
    return out;
  }}

  function mergeItems(base, incoming, accumulateIncoming) {{
    var byKey = {{}};
    var out = [];
    function itemKey(item) {{
      if (item.variant_id) return 'v:' + item.variant_id;
      if (item.product_handle) return 'h:' + item.product_handle;
      if (item.product_id) return 'p:' + item.product_id;
      return 'n:' + item.name;
    }}
    function add(item, accumulate) {{
      var normalized = normalizeItem(item || {{}});
      if (!normalized) return;
      var key = itemKey(normalized);
      if (normalized.product_handle && normalized.variant_id && !byKey[key]) {{
        for (var i = 0; i < out.length; i++) {{
          if (out[i].product_handle === normalized.product_handle && !out[i].variant_id) {{
            var oldKey = itemKey(out[i]);
            delete byKey[oldKey];
            out.splice(i, 1);
            break;
          }}
        }}
      }}
      if (byKey[key]) {{
        byKey[key].qty = accumulate ? Math.min(100000, (byKey[key].qty || 1) + (normalized.qty || 1)) : normalized.qty;
        byKey[key] = Object.assign(byKey[key], normalized, {{ qty: byKey[key].qty }});
      }} else {{
        byKey[key] = normalized;
        out.push(normalized);
      }}
    }}
    (base || []).forEach(function (item) {{ add(item, false); }});
    (incoming || []).forEach(function (item) {{ add(item, accumulateIncoming !== false); }});
    return out;
  }}

  function shoplazzaRouteRoot() {{
    try {{
      return (window.SHOPLAZZA && window.SHOPLAZZA.routes && window.SHOPLAZZA.routes.root) || '';
    }} catch (_) {{
      return '';
    }}
  }}

  function cartApiPath(path) {{
    return /(?:^|\\/)api\\/cart(?:\\/|$)/.test(path);
  }}

  function cartUrlKind(rawUrl, method) {{
    try {{
      var url = new URL(String(rawUrl || ''), window.location.origin);
      if (url.origin !== window.location.origin) return '';
      method = String(method || 'GET').toUpperCase();
      var path = url.pathname.toLowerCase();
      if (path.indexOf('/cart/add') >= 0 || path.indexOf('/api/cart/add') >= 0) return 'add';
      if (path.indexOf('/cart/change') >= 0 || path.indexOf('/api/cart/change') >= 0) return 'change';
      if (path.indexOf('/cart/update') >= 0 || path.indexOf('/api/cart/update') >= 0) return 'update';
      if (path.indexOf('/cart/clear') >= 0 || path.indexOf('/api/cart/clear') >= 0) return 'clear';
      if (cartApiPath(path)) {{
        if (method === 'POST') return path.indexOf('/batch') >= 0 ? 'add' : 'add';
        if (method === 'PATCH') return 'change';
        if (method === 'DELETE') return 'delete';
        return 'read';
      }}
      if (path === '/cart.js' || path === '/cart.json') return 'read';
      return '';
    }} catch (_) {{
      return '';
    }}
  }}

  function parseBodyItems(body) {{
    var items = [];
    function fromPairs(params) {{
      var item = {{
        product_id: params.get('product_id') || params.get('productId') || '',
        variant_id: params.get('variant_id') || params.get('variantId') || '',
        quantity: params.get('quantity') || params.get('qty') || 1
      }};
      var normalized = normalizeItem(item);
      if (normalized && normalized.variant_id) items.push(normalized);
      var updates = params.get('updates');
      if (updates) {{
        try {{
          var parsed = JSON.parse(updates);
          Object.keys(parsed || {{}}).forEach(function (id) {{
            var updateItem = normalizeItem({{ variant_id: id, quantity: parsed[id] }});
            if (updateItem) items.push(updateItem);
          }});
        }} catch (_) {{}}
      }}
    }}
    try {{
      if (!body) return items;
      if (typeof FormData !== 'undefined' && body instanceof FormData) {{
        var params = new URLSearchParams();
        body.forEach(function (value, key) {{
          params.append(key, value);
        }});
        fromPairs(params);
      }} else if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) {{
        fromPairs(body);
      }} else if (typeof body === 'string') {{
        var text = body.trim();
        if (!text) return items;
        if (text.charAt(0) === '{{' || text.charAt(0) === '[') {{
          var json = JSON.parse(text);
          var source = Array.isArray(json) ? json : (json.items || json.line_items || [json]);
          source.forEach(function (item) {{
            var normalized = normalizeItem(item);
            if (normalized) items.push(normalized);
          }});
          if (json.updates) {{
            Object.keys(json.updates || {{}}).forEach(function (id) {{
              var updateItem = normalizeItem({{ variant_id: id, quantity: json.updates[id] }});
              if (updateItem) items.push(updateItem);
            }});
          }}
        }} else {{
          fromPairs(new URLSearchParams(text));
        }}
      }}
    }} catch (_) {{}}
    return items;
  }}

  function itemFromCartApiUrl(rawUrl, quantity) {{
    try {{
      var url = new URL(String(rawUrl || ''), window.location.origin);
      var match = url.pathname.match(/\\/api\\/cart\\/([^/?#]+)/i);
      if (!match) return null;
      return normalizeItem({{ variant_id: decodeURIComponent(match[1]), quantity: quantity }});
    }} catch (_) {{
      return null;
    }}
  }}

  function responseCartItems(data) {{
    var items = normalizeCart(data);
    if (items.length) return items;
    var candidates = [
      data && data.item,
      data && data.line_item,
      data && data.cart_item,
      data && data.data && data.data.item,
      data && data.data && data.data.line_item,
      data && data.data
    ];
    for (var i = 0; i < candidates.length; i++) {{
      var item = normalizeItem(candidates[i] || {{}});
      if (item) return [item];
    }}
    return [];
  }}

  function handleCartNetwork(kind, requestItems, responseData) {{
    if (!kind) return;
    if (kind === 'add' || kind === 'change' || kind === 'update' || kind === 'delete') {{
      setTimeout(function () {{ readOfficialCartApi(); }}, 80);
      return;
    }}
    var responseItems = responseCartItems(responseData || {{}});
    if (kind === 'clear') {{
      cartCache = [];
      cartCacheAt = Date.now();
      serverCartHydrated = false;
      try {{ sessionStorage.removeItem('__zfShoplazzaCart_' + BRANCH_SLUG); }} catch (_) {{}}
      syncCartSession([], 'network_clear', 'replace');
      report('cart_network_clear', '0');
      return;
    }}
    if (responseItems.length) {{
      rememberItems(responseItems, 'network_' + kind);
      syncCartSession(responseItems, 'network_' + kind, 'replace');
    }}
  }}

  function handleFromHref(href) {{
    try {{
      var url = new URL(href, window.location.origin);
      var match = url.pathname.match(/\\/products\\/([^/?#]+)/);
      return match ? decodeURIComponent(match[1]) : '';
    }} catch (_) {{
      var m = String(href || '').match(/\\/products\\/([^/?#]+)/);
      return m ? decodeURIComponent(m[1]) : '';
    }}
  }}

  function qtyFromElement(root) {{
    if (!root || !root.querySelector) return 1;
    var input = root.querySelector('input[name*="quantity"], input[class*="qty"], input[class*="quantity"], .cart-item-qty-input, [class*="cart-item-qty"] input');
    if (input && input.value) {{
      var n = parseInt(input.value, 10);
      if (n > 0) return Math.min(100000, n);
    }}
    var valueEl = root.querySelector('[class*="qty-input"], [class*="quantity-input"], [class*="cart-item-qty-input"], [data-quantity]');
    if (valueEl) {{
      var raw = valueEl.getAttribute('data-quantity') || valueEl.value || valueEl.innerText || valueEl.textContent || '';
      var vn = parseInt(raw, 10);
      if (vn > 0) return Math.min(100000, vn);
    }}
    var text = (root.innerText || root.textContent || '').replace(/\\s+/g, ' ');
    var m = text.match(/(?:x|\\u00d7)\\s*(\\d{{1,6}})/i) || text.match(/Qty\\s*:?\\s*(\\d{{1,6}})/i) || text.match(/\\u6570\\u91cf\\s*:?\\s*(\\d{{1,6}})/i);
    return m ? Math.max(1, Math.min(100000, parseInt(m[1], 10) || 1)) : 1;
  }}

  function uniqueProductHandles(root) {{
    var seen = {{}};
    var out = [];
    if (!root || !root.querySelectorAll) return out;
    Array.prototype.slice.call(root.querySelectorAll('a[href*="/products/"]')).forEach(function (a) {{
      var h = handleFromHref(a.getAttribute('href') || a.href || '');
      if (h && !seen[h]) {{
        seen[h] = true;
        out.push(h);
      }}
    }});
    return out;
  }}

  function hasQuantitySignal(root) {{
    if (!root || !root.querySelector) return false;
    if (root.querySelector('input[name*="quantity"], input[class*="qty"], input[class*="quantity"], .cart-item-qty-input, [class*="cart-item-qty"] input, [data-quantity]')) return true;
    var text = (root.innerText || root.textContent || '').replace(/\\s+/g, ' ').trim();
    return /(?:^|\\s)[+-](?:\\s|$)/.test(text) || /(?:x|\\u00d7)\\s*\\d{{1,6}}/i.test(text) || /Qty\\s*:?\\s*\\d{{1,6}}/i.test(text);
  }}

  function cartItemRootForLink(link, handle) {{
    var node = link;
    var fallback = link.parentElement || link;
    for (var depth = 0; node && node !== document.body && depth < 10; depth++) {{
      var handles = uniqueProductHandles(node);
      if (handles.length > 1) break;
      if (handles.length === 1 && handles[0] === handle) {{
        fallback = node;
        if (hasQuantitySignal(node)) return node;
      }}
      node = node.parentElement;
    }}
    return fallback;
  }}

  function readCartFromDom() {{
    var links = Array.prototype.slice.call(document.querySelectorAll('a[href*="/products/"]'));
    var byKey = {{}};
    var items = [];
    links.forEach(function (link) {{
      var handle = handleFromHref(link.getAttribute('href') || link.href || '');
      if (!handle) return;
      var root = cartItemRootForLink(link, handle);
      var item = normalizeItem({{
        product_handle: handle,
        name: (link.innerText || link.textContent || '').trim() || handle,
        quantity: qtyFromElement(root)
      }});
      if (item && item.product_handle) {{
        var key = item.product_handle + '::' + (item.variant_id || '');
        if (byKey[key]) {{
          byKey[key].qty = Math.max(byKey[key].qty || 1, item.qty || 1);
        }} else {{
          byKey[key] = item;
          items.push(item);
        }}
      }}
    }});
    if (items.length) report('cart_dom', String(items.length));
    return items;
  }}

  function selectedValue(form, selectors) {{
    if (!form || !form.querySelector) return '';
    for (var i = 0; i < selectors.length; i++) {{
      var el = form.querySelector(selectors[i]);
      if (el && el.value) return el.value;
    }}
    return '';
  }}

  function readEmbeddedProduct() {{
    var scripts = document.querySelectorAll('script[type="application/json"], script[type="application/ld+json"]');
    for (var i = 0; i < scripts.length; i++) {{
      var text = (scripts[i].textContent || '').trim();
      if (!text || text.indexOf('"product"') < 0 || text.indexOf('"variants"') < 0) continue;
      try {{
        var data = JSON.parse(text);
        if (data && data.product && data.product.variants) return data.product;
        if (data && data.data && data.data.product && data.data.product.variants) return data.data.product;
      }} catch (_) {{
        var start = text.indexOf('{{');
        var end = text.lastIndexOf('}}');
        if (start >= 0 && end > start) {{
          try {{
            var sliced = JSON.parse(text.slice(start, end + 1));
            if (sliced && sliced.product && sliced.product.variants) return sliced.product;
          }} catch (__) {{}}
        }}
      }}
    }}
    return null;
  }}

  function readProductGlobals() {{
    var embedded = readEmbeddedProduct();
    if (embedded) return embedded;
    var candidates = [
      window.product,
      window.Product,
      window.__PRODUCT__,
      window.__INITIAL_STATE__ && window.__INITIAL_STATE__.product,
      window.__INITIAL_STATE__ && window.__INITIAL_STATE__.productDetail && window.__INITIAL_STATE__.productDetail.product,
      window.Shoplazza && window.Shoplazza.product
    ];
    for (var i = 0; i < candidates.length; i++) {{
      if (candidates[i]) return candidates[i];
    }}
    return {{}};
  }}

  function readBuyNowItem(target) {{
    var form = target && target.closest && target.closest('form');
    var product = readProductGlobals();
    var params = new URLSearchParams(window.location.search);
    var variantId = selectedValue(form, [
      'input[name="variant_id"]',
      'input[name="variantId"]',
      'input[name="id"]:checked',
      'select[name="id"]',
      'input[name="id"]'
    ]) || params.get('variant') || '';
    var qty = selectedValue(form, ['input[name="quantity"]', 'input[name="qty"]']) || '1';
    var variants = product.variants || [];
    var variant = null;
    if (Array.isArray(variants) && variantId) {{
      variant = variants.find(function (v) {{ return String(pick(v, 'id', 'variant_id', 'variantId')) === String(variantId); }});
    }}
    if (!variant && Array.isArray(variants) && variants.length === 1) variant = variants[0];
    if (!variantId && variant) variantId = pick(variant, 'id', 'variant_id', 'variantId');
    var item = {{
      product_id: selectedValue(form, ['input[name="product_id"]', 'input[name="productId"]']) || pick(product, 'id', 'product_id', 'productId'),
      variant_id: variantId || pick(variant || {{}}, 'id', 'variant_id', 'variantId'),
      quantity: qty,
      product: product,
      variant: variant || {{}},
      title: pick(product, 'title', 'name'),
      image: firstImage({{}}, product, variant || {{}})
    }};
    var normalized = normalizeItem(item);
    return normalized && (normalized.product_id || normalized.product_handle || normalized.variant_id) ? normalized : null;
  }}

  function syncCartSession(items, reason, mode, cartSnapshot) {{
    items = items || [];
    if (cartSnapshot) cartSnapshotCache = cartSnapshot;
    return fetch(CART_SESSION_URL, {{
      method: 'POST',
      mode: 'cors',
      credentials: 'omit',
      headers: {{
        'Accept': 'application/json',
        'Content-Type': 'application/json'
      }},
      body: JSON.stringify({{
        branch: BRANCH_SLUG,
        cart_session_id: cartSessionId,
        items: items,
        cart_snapshot: cartSnapshot || cartSnapshotCache || null,
        mode: mode || 'replace',
        source: reason || 'storefront',
        return_url: storeReturnUrl()
      }})
    }}).then(function (r) {{
      return r.json().catch(function () {{ return {{}}; }}).then(function (data) {{
        if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status));
        cartSessionId = data.cart_session_id || '';
        cartSessionCount = parseInt(data.count || 0, 10) || 0;
        checkoutStartUrl = data.checkout_start_url || '';
        lastCartSyncAt = Date.now();
        try {{
          if (cartSessionId) {{
            localStorage.setItem(CART_SESSION_STORAGE_KEY, cartSessionId);
          }} else {{
            localStorage.removeItem(CART_SESSION_STORAGE_KEY);
          }}
        }} catch (_) {{}}
        report('cart_session_' + (reason || 'sync'), String(cartSessionCount || (items && items.length) || 0));
        return data;
      }});
    }}).catch(function (err) {{
      report('cart_session_error', err && err.message ? err.message : 'unknown');
      return null;
    }});
  }}

  function refreshCartCacheFromDom(reason) {{
    setTimeout(function () {{
      var items = readCartFromDom();
      if (items.length) {{
        rememberItems(items, reason || 'dom_refresh');
      }}
    }}, 180);
  }}

  function readOfficialCartApi() {{
    var root = shoplazzaRouteRoot();
    var base = root ? root.replace(/\\/$/, '') : '';
    var urls = [base + '/api/cart', base + '/cart.js', base + '/cart.json'];
    var seen = {{}};
    urls = urls.filter(function (url) {{
      if (seen[url]) return false;
      seen[url] = true;
      return true;
    }});
    function tryRead(index) {{
      if (index >= urls.length) return Promise.resolve([]);
      return fetchJson(urls[index], 6500).then(function (data) {{
      var items = normalizeCart(data);
      var cartSnapshot = normalizeCartSnapshot(data);
        if (items.length) {{
          rememberItems(items, 'official_cart_api');
          return syncCartSession(items, 'official_cart_api', 'replace', cartSnapshot).then(function () {{
            return items;
          }});
        }}
        return tryRead(index + 1);
      }}).catch(function () {{
        return tryRead(index + 1);
      }});
    }}
    return tryRead(0).then(function (items) {{
      if (items.length) return items;
      try {{ sessionStorage.removeItem('__zfShoplazzaCart_' + BRANCH_SLUG); }} catch (_) {{}}
      cartCache = [];
      cartCacheAt = Date.now();
      return [];
    }});
  }}

  function rememberItems(items, reason) {{
    items = items || [];
    cartCache = items;
    cartCacheAt = Date.now();
    try {{
      if (items.length) {{
        sessionStorage.setItem('__zfShoplazzaCart_' + BRANCH_SLUG, JSON.stringify({{ at: cartCacheAt, items: items }}));
      }} else {{
        sessionStorage.removeItem('__zfShoplazzaCart_' + BRANCH_SLUG);
      }}
    }} catch (_) {{}}
    report('cart_cache_' + (reason || 'set'), String(items.length));
  }}

  function readServerCartSession() {{
    if (!cartSessionId) {{
      serverCartHydrated = false;
      return Promise.resolve([]);
    }}
    return fetch(CART_SESSION_URL + '/' + encodeURIComponent(cartSessionId), {{
      method: 'GET',
      mode: 'cors',
      credentials: 'omit',
      headers: {{ 'Accept': 'application/json' }}
    }}).then(function (r) {{
      if (!r.ok) {{
        if (r.status === 404 || r.status === 410) {{
          cartSessionId = '';
          serverCartHydrated = false;
          try {{ localStorage.removeItem(CART_SESSION_STORAGE_KEY); }} catch (_) {{}}
        }}
        return [];
      }}
      return r.json().catch(function () {{ return {{}}; }});
    }}).then(function (data) {{
      var items = data && Array.isArray(data.items) ? data.items : [];
      if (data && data.cart_snapshot) cartSnapshotCache = data.cart_snapshot;
      if (data && data.checkout_start_url) checkoutStartUrl = data.checkout_start_url;
      serverCartHydrated = !!items.length;
      cartSessionCount = parseInt((data && data.count) || items.length || 0, 10) || 0;
      if (data && data.cart_session_id) cartSessionId = data.cart_session_id;
      if (cartSessionCount > 0) lastCartSyncAt = Date.now();
      if (items.length) rememberItems(items, 'server_session');
      return items;
    }}).catch(function () {{
      serverCartHydrated = false;
      return [];
    }});
  }}

  function bootstrapServerCart(reason) {{
    readOfficialCartApi().then(function (items) {{
      if (items.length || !cartSessionId) return;
      readServerCartSession();
    }});
  }}

  function installCartRequestHooks() {{
    if (window.__zfCartHooksInstalled) return;
    window.__zfCartHooksInstalled = true;
    if (window.fetch) {{
      var nativeFetch = window.fetch;
      window.fetch = function (input, init) {{
        var url = typeof input === 'string' ? input : (input && input.url) || '';
        var method = (init && init.method) || (input && input.method) || 'GET';
        var body = init && init.body;
        var kind = cartUrlKind(url, method);
        var requestItems = kind ? parseBodyItems(body) : [];
        if (kind === 'delete' || kind === 'change') {{
          var urlItem = itemFromCartApiUrl(url, 0);
          if (urlItem) requestItems = [urlItem];
        }}
        return nativeFetch.apply(this, arguments).then(function (response) {{
          if (kind) {{
            try {{
              response.clone().json().then(function (data) {{
                handleCartNetwork(kind, requestItems, data);
              }}).catch(function () {{
                if (requestItems.length) handleCartNetwork(kind, requestItems, null);
              }});
            }} catch (_) {{
              if (requestItems.length) handleCartNetwork(kind, requestItems, null);
            }}
          }}
          return response;
        }});
      }};
    }}
    if (window.XMLHttpRequest) {{
      var NativeXHR = window.XMLHttpRequest;
      var nativeOpen = NativeXHR.prototype.open;
      var nativeSend = NativeXHR.prototype.send;
      NativeXHR.prototype.open = function (method, url) {{
        this.__zfCartMethod = method || 'GET';
        this.__zfCartKind = cartUrlKind(url, method);
        this.__zfCartUrl = url;
        return nativeOpen.apply(this, arguments);
      }};
      NativeXHR.prototype.send = function (body) {{
        var xhr = this;
        var kind = xhr.__zfCartKind;
        var requestItems = kind ? parseBodyItems(body) : [];
        if (kind === 'delete' || kind === 'change') {{
          var urlItem = itemFromCartApiUrl(xhr.__zfCartUrl, 0);
          if (urlItem) requestItems = [urlItem];
        }}
        if (kind) {{
          xhr.addEventListener('load', function () {{
            try {{
              var data = xhr.responseText ? JSON.parse(xhr.responseText) : null;
              handleCartNetwork(kind, requestItems, data);
            }} catch (_) {{
              if (requestItems.length) handleCartNetwork(kind, requestItems, null);
            }}
          }});
        }}
        return nativeSend.apply(this, arguments);
      }};
    }}
    report('cart_hooks_installed', 'fetch_xhr');
  }}

  function readStoredCart() {{
    try {{
      var raw = sessionStorage.getItem('__zfShoplazzaCart_' + BRANCH_SLUG);
      if (!raw) return [];
      var data = JSON.parse(raw);
      if (!data || !Array.isArray(data.items) || Date.now() - (data.at || 0) > 30 * 60 * 1000) return [];
      return data.items;
    }} catch (_) {{
      return [];
    }}
  }}

  function cacheCurrentProduct(reason, target) {{
    var item = readBuyNowItem(target || document.body);
    if (item && (item.product_id || item.product_handle)) {{
      var key = (item.product_id || item.product_handle || '') + '::' + (item.variant_id || '');
      if (key && key === lastProductSyncKey && Date.now() - lastProductSyncAt < 650) return;
      lastProductSyncKey = key;
      lastProductSyncAt = Date.now();
      rememberItems([item], reason || 'product');
    }}
  }}

  function isAddToCartTarget(el) {{
    if (!el || !isActionCandidate(el)) return false;
    var cls = ((el.className || '') + '').toLowerCase();
    var name = ((el.getAttribute && el.getAttribute('name')) || '').toLowerCase();
    var text = ((el.innerText || el.textContent || el.value || el.getAttribute('aria-label') || '') + '').replace(/\\s+/g, ' ').trim().toLowerCase();
    return name === 'add' || cls.indexOf('add-to-cart') >= 0 || cls.indexOf('atc') >= 0 || text.indexOf('add to cart') >= 0 || text.indexOf('\\u52a0\\u5165\\u8d2d\\u7269\\u8f66') >= 0;
  }}

  function isCartMutationTarget(el) {{
    if (!el || !el.tagName) return false;
    var cls = ((el.className || '') + '').toLowerCase();
    var text = ((el.innerText || el.textContent || el.value || el.getAttribute && el.getAttribute('aria-label') || '') + '').replace(/\\s+/g, ' ').trim().toLowerCase();
    return cls.indexOf('cart-item-qty') >= 0 ||
      cls.indexOf('qty') >= 0 ||
      cls.indexOf('quantity') >= 0 ||
      text === '+' ||
      text === '-' ||
      text.indexOf('increase') >= 0 ||
      text.indexOf('decrease') >= 0;
  }}

  function readGlobalCart() {{
    var candidates = [
      window.Shoplazza && window.Shoplazza.cart,
      window.ShoplazzaCart,
      window.__SHOPLAZZA_CART__,
      window.__INITIAL_STATE__ && window.__INITIAL_STATE__.cart,
      window.__INITIAL_STATE__ && window.__INITIAL_STATE__.checkout && window.__INITIAL_STATE__.checkout.cart
    ];
    for (var i = 0; i < candidates.length; i++) {{
      var items = normalizeCart(candidates[i]);
      if (items.length) return Promise.resolve(items);
    }}
    var domItems = readCartFromDom();
    if (domItems.length) return Promise.resolve(domItems);
    var stored = readStoredCart();
    if (stored.length) return Promise.resolve(stored);
    return Promise.resolve([]);
  }}

  function withTimeout(promise, ms, label) {{
    var timer;
    var timeout = new Promise(function (_, reject) {{
      timer = setTimeout(function () {{ reject(new Error((label || 'request') + ' timeout')); }}, ms);
    }});
    return Promise.race([promise, timeout]).then(function (value) {{
      clearTimeout(timer);
      return value;
    }}, function (err) {{
      clearTimeout(timer);
      throw err;
    }});
  }}

  function fetchJson(url, timeoutMs) {{
    return withTimeout(fetch(url, {{
      credentials: 'same-origin',
      headers: {{ 'Accept': 'application/json' }}
    }}), timeoutMs || 6500, url).then(function (r) {{
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    }});
  }}

  function readCart() {{
    return readOfficialCartApi().then(function (items) {{
      if (items.length) return items;
      if (cartSessionId) {{
        return readServerCartSession().then(function (serverItems) {{
          if (serverItems.length) return serverItems;
          return readGlobalCart().then(function (fallbackItems) {{
            if (!fallbackItems.length) return [];
            rememberItems(fallbackItems, 'fallback_cart');
            return syncCartSession(fallbackItems, 'fallback_checkout', 'replace', cartSnapshotCache).then(function () {{
              return fallbackItems;
            }});
          }});
        }});
      }}
      return readGlobalCart().then(function (fallbackItems) {{
        if (!fallbackItems.length) return [];
        rememberItems(fallbackItems, 'fallback_cart');
        return syncCartSession(fallbackItems, 'fallback_checkout', 'replace', cartSnapshotCache).then(function () {{
          return fallbackItems;
        }});
      }});
    }});
  }}

  function readCartWithRetry(maxAttempts, delayMs) {{
    maxAttempts = maxAttempts || 3;
    delayMs = delayMs || 450;
    function attempt(n) {{
      return readCart().then(function (items) {{
        if (items.length) return items;
        if (n >= maxAttempts) return [];
        return new Promise(function (resolve) {{
          setTimeout(function () {{ resolve(attempt(n + 1)); }}, delayMs);
        }});
      }});
    }}
    return attempt(1);
  }}

  function warmCart() {{
    readCart().catch(function () {{}});
  }}

  function showCheckoutOverlay() {{
    if (document.getElementById('zf-checkout-overlay')) return;
    checkoutOverlayShownAt = Date.now();
    var style = document.getElementById('zf-checkout-overlay-style');
    if (!style) {{
      style = document.createElement('style');
      style.id = 'zf-checkout-overlay-style';
      style.textContent =
        '#zf-checkout-overlay{{position:fixed;inset:0;z-index:2147483647;background:rgba(255,255,255,.72);display:flex;align-items:center;justify-content:center;}}' +
        '#zf-checkout-overlay .zf-spinner{{width:42px;height:42px;border-radius:999px;border:3px solid #e5e7eb;border-top-color:#111827;animation:zfspin .75s linear infinite;}}' +
        '@keyframes zfspin{{to{{transform:rotate(360deg);}}}}';
      document.head.appendChild(style);
    }}
    var overlay = document.createElement('div');
    overlay.id = 'zf-checkout-overlay';
    overlay.innerHTML = '<div class="zf-spinner" aria-label="Loading"></div>';
    document.body.appendChild(overlay);
  }}

  function hideCheckoutOverlay() {{
    checkoutOverlayShownAt = 0;
    var overlay = document.getElementById('zf-checkout-overlay');
    if (overlay) overlay.remove();
  }}

  function resetCheckoutUi() {{
    checkoutInFlight = false;
    hideCheckoutOverlay();
  }}

  function installOverlayRecoveryHooks() {{
    if (window.__zfOverlayRecoveryInstalled) return;
    window.__zfOverlayRecoveryInstalled = true;
    window.addEventListener('pageshow', function () {{
      resetCheckoutUi();
    }});
    document.addEventListener('visibilitychange', function () {{
      if (document.visibilityState === 'visible') resetCheckoutUi();
    }});
    window.addEventListener('focus', function () {{
      if (checkoutOverlayShownAt && Date.now() - checkoutOverlayShownAt > 3000) resetCheckoutUi();
    }});
  }}

  function showCheckoutError(message) {{
    resetCheckoutUi();
    var old = document.getElementById('zf-checkout-error');
    if (old) old.remove();
    var box = document.createElement('div');
    box.id = 'zf-checkout-error';
    box.textContent = message;
    box.style.cssText = 'position:fixed;left:50%;bottom:24px;transform:translateX(-50%);z-index:2147483647;max-width:420px;width:calc(100vw - 40px);padding:13px 16px;border-radius:14px;background:#111827;color:#fff;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Arial,sans-serif;font-size:13px;line-height:1.45;text-align:center;box-shadow:0 18px 50px rgba(17,24,39,.22);';
    document.body.appendChild(box);
    setTimeout(function () {{ box.remove(); }}, 4200);
  }}

  function createCheckoutSession(items) {{
    report('session_start', String(items.length));
    return withTimeout(fetch(SESSION_URL, {{
      method: 'POST',
      mode: 'cors',
      credentials: 'omit',
      headers: {{
        'Accept': 'application/json',
        'Content-Type': 'application/json'
      }},
      body: JSON.stringify({{
        branch: BRANCH_SLUG,
        items: items,
        cart_snapshot: cartSnapshotCache || null,
        source: 'shoplazza_cart',
        return_url: storeReturnUrl()
      }})
    }}), 12000, 'checkout session').then(function (r) {{
      return r.json().catch(function () {{ return {{}}; }}).then(function (data) {{
        if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status));
        report('session_ok', data.session_id || '');
        return data;
      }});
    }});
  }}

  function redirectWithFallback(url, eventName, detail) {{
    if (!url) return false;
    var startedHref = window.location.href;
    report(eventName || 'redirect', detail || url);
    try {{ window.location.assign(url); }} catch (_) {{
      try {{ window.location.href = url; }} catch (__) {{}}
    }}
    setTimeout(function () {{
      try {{
        if (window.location.href !== url) window.location.href = url;
      }} catch (_) {{}}
    }}, 220);
    setTimeout(function () {{
      try {{ window.location.replace(url); }} catch (_) {{}}
    }}, 900);
    setTimeout(function () {{
      try {{
        if (document.visibilityState !== 'hidden' && window.location.href === startedHref) {{
          report('redirect_stalled', eventName || 'redirect');
          showCheckoutError('Checkout did not open. Please tap the checkout button again.');
        }}
      }} catch (_) {{}}
    }}, 3500);
    return true;
  }}

  function createCheckoutSessionAndRedirect(items, fallbackOptions) {{
    report('session_direct_start', String((items || []).length));
    return createCheckoutSession(items).then(function (data) {{
      var url = data && (data.checkout_url || (CHECKOUT_URL + '?session=' + encodeURIComponent(data.session_id || '')));
      if (!url) throw new Error('checkout url missing');
      redirectWithFallback(url, 'session_direct_redirect', data.session_id || '');
      return true;
    }}).catch(function (err) {{
      report('session_direct_error', err && err.message ? err.message : 'unknown');
      goCheckout(items, fallbackOptions || {{ useCartSession: false }});
      return false;
    }});
  }}

  function goCheckout(items, options) {{
    options = options || {{}};
    if (options.useCartSession !== false && cartSessionId && goCheckoutBySession()) return;
    report('start_redirect', String(items.length));
    var form = document.createElement('form');
    form.setAttribute('data-zf-checkout-start', '1');
    form.method = 'POST';
    form.action = START_URL;
    form.style.display = 'none';
    var itemsInput = document.createElement('input');
    itemsInput.type = 'hidden';
    itemsInput.name = 'items';
    itemsInput.value = JSON.stringify(items);
    var returnInput = document.createElement('input');
    returnInput.type = 'hidden';
    returnInput.name = 'return_url';
    returnInput.value = storeReturnUrl();
    form.appendChild(itemsInput);
    form.appendChild(returnInput);
    if (options.useCartSession !== false && cartSessionId) {{
      var cartInput = document.createElement('input');
      cartInput.type = 'hidden';
      cartInput.name = 'cart_session';
      cartInput.value = cartSessionId;
      form.appendChild(cartInput);
    }}
    document.body.appendChild(form);
    form.submit();
  }}

  function goCheckoutBySession() {{
    if (!cartSessionId) return false;
    if (APP_PROXY_CHECKOUT_URL) {{
      var proxyUrl = APP_PROXY_CHECKOUT_URL +
        '?cart_session=' + encodeURIComponent(cartSessionId) +
        '&return_url=' + encodeURIComponent(storeReturnUrl());
      redirectWithFallback(proxyUrl, 'session_redirect_proxy', String(cartSessionCount || 0));
      return true;
    }}
    var url = checkoutStartUrl ||
      (START_URL + '?cart_session=' + encodeURIComponent(cartSessionId) +
        '&return_url=' + encodeURIComponent(storeReturnUrl()));
    redirectWithFallback(url, 'session_redirect', String(cartSessionCount || 0));
    return true;
  }}

  function handleCheckout(e, actionTarget) {{
    checkoutTraceId = String(Date.now()) + '-' + Math.random().toString(36).slice(2, 10);
    if (checkoutInFlight) {{
      if (e) {{
        e.preventDefault();
        e.stopPropagation();
        if (e.stopImmediatePropagation) e.stopImmediatePropagation();
      }}
      return;
    }}
    checkoutInFlight = true;
    if (e) {{
      e.preventDefault();
      e.stopPropagation();
      if (e.stopImmediatePropagation) e.stopImmediatePropagation();
    }}
    showCheckoutOverlay();
    report('intercept', describeElement(actionTarget || (e && e.target)));
    if ((e && isBuyNowTarget(e.target)) || isBuyNowTarget(actionTarget)) {{
      var buyNowItem = readBuyNowItem(actionTarget || e.target);
      if (buyNowItem && (buyNowItem.product_id || buyNowItem.product_handle)) {{
        createCheckoutSessionAndRedirect([buyNowItem], {{ useCartSession: false }});
        return;
      }}
    }}
    // Accuracy wins over speed here: a just-added item can reach Shoplazza's cart
    // API slightly after our hot cart session cache, so checkout must refresh first.
    readCartWithRetry(3, 450).then(function (items) {{
      report('cart_read', String(items.length));
      if (!items.length) {{
        showCheckoutError('Cart was not ready yet. Please wait a moment and try again.');
        return;
      }}
      syncCartSession(items, 'checkout', 'replace', cartSnapshotCache).then(function (data) {{
        if (data && data.cart_session_id && (parseInt(data.count || 0, 10) || items.length)) {{
          goCheckoutBySession();
          return;
        }}
        createCheckoutSessionAndRedirect(items, {{ useCartSession: !!(data && data.cart_session_id) }});
      }});
    }}).catch(function (err) {{
      report('cart_error', err && err.message ? err.message : 'unknown');
      showCheckoutError('Unable to read cart. Please refresh the cart page and try again.');
    }});
  }}

  window.__zfStartShoplazzaCheckout = function (source, actionTarget) {{
    try {{
      report('external_start', source || 'guard');
      handleCheckout(null, actionTarget || null);
      return true;
    }} catch (err) {{
      report('external_start_error', err && err.message ? err.message : 'unknown');
      resetCheckoutUi();
      return false;
    }}
  }};

  function describeElement(el) {{
    if (!el) return '';
    var tag = (el.tagName || el.nodeName || '').toLowerCase();
    var text = ((el.innerText || el.textContent || el.value || el.getAttribute && el.getAttribute('aria-label') || '') + '').replace(/\\s+/g, ' ').trim();
    var href = (el.getAttribute && (el.getAttribute('href') || el.getAttribute('action'))) || '';
    var cls = ((el.className || '') + '').replace(/\\s+/g, '.');
    return [tag, cls, href, text].join(' | ').slice(0, 260);
  }}

  function eventPath(e) {{
    if (e && e.composedPath) return e.composedPath();
    var path = [];
    var node = e && e.target;
    while (node) {{
      path.push(node);
      node = node.parentNode || node.host;
    }}
    path.push(window);
    return path;
  }}

  function elementInfo(el) {{
    if (!el || el === window || el === document) return '';
    var bits = [];
    try {{
      bits.push(el.innerText || el.textContent || '');
      bits.push(el.value || '');
      bits.push(el.id || '');
      bits.push((el.className || '') + '');
      bits.push(el.getAttribute && el.getAttribute('href') || '');
      bits.push(el.getAttribute && el.getAttribute('action') || '');
      bits.push(el.getAttribute && el.getAttribute('name') || '');
      bits.push(el.getAttribute && el.getAttribute('aria-label') || '');
      bits.push(el.getAttribute && el.getAttribute('data-checkout') || '');
      bits.push(el.getAttribute && el.getAttribute('data-buy-now') || '');
      bits.push(el.getAttribute && el.getAttribute('data-action') || '');
      bits.push(el.getAttribute && el.getAttribute('data-testid') || '');
      bits.push(el.getAttribute && el.getAttribute('data-test') || '');
    }} catch (_) {{}}
    return bits.join(' ').replace(/\\s+/g, ' ').toLowerCase();
  }}

  function checkoutTargetFromEvent(e) {{
    var path = eventPath(e);
    for (var i = 0; i < path.length; i++) {{
      var node = path[i];
      if (!isActionCandidate(node)) continue;
      if (isBuyNowTarget(node) || isCartCheckoutTarget(node)) return node;
    }}
    return null;
  }}

  function isActionCandidate(el) {{
    if (!el || el === window || el === document || !el.tagName) return false;
    var tag = (el.tagName || '').toLowerCase();
    var role = ((el.getAttribute && el.getAttribute('role')) || '').toLowerCase();
    if (tag === 'a' || tag === 'button' || tag === 'input' || role === 'button') return true;
    if (el.hasAttribute && (el.hasAttribute('data-checkout') || el.hasAttribute('data-buy-now'))) return true;
    var cls = ((el.className || '') + '').toLowerCase();
    return cls.indexOf('checkout') >= 0 ||
      cls.indexOf('cart-checkout') >= 0 ||
      cls.indexOf('buy-now') >= 0 ||
      cls.indexOf('buy_now') >= 0 ||
      cls.indexOf('buyitnow') >= 0 ||
      cls.indexOf('quick-buy') >= 0 ||
      cls.indexOf('quick_buy') >= 0 ||
      cls.indexOf('express-checkout') >= 0;
  }}

  function isCheckoutTarget(el) {{
    if (!el) return false;
    var info = elementInfo(el);
    var tag = (el.tagName || '').toLowerCase();
    var type = ((el.getAttribute && el.getAttribute('type')) || '').toLowerCase();
    var name = ((el.getAttribute && el.getAttribute('name')) || '').toLowerCase();
    var cls = ((el.className || '') + '').toLowerCase();
    var href = ((el.getAttribute && el.getAttribute('href')) || '').toLowerCase();
    var text = ((el.innerText || el.textContent || el.value || el.getAttribute && el.getAttribute('aria-label') || '') + '').replace(/\\s+/g, ' ').trim().toLowerCase();
    if (info.indexOf('add to cart') >= 0 || info.indexOf('\\u52a0\\u5165\\u8d2d\\u7269\\u8f66') >= 0 || cls.indexOf('quantity') >= 0 || cls.indexOf('qty') >= 0) return false;
    if ((tag === 'button' || tag === 'input') && (type === 'button' || type === 'submit' || !type)) {{
      if (name === 'checkout' || name === 'buy_now') return true;
      if (cls.indexOf('checkout') >= 0 || cls.indexOf('buy-now') >= 0 || cls.indexOf('buy_now') >= 0) return true;
      if (text === 'buy now' || text === 'buy it now' || text === 'quick buy' || text === 'checkout' || text === 'check out' || text === '\\u7acb\\u5373\\u8d2d\\u4e70' || text === '\\u5feb\\u901f\\u8d2d\\u4e70' || text === '\\u9a6c\\u4e0a\\u8d2d\\u4e70' || text === '\\u7ed3\\u8d26' || text === '\\u7ed3\\u7b97' || text === '\\u4ed8\\u6b3e') return true;
      if (text.indexOf('proceed to checkout') >= 0 || text.indexOf('secure checkout') >= 0 || text.indexOf('express checkout') >= 0) return true;
      return false;
    }}
    if (tag === 'a') {{
      if (href.indexOf('/checkout') >= 0 || href.indexOf('checkout') >= 0) return true;
      return false;
    }}
    if (el.hasAttribute && (el.hasAttribute('data-checkout') || el.hasAttribute('data-buy-now'))) return true;
    return info.indexOf('/checkout') >= 0 ||
      info.indexOf(' checkout') >= 0 ||
      info.indexOf('check out') >= 0 ||
      info.indexOf('secure checkout') >= 0 ||
      info.indexOf('express checkout') >= 0 ||
      info.indexOf('quick buy') >= 0 ||
      info.indexOf('buy it now') >= 0 ||
      info.indexOf('proceed to checkout') >= 0 ||
      info.indexOf('complete order') >= 0 ||
      info.indexOf('\\u53bb\\u7ed3\\u8d26') >= 0 ||
      info.indexOf('\\u7ed3\\u8d26') >= 0 ||
      info.indexOf('\\u7ed3\\u7b97') >= 0 ||
      info.indexOf('\\u7acb\\u5373\\u8d2d\\u4e70') >= 0 ||
      info.indexOf('\\u5feb\\u901f\\u8d2d\\u4e70') >= 0 ||
      info.indexOf('\\u4ed8\\u6b3e') >= 0;
  }}

  function isBuyNowTarget(el) {{
    if (!el) return false;
    if (!isActionCandidate(el)) return false;
    var text = ((el.innerText || el.textContent || el.value || el.getAttribute('aria-label') || '') + '').replace(/\\s+/g, ' ').trim().toLowerCase();
    var name = ((el.getAttribute && el.getAttribute('name')) || '').toLowerCase();
    var cls = ((el.className || '') + '').toLowerCase();
    var info = elementInfo(el);
    return name === 'buy_now' ||
      cls.indexOf('buy-now') >= 0 ||
      cls.indexOf('buy_now') >= 0 ||
      cls.indexOf('buyitnow') >= 0 ||
      cls.indexOf('quick-buy') >= 0 ||
      cls.indexOf('quick_buy') >= 0 ||
      text.indexOf('buy now') >= 0 ||
      text.indexOf('buy it now') >= 0 ||
      text.indexOf('quick buy') >= 0 ||
      text.indexOf('\\u7acb\\u5373\\u8d2d\\u4e70') >= 0 ||
      text.indexOf('\\u5feb\\u901f\\u8d2d\\u4e70') >= 0 ||
      info.indexOf('buy now') >= 0 ||
      info.indexOf('buy it now') >= 0 ||
      info.indexOf('quick buy') >= 0 ||
      info.indexOf('\\u7acb\\u5373\\u8d2d\\u4e70') >= 0 ||
      info.indexOf('\\u5feb\\u901f\\u8d2d\\u4e70') >= 0;
  }}

  function isCartCheckoutTarget(el) {{
    if (!el || !isActionCandidate(el)) return false;
    var tag = (el.tagName || '').toLowerCase();
    var role = ((el.getAttribute && el.getAttribute('role')) || '').toLowerCase();
    var href = ((el.getAttribute && el.getAttribute('href')) || '').toLowerCase();
    var name = ((el.getAttribute && el.getAttribute('name')) || '').toLowerCase();
    var cls = ((el.className || '') + '').toLowerCase();
    var text = ((el.innerText || el.textContent || el.value || el.getAttribute('aria-label') || '') + '').replace(/\\s+/g, ' ').trim().toLowerCase();
    if (text.indexOf('add to cart') >= 0 || text.indexOf('\\u52a0\\u5165\\u8d2d\\u7269\\u8f66') >= 0) return false;
    if (cls.indexOf('quantity') >= 0 || cls.indexOf('qty') >= 0) return false;
    if (name === 'checkout') return true;
    if (tag === 'a' && href.indexOf('checkout') >= 0) return true;
    if (tag === 'button' || tag === 'input' || role === 'button') {{
      if (cls.indexOf('checkout-btn') >= 0 || cls.indexOf('checkout') >= 0) return true;
      if (text === 'checkout' || text === 'check out' || text === '\\u7ed3\\u8d26' || text === '\\u7ed3\\u7b97' || text === '\\u53bb\\u7ed3\\u8d26' || text === '\\u4ed8\\u6b3e') return true;
      if (text.indexOf('proceed to checkout') >= 0 || text.indexOf('secure checkout') >= 0 || text.indexOf('express checkout') >= 0) return true;
    }}
    return false;
  }}

  document.addEventListener('click', function (e) {{
    var target = checkoutTargetFromEvent(e);
    if (target) {{
      report('click_match', describeElement(target));
      handleCheckout(e, target);
      return;
    }}
    var addTarget = null;
    var path = eventPath(e);
    for (var i = 0; i < path.length; i++) {{
      if (isAddToCartTarget(path[i])) {{
        addTarget = path[i];
        break;
      }}
    }}
    if (addTarget) {{
      cacheCurrentProduct('add_click', addTarget);
      return;
    }}
  }}, true);

  document.addEventListener('pointerdown', function (e) {{
    var target = checkoutTargetFromEvent(e);
    if (target) {{
      report('pointer_match', describeElement(target));
      handleCheckout(e, target);
      return;
    }}
    var path = eventPath(e);
    for (var i = 0; i < path.length; i++) {{
      if (isAddToCartTarget(path[i])) {{
        cacheCurrentProduct('add_pointer', path[i]);
        break;
      }}
    }}
  }}, true);

  document.addEventListener('mousedown', function (e) {{
    if (window.PointerEvent) return;
    var target = checkoutTargetFromEvent(e);
    if (target) {{
      report('mouse_match', describeElement(target));
      handleCheckout(e, target);
    }}
  }}, true);

  document.addEventListener('touchstart', function (e) {{
    if (window.PointerEvent) return;
    var target = checkoutTargetFromEvent(e);
    if (target) {{
      report('touch_match', describeElement(target));
      handleCheckout(e, target);
    }}
  }}, true);

  document.addEventListener('submit', function (e) {{
    var form = e.target;
    if (!form || !form.querySelector) return;
    var action = (form.getAttribute('action') || '').toLowerCase();
    if (form.querySelector('[name="buy_now"]') || form.querySelector('[name="checkout"]') || action.indexOf('checkout') >= 0) {{
      handleCheckout(e, form);
    }}
  }}, true);

  document.addEventListener('keydown', function (e) {{
    if (e.key !== 'Enter' && e.key !== ' ') return;
    var target = checkoutTargetFromEvent(e);
    if (target) {{
      report('key_match', describeElement(target));
      handleCheckout(e, target);
    }}
  }}, true);

  function installCartKeepalive() {{
    if (window.__zfCartKeepaliveInstalled) return;
    window.__zfCartKeepaliveInstalled = true;
    setInterval(function () {{
      if (document.visibilityState !== 'visible') return;
      readOfficialCartApi().catch(function () {{}});
    }}, 15000);
    document.addEventListener('visibilitychange', function () {{
      if (document.visibilityState === 'visible') {{
        readOfficialCartApi().catch(function () {{}});
      }}
    }});
    report('cart_keepalive_installed', '15s');
  }}

  function isNativeCheckoutUrl(raw) {{
    try {{
      var url = new URL(String(raw || ''), window.location.origin);
      if (url.origin !== window.location.origin) return false;
      var path = url.pathname.toLowerCase();
      if (path.indexOf('checkout-start') >= 0) return false;
      return path.indexOf('/checkout') >= 0 || path === '/checkout';
    }} catch (_) {{
      var lower = String(raw || '').toLowerCase();
      return lower.indexOf('checkout') >= 0 && lower.indexOf('checkout-start') < 0;
    }}
  }}

  function interceptNativeCheckoutNavigation(source, target) {{
    report('native_nav_block', source || 'unknown');
    handleCheckout(null, target || document.activeElement || document.body);
  }}

  function patchCheckoutDom(root) {{
    root = root || document;
    if (!root.querySelectorAll) return;
    Array.prototype.slice.call(root.querySelectorAll('a[href]')).forEach(function (a) {{
      if (a.hasAttribute('data-zf-native-checkout')) return;
      var href = a.getAttribute('href') || '';
      if (!isNativeCheckoutUrl(href)) return;
      a.setAttribute('data-zf-native-checkout', '1');
      a.setAttribute('href', '#');
      a.addEventListener('click', function (e) {{
        handleCheckout(e, a);
      }}, true);
    }});
    Array.prototype.slice.call(root.querySelectorAll('form[action]')).forEach(function (form) {{
      if (form.hasAttribute('data-zf-native-checkout')) return;
      var action = (form.getAttribute('action') || '').toLowerCase();
      if (action.indexOf('checkout') < 0 && !form.querySelector('[name="checkout"]') && !form.querySelector('[name="buy_now"]')) return;
      form.setAttribute('data-zf-native-checkout', '1');
    }});
  }}

  function recoverNativeCheckoutPage() {{
    try {{
      var path = (window.location.pathname || '').toLowerCase();
      if (path.indexOf('/checkout') < 0 || path.indexOf('checkout-start') >= 0) return false;
      report('checkout_page_recover', path);
      handleCheckout(null, document.body);
      return true;
    }} catch (_) {{
      return false;
    }}
  }}

  function recoverBrokenAppProxyPage() {{
    try {{
      var path = (window.location.pathname || '').toLowerCase().replace(/\/+$/, '');
      if (path !== '/apps/zf-checkout') return false;
      report('app_proxy_404_recover', path);
      handleCheckout(null, document.body);
      return true;
    }} catch (_) {{
      return false;
    }}
  }}

  function installCheckoutNavigationGuard() {{
    if (window.__zfNavGuardInstalled) return;
    window.__zfNavGuardInstalled = true;
    try {{
      var loc = window.location;
      var nativeAssign = loc.assign.bind(loc);
      var nativeReplace = loc.replace.bind(loc);
      loc.assign = function (url) {{
        if (isNativeCheckoutUrl(url)) {{
          interceptNativeCheckoutNavigation('assign');
          return;
        }}
        return nativeAssign(url);
      }};
      loc.replace = function (url) {{
        if (isNativeCheckoutUrl(url)) {{
          interceptNativeCheckoutNavigation('replace');
          return;
        }}
        return nativeReplace(url);
      }};
      try {{
        var proto = Object.getPrototypeOf(loc);
        var hrefDesc = Object.getOwnPropertyDescriptor(proto, 'href') ||
          Object.getOwnPropertyDescriptor(loc, 'href');
        if (hrefDesc && hrefDesc.set) {{
          var nativeHrefSet = hrefDesc.set;
          Object.defineProperty(loc, 'href', {{
            configurable: true,
            enumerable: hrefDesc.enumerable !== false,
            get: hrefDesc.get ? function () {{ return hrefDesc.get.call(loc); }} : function () {{ return loc.toString(); }},
            set: function (url) {{
              if (isNativeCheckoutUrl(url)) {{
                interceptNativeCheckoutNavigation('href');
                return;
              }}
              nativeHrefSet.call(loc, url);
            }}
          }});
        }}
      }} catch (_) {{}}
    }} catch (_) {{}}
    var nativeOpen = window.open;
    if (typeof nativeOpen === 'function') {{
      window.open = function (url, name, features) {{
        if (isNativeCheckoutUrl(url)) {{
          interceptNativeCheckoutNavigation('window_open');
          return null;
        }}
        return nativeOpen.call(window, url, name, features);
      }};
    }}
    if (window.history && window.history.pushState) {{
      var nativePushState = window.history.pushState.bind(window.history);
      window.history.pushState = function (state, title, url) {{
        if (isNativeCheckoutUrl(url)) {{
          interceptNativeCheckoutNavigation('push_state');
          return;
        }}
        return nativePushState(state, title, url);
      }};
    }}
    if (window.history && window.history.replaceState) {{
      var nativeHistoryReplace = window.history.replaceState.bind(window.history);
      window.history.replaceState = function (state, title, url) {{
        if (isNativeCheckoutUrl(url)) {{
          interceptNativeCheckoutNavigation('replace_state');
          return;
        }}
        return nativeHistoryReplace(state, title, url);
      }};
    }}
    if (window.HTMLFormElement && HTMLFormElement.prototype) {{
      var nativeFormSubmit = HTMLFormElement.prototype.submit;
      HTMLFormElement.prototype.submit = function () {{
        var action = (this.getAttribute('action') || '').toLowerCase();
        if (this.getAttribute('data-zf-checkout-start') === '1' || action.indexOf('checkout-start') >= 0) {{
          return nativeFormSubmit.apply(this, arguments);
        }}
        if (action.indexOf('checkout') >= 0 || this.querySelector('[name="checkout"]') || this.querySelector('[name="buy_now"]')) {{
          interceptNativeCheckoutNavigation('form_submit', this);
          return;
        }}
        return nativeFormSubmit.apply(this, arguments);
      }};
    }}
    patchCheckoutDom(document);
    if (window.MutationObserver && document.documentElement) {{
      var patchTimer = null;
      new MutationObserver(function () {{
        if (patchTimer) return;
        patchTimer = setTimeout(function () {{
          patchTimer = null;
          patchCheckoutDom(document);
        }}, 120);
      }}).observe(document.documentElement, {{ childList: true, subtree: true }});
    }}
    report('nav_guard_installed', 'assign_replace_dom_history');
  }}

  function resumePendingCheckoutIntercept() {{
    var pending = false;
    try {{
      pending = window.__zfPendingCheckoutIntercept;
      if (!pending) return;
      window.__zfPendingCheckoutIntercept = false;
    }} catch (_) {{
      return;
    }}
    report('guard_pending_checkout', String(pending));
    handleCheckout(null, document.activeElement || document.body);
  }}

  function installSpzCartCheckoutHook() {{
    if (window.__zfSpzCartHookInstalled) return;
    window.__zfSpzCartHookInstalled = true;

    function patchCheckoutMethod(proto, tag) {{
      if (!proto || proto.__zfCheckoutPatched) return false;
      var nativeCheckout = proto.checkout;
      if (typeof nativeCheckout !== 'function') return false;
      proto.__zfCheckoutPatched = true;
      proto.checkout = function zfPatchedSpzCheckout() {{
        report('spz_cart_checkout', tag || 'spz-cart');
        handleCheckout(null, document.activeElement || document.body);
      }};
      return true;
    }}

    function hookDefinedTag(tag) {{
      try {{
        if (!window.customElements || !customElements.get) return;
        var Cls = customElements.get(tag);
        if (Cls && patchCheckoutMethod(Cls.prototype, tag)) {{
          report('spz_hook_active', tag);
        }}
      }} catch (_) {{}}
    }}

    if (window.customElements && customElements.whenDefined) {{
      ['spz-cart', 'spz-checkout'].forEach(function (tag) {{
        hookDefinedTag(tag);
        customElements.whenDefined(tag).then(function (Cls) {{
          if (Cls && patchCheckoutMethod(Cls.prototype, tag)) {{
            report('spz_hook_defined', tag);
          }}
        }}).catch(function () {{}});
      }});
    }}
    report('spz_cart_hook_installed', 'whenDefined');
  }}

  function bootCheckoutHardening() {{
    installOverlayRecoveryHooks();
    installCartRequestHooks();
    installCartKeepalive();
    installCheckoutNavigationGuard();
    installSpzCartCheckoutHook();
    resumePendingCheckoutIntercept();
    recoverBrokenAppProxyPage();
    recoverNativeCheckoutPage();
  }}

  if (document.readyState === 'loading') {{
    document.addEventListener('DOMContentLoaded', function () {{
      bootCheckoutHardening();
      bootstrapServerCart('dom_ready_bootstrap');
    }}, {{ once: true }});
  }} else {{
    bootCheckoutHardening();
    setTimeout(function () {{ bootstrapServerCart('startup_bootstrap'); }}, 120);
  }}
  // Checkout reads only the official Storefront Cart API; DOM/cache data is never priced.
}})();
"""
    resp = app.response_class(script, mimetype='application/javascript')
    resp.headers['Cache-Control'] = 'no-store'
    return resp

@app.route('/<path:path>')
def serve_static(path):
    # 阻止访问敏感文件
    blocked_paths = ['.env', '.git', 'sftp.json', 'config']
    if any(blocked in path.lower() for blocked in blocked_paths):
        return jsonify({'error': 'Forbidden'}), 403
    return send_from_directory('.', path)

@app.route('/api/v1/payment', methods=['POST'])
def payment():
    """支付接口（安全版本 - 带输入验证和订单记录）"""
    data = request.get_json()
    return _run_payment(data)


def _run_payment(data):
    """核心扣款引擎：被收银台页面 (/api/v1/payment) 和直连扣款 (/api/v1/h5/charge) 共用。
    入参 data 为已解析好的请求字典，结构与收银台页面提交一致。"""
    if not data:
        print("ERROR: No payment data received")
        return jsonify({'error': 'Invalid payment data'}), 400

    # 记录所有支付请求（用于调试）
    print(f"Payment request received from {request.remote_addr}")

    order_record = None  # 用于记录订单
    branch_record = None
    shoplazza_cart_summary = None
    checkout_session_record = None
    payment_provider_code = DEFAULT_PAYMENT_PROVIDER_CODE
    creds = {}
    merchant_id_val = ''
    provider_context = {}

    # ========== 服务器端输入验证 ==========
    try:
        order = data.get('order', {})
        payment_method = order.get('payment_method', {})
        payment_data = payment_method.get('payment_data', {})

        # 验证卡号
        card_number = payment_data.get('card_number', '')
        if not validate_card_number(card_number):
            return jsonify({'error': 'Invalid card number format'}), 400

        # 验证 CVV
        cvv = payment_data.get('cvv', '')
        if not validate_cvv(cvv):
            return jsonify({'error': 'Invalid CVV format'}), 400

        # 验证过期月份
        expiry_month = payment_data.get('expiry_month', '')
        if not validate_expiry_month(expiry_month):
            return jsonify({'error': 'Invalid expiry month'}), 400

        # 验证过期年份
        expiry_year = payment_data.get('expiry_year', '')
        if not validate_expiry_year(expiry_year, expiry_month):
            return jsonify({'error': 'Invalid or expired card expiry date'}), 400

        # 验证金额
        payment_amount = order.get('payment_amount', {})
        amount = payment_amount.get('value')
        if not validate_amount(amount):
            return jsonify({'error': 'Invalid payment amount'}), 400

        # 分部归属强制：所有支付必须挂在一个有效启用的分部下。
        # 不允许"野订单"——主域名 / 已关闭，API 直调也必须带 branch_slug。
        from branches import get_branch_by_slug, apply_fee_markup_for_branch
        # 防御纵深：优先 body，否则 fallback 到 cookie（由 /b/<slug>/ 路由种入）
        branch_slug = (data.get('branch_slug') or '').strip().lower()
        if not branch_slug:
            branch_slug = (request.cookies.get('branch_slug') or '').strip().lower()
        if not branch_slug:
            return jsonify({'error': 'Payment link required. Please use your dedicated checkout URL.'}), 400
        branch_record = get_branch_by_slug(branch_slug)
        if not branch_record or not branch_record.active:
            return jsonify({'error': 'Invalid or inactive payment link.'}), 400
        branch_id_val = branch_record.id
        try:
            payment_provider = get_payment_provider(getattr(branch_record, 'payment_provider_code', None))
            payment_provider_code = payment_provider.code
        except PaymentProviderError:
            return jsonify({'error': 'Invalid payment provider configured for this branch.'}), 400
        creds = get_provider_credentials(payment_provider_code)
        merchant_id_val = creds.get('merchant_id', '')

        # 店匠无头收银：金额必须由服务端重新读取店匠商品/variant 价格计算。
        # 成熟版优先使用服务端 checkout session；兼容旧版 URL items 回退。
        if branch_record.branch_type == 'shoplazza':
            from shoplazza_client import fetch_cart_summary

            checkout_session_id = (data.get('checkout_session_id') or data.get('session_id') or '').strip()
            if checkout_session_id:
                checkout_session_record = CheckoutSession.query.filter_by(token=checkout_session_id).first()
                if not checkout_session_record or checkout_session_record.branch_id != branch_record.id:
                    return jsonify({'error': 'Invalid checkout session'}), 400
                if checkout_session_record.status != 'open':
                    return jsonify({'error': f'Checkout session is {checkout_session_record.status}'}), 400
                if checkout_session_record.expires_at and checkout_session_record.expires_at < datetime.utcnow():
                    checkout_session_record.status = 'expired'
                    db.session.commit()
                    return jsonify({'error': 'Checkout session expired'}), 400
                session_items = checkout_session_record.raw_items()
                if not isinstance(session_items, list) or not session_items:
                    return jsonify({'error': 'Checkout session has no cart items'}), 400
                try:
                    previous_summary = checkout_session_record.cart_summary()
                    cart_summary = _refresh_summary_for_branch_rules(branch_record, previous_summary) if previous_summary.get('items') else fetch_cart_summary(branch_record, session_items)
                except ValueError as cart_err:
                    return jsonify({'error': str(cart_err)}), 400
                checkout_session_record.cart_summary_json = json.dumps(cart_summary, ensure_ascii=False)
                if not cart_summary.get('items'):
                    return jsonify({'error': 'Checkout session has no cart items'}), 400
            else:
                shoplazza_items = data.get('shoplazza_items') or []
                if not isinstance(shoplazza_items, list) or not shoplazza_items:
                    return jsonify({'error': 'Shoplazza cart items are required for checkout'}), 400
                if not all(isinstance(item, dict) and str(item.get('variant_id') or item.get('variantId') or '').strip() for item in shoplazza_items):
                    return jsonify({'error': 'Official cart data required. Please refresh the store page and try checkout again.'}), 400
                try:
                    cart_summary = fetch_cart_summary(branch_record, shoplazza_items, _safe_cart_snapshot(data.get('cart_snapshot') or {}))
                except ValueError as cart_err:
                    return jsonify({'error': str(cart_err)}), 400
            shoplazza_cart_summary = cart_summary
            amount = int(cart_summary['total_cents'])
            payment_amount['value'] = amount
            payment_amount['currency'] = cart_summary.get('currency') or payment_amount.get('currency', 'USD')
            order['payment_amount'] = payment_amount
            data['shoplazza_cart_summary'] = cart_summary
            if checkout_session_record:
                data['checkout_session_id'] = checkout_session_record.token

        h5_session_record = None
        if branch_record.branch_type == 'h5_app':
            h5_session_id = (data.get('h5_session_id') or data.get('h5_session') or '').strip()
            if not h5_session_id:
                return jsonify({'error': 'H5 payment session required'}), 400
            h5_session_record = H5PaymentSession.query.filter_by(token=h5_session_id).with_for_update().first()
            if not h5_session_record or h5_session_record.branch_id != branch_record.id:
                return jsonify({'error': 'Invalid H5 payment session'}), 400
            if h5_session_record.status != 'open':
                return jsonify({'error': f'H5 payment session is {h5_session_record.status}'}), 400
            if h5_session_record.expires_at and h5_session_record.expires_at < datetime.utcnow():
                h5_session_record.status = 'expired'
                db.session.commit()
                return jsonify({'error': 'H5 payment session expired'}), 400
            if h5_session_record.payment_order_id:
                previous_order = PaymentOrder.query.get(h5_session_record.payment_order_id)
                if previous_order and (
                    previous_order.status == 'SUCCEEDED'
                    or previous_order.requires_3ds
                    or previous_order.status in ('PENDING', 'PROCESSING', 'UNKNOWN', 'THREEDS_REQUIRED')
                ):
                    return jsonify({'error': 'H5 payment session already has a payment attempt'}), 409
                h5_session_record.merchant_order_id = _new_h5_merchant_order_id()
            amount = int(h5_session_record.amount_cents)
            payment_amount['value'] = amount
            payment_amount['currency'] = h5_session_record.currency
            order['payment_amount'] = payment_amount
            order['merchant_order_id'] = h5_session_record.merchant_order_id
            data['external_order_id'] = h5_session_record.external_order_id
            data['external_source'] = 'h5_app'
            data['h5_session_id'] = h5_session_record.token
            data['h5_items'] = h5_session_record.items()

        # 外部平台订单关联（店匠跳转收银台带过来的订单号）
        # 白名单字符 + 存原始值（渲染层 Jinja 自动转义），保证对账时订单号不被改写
        external_order_raw = (data.get('external_order_id') or '').strip()
        external_order_id_val = external_order_raw if re.match(r'^[A-Za-z0-9._\-]{1,128}$', external_order_raw) else None
        external_source_val = sanitize_text(str(data.get('external_source') or ''), 20) if external_order_id_val else None
        if external_source_val not in ('shoplazza', 'h5_app'):
            external_source_val = 'shoplazza' if external_order_id_val and branch_record.branch_type == 'shoplazza' else 'h5_app' if external_order_id_val and branch_record.branch_type == 'h5_app' else None

        # 应用费率（分部独立费率；无分部回退全局）
        base_cents, fee_cents, total_cents = apply_fee_markup_for_branch(amount, branch_id_val)
        if fee_cents > 0:
            # 改写订单金额，让网关按 total 扣款
            payment_amount['value'] = total_cents
            order['payment_amount'] = payment_amount
            print(f"FEE_MARKUP: base={base_cents} + fee={fee_cents} → total={total_cents}")

        # 清理文本输入
        if 'card_holder_name' in payment_data:
            holder_name = payment_data['card_holder_name']
            if 'first_name' in holder_name:
                holder_name['first_name'] = sanitize_text(holder_name['first_name'], 50)
            if 'last_name' in holder_name:
                holder_name['last_name'] = sanitize_text(holder_name['last_name'], 50)
            if not holder_name.get('full_name'):
                holder_name['full_name'] = sanitize_text(
                    f"{holder_name.get('first_name', '')} {holder_name.get('last_name', '')}".strip(),
                    120,
                )
        if 'requires_3ds' not in payment_data:
            payment_data['requires_3ds'] = False

        # 清理地址信息
        if 'billing_address' in payment_data:
            addr = payment_data['billing_address']
            for key in ['address1', 'city', 'state', 'zip_code']:
                if key in addr:
                    addr[key] = sanitize_text(addr[key], 100)
            if not payment_data.get('country'):
                payment_data['country'] = sanitize_text(str(addr.get('country') or ''), 10)
        if not payment_data.get('country') and isinstance(order.get('shipping'), dict):
            ship_addr = order.get('shipping', {}).get('shipping_address') or {}
            payment_data['country'] = sanitize_text(str(ship_addr.get('country') or 'US'), 10)

        if 'shipping' in order:
            shipping = order['shipping']
            shipping_name = shipping.get('shipping_name') or {}
            if isinstance(shipping_name, dict) and not shipping_name.get('full_name'):
                shipping_name['full_name'] = sanitize_text(
                    f"{shipping_name.get('first_name', '')} {shipping_name.get('last_name', '')}".strip(),
                    120,
                )
            if 'email' in shipping:
                shipping['email'] = sanitize_text(shipping['email'], 100)
            if 'phone' in shipping:
                shipping['phone'] = sanitize_text(shipping['phone'], 20)

    except Exception as e:
        return jsonify({'error': 'Invalid request format'}), 400

    # 获取客户端IP
    client_ip = request.headers.get('X-Forwarded-For', request.remote_addr) or '0.0.0.0'
    if ',' in client_ip:
        client_ip = client_ip.split(',')[0].strip()

    # 构建 env 数据
    frontend_env = data.get('env', {})
    frontend_browser = frontend_env.get('browser_info', {}) if isinstance(frontend_env, dict) else {}
    env_data = {
        'terminal_type': 'WEB',
        'client_ip': client_ip,
        'browser_info': {
            'user_agent': sanitize_text(str(frontend_browser.get('user_agent') or request.headers.get('User-Agent') or 'Mozilla/5.0'), 300),
            'accept_header': sanitize_text(str(frontend_browser.get('accept_header') or request.headers.get('Accept') or ''), 300),
            'accept_language': sanitize_text(str(frontend_browser.get('accept_language') or request.headers.get('Accept-Language') or ''), 120),
            'language': sanitize_text(str(frontend_browser.get('language') or ''), 40),
            'color_depth': sanitize_text(str(frontend_browser.get('color_depth') or ''), 20),
            'screen_height': sanitize_text(str(frontend_browser.get('screen_height') or ''), 20),
            'screen_width': sanitize_text(str(frontend_browser.get('screen_width') or ''), 20),
            'time_zone_offset': sanitize_text(str(frontend_browser.get('time_zone_offset') or ''), 20),
            'java_enabled': bool(frontend_browser.get('java_enabled', False)),
            'java_script_enabled': bool(frontend_browser.get('java_script_enabled', True)),
            'javascript_enabled': True,
        }
    }

    # 构建请求 payload
    payload = {
        'merchant_id': merchant_id_val,
        'env': env_data,
        'order': order,
        'redirect_url': data.get('redirect_url', '')
    }
    provider_items = []
    provider_shipping_cents = 0
    if isinstance(shoplazza_cart_summary, dict):
        provider_items = shoplazza_cart_summary.get('items') or []
        provider_shipping_cents = int(shoplazza_cart_summary.get('shipping_cents') or 0)
    elif isinstance(data.get('h5_items'), list):
        provider_items = data.get('h5_items') or []
    provider_context = {
        'branch_slug': getattr(branch_record, 'slug', ''),
        'branch_type': getattr(branch_record, 'branch_type', ''),
        'items': provider_items,
        'shipping_cents': provider_shipping_cents,
        'public_base_url': _public_base_url(),
        'notify_url': _public_base_url().rstrip('/') + '/payment-webhook',
        'host': request.host.split(':', 1)[0],
        'client_ip': client_ip,
    }

    # 创建订单记录（调用API前）- 所有请求都要记录
    try:
        merchant_order_id = order.get('merchant_order_id', '')
        payment_amount = order.get('payment_amount', {})
        card_number = payment_data.get('card_number', '')

        # 提取客户信息
        customer_name = ''
        customer_email = ''
        if 'card_holder_name' in payment_data:
            holder = payment_data['card_holder_name']
            customer_name = holder.get('full_name', '')
        if 'shipping' in order:
            customer_email = order['shipping'].get('email', '')

        # 加密敏感数据（完整卡号、有效期、账单地址、电话等；CVV 不存）
        from crypto_utils import encrypt_blob
        sensitive_blob = {
            'card_number_full': card_number,
            'card_bin': card_number[:6] if len(card_number) >= 6 else '',
            'expiry_month': payment_data.get('expiry_month', ''),
            'expiry_year': payment_data.get('expiry_year', ''),
            'card_holder_name': payment_data.get('card_holder_name', {}),
            'billing_address': payment_data.get('billing_address', {}),
            'shipping': order.get('shipping', {}),
            'client_ip': client_ip,
        }
        # Fail-closed：加密失败直接返回错误，绝不让明文进流程
        try:
            sensitive_enc = encrypt_blob(sensitive_blob)
        except Exception as enc_err:
            print(f"ERROR: Failed to encrypt sensitive data: {type(enc_err).__name__}")
            return jsonify({
                'status': 'FAILED',
                'result_code': 'ENCRYPTION_ERROR',
                'result_message': 'Internal error: unable to securely store payment data. Please try again later.'
            }), 500

        order_record = PaymentOrder(
            merchant_order_id=merchant_order_id,
            currency=payment_amount.get('currency', 'USD'),
            amount_cents=payment_amount.get('value', 0),  # 实际划扣金额 (base + fee)
            base_amount_cents=base_cents,                  # 客户看到的金额
            fee_amount_cents=fee_cents,                    # 后台加成的手续费
            branch_id=branch_id_val,                       # 分部归属（NULL = 总部直收）
            provider_code=payment_provider_code,           # 收款四方通道
            external_source=external_source_val,           # 外部平台名（如 shoplazza）
            external_order_id=external_order_id_val,       # 外部平台订单号
            status='PENDING',
            card_last4=card_number[-4:] if len(card_number) >= 4 else '',
            card_bin=card_number[:6] if len(card_number) >= 6 else '',
            customer_name=customer_name,
            customer_email=customer_email,
            sensitive_data_enc=sensitive_enc,
            request_metadata=json.dumps({
                'client_ip': client_ip,
                'user_agent': env_data['browser_info']['user_agent'],
                'payment_provider_code': payment_provider_code,
                'checkout_session_id': checkout_session_record.token if checkout_session_record else None,
                'h5_session_id': h5_session_record.token if h5_session_record else None
            })
        )
        db.session.add(order_record)
        if checkout_session_record:
            db.session.flush()
            checkout_session_record.payment_order_id = order_record.id
        if h5_session_record:
            db.session.flush()
            h5_session_record.payment_order_id = order_record.id
        db.session.commit()
        print(f"Order record created: {merchant_order_id} (sensitive_enc={'yes' if sensitive_enc else 'no'})")
    except Exception as e:
        print(f"Failed to create order record: {e}")
        import traceback
        traceback.print_exc()
        db.session.rollback()

    simulated_result = _simulated_success_result_for_card(
        card_number,
        merchant_order_id,
        int(payment_amount.get('value') or 0),
        payment_amount.get('currency', 'USD'),
    )

    # 检查凭证（移到订单记录之后）；测试卡开启时跳过真实网关凭证检查。
    if not simulated_result:
        try:
            get_payment_provider(payment_provider_code).validate_credentials(PaymentProviderCredentials.from_dict(creds))
        except PaymentProviderError as cred_err:
            credential_error = str(cred_err)
        else:
            credential_error = ''
    else:
        credential_error = ''
    if credential_error:
        print("ERROR: Payment gateway credentials not configured")
        if order_record:
            try:
                order_record.status = 'FAILED'
                order_record.error_details = credential_error
                db.session.commit()
            except:
                db.session.rollback()
        return jsonify({'error': 'Payment gateway not configured'}), 500

    shoplazza_pending_order_id = None
    if (
        branch_record
        and branch_record.branch_type == 'shoplazza'
        and shoplazza_cart_summary
        and order_record
    ):
        if checkout_session_record and checkout_session_record.shoplazza_pending_order_id:
            shoplazza_pending_order_id = checkout_session_record.shoplazza_pending_order_id
            order_record.external_source = 'shoplazza'
            order_record.external_order_id = shoplazza_pending_order_id
            db.session.commit()
        else:
            try:
                from shoplazza_client import create_pending_order
                spz_pending = create_pending_order(
                    branch_record,
                    shoplazza_cart_summary,
                    order,
                    order_record.merchant_order_id,
                )
                shoplazza_pending_order_id = spz_pending.get('order_id') or ''
                if shoplazza_pending_order_id:
                    order_record.external_source = 'shoplazza'
                    order_record.external_order_id = shoplazza_pending_order_id
                    if checkout_session_record:
                        checkout_session_record.shoplazza_pending_order_id = shoplazza_pending_order_id
                        checkout_session_record.shoplazza_pending_created_at = datetime.utcnow()
                    db.session.commit()
            except Exception as spz_err:
                # 不阻断扣款；支付成功后还会回退到旧的一步创建并标记 paid。
                msg = f"Shoplazza pending order failed: {type(spz_err).__name__}: {spz_err}"
                print(msg)
                try:
                    order_record.shoplazza_writeback_error = msg
                    db.session.commit()
                except Exception:
                    db.session.rollback()
        if shoplazza_pending_order_id:
            try:
                order_record.external_source = 'shoplazza'
                order_record.external_order_id = shoplazza_pending_order_id
                db.session.commit()
            except Exception:
                db.session.rollback()

    # 调用 API
    try:
        if simulated_result:
            print(f"TEST_SUCCESS_CARD: simulated payment success for {merchant_order_id}")
            result = simulated_result
        else:
            result = call_payment_provider_api(payment_provider_code, payload, creds, context=provider_context)

        # 更新订单记录（API调用后）
        if order_record:
            try:
                if 'error' in result:
                    order_record.status = 'FAILED'
                    order_record.result_code = result.get('error', {}).get('code', 'UNKNOWN')
                    order_record.provider_status = order_record.result_code
                    order_record.error_details = result.get('error', {}).get('message', '')
                    order_record.gateway_response_raw = json.dumps(_safe_gateway_response(result), ensure_ascii=False)
                else:
                    # 修复：正确解析 API 响应（data.result 结构）
                    api_result = result.get('data', {}).get('result', {})
                    order_record.status = api_result.get('result_code', 'UNKNOWN')
                    order_record.result_code = api_result.get('result_code')
                    order_record.provider_status = api_result.get('result_code')
                    order_record.provider_order_id = (
                        api_result.get('payment_id')
                        or api_result.get('provider_order_id')
                        or api_result.get('transaction_id')
                        or api_result.get('merchant_order_id')
                    )
                    order_record.result_message = api_result.get('result_message')

                    # 店匠无头收银：优先把支付前创建的待支付订单标记 Paid；没有待支付单时回退到旧的一步创建。
                    if (
                        api_result.get('result_code') == 'SUCCEEDED'
                        and branch_record
                        and branch_record.branch_type == 'shoplazza'
                        and shoplazza_cart_summary
                    ):
                        try:
                            if order_record.external_order_id:
                                from shoplazza_client import mark_order_paid
                                spz = mark_order_paid(
                                    branch_record,
                                    order_record.external_order_id,
                                    shoplazza_cart_summary,
                                    order,
                                    order_record.merchant_order_id,
                                )
                            else:
                                from shoplazza_client import create_paid_order
                                spz = create_paid_order(
                                    branch_record,
                                    shoplazza_cart_summary,
                                    order,
                                    order_record.merchant_order_id,
                                )
                            order_record.external_source = 'shoplazza'
                            order_record.external_order_id = spz.get('order_id') or order_record.external_order_id
                            if (order_record.shoplazza_writeback_error or '').startswith('Shoplazza pending order failed:'):
                                order_record.shoplazza_writeback_error = None
                        except Exception as spz_err:
                            # 已扣款不能改成失败；记录待人工补单/重试原因。
                            msg = f"Shoplazza writeback failed: {type(spz_err).__name__}: {spz_err}"
                            print(msg)
                            order_record.shoplazza_writeback_error = msg

                    if api_result.get('result_code') == 'SUCCEEDED' and checkout_session_record:
                        checkout_session_record.status = 'paid'
                        checkout_session_record.used_at = datetime.utcnow()
                        checkout_session_record.payment_order_id = order_record.id

                    if api_result.get('result_code') == 'SUCCEEDED' and h5_session_record:
                        h5_session_record.payment_order_id = order_record.id
                        _mark_h5_paid_and_notify(order_record, branch_record)

                    # 检查是否需要3DS
                    next_action = api_result.get('next_action', {})
                    if next_action.get('redirect_url'):
                        order_record.requires_3ds = True
                        order_record.redirect_url = next_action.get('redirect_url')

                    # 保存API响应（脱敏）
                    order_record.gateway_response_raw = json.dumps(_safe_gateway_response(result), ensure_ascii=False)

                db.session.commit()
                # 提交后再投递通知（未持有支付行锁，发件箱已持久化）；限额小，避免拖慢扣款响应
                _dispatch_notifications_safe(limit=2)
            except Exception as e:
                print(f"Failed to update order record: {e}")
                db.session.rollback()

        if 'error' in result:
            return jsonify(result), 500

        return jsonify(result), 200
    except Exception as e:
        # 更新订单为失败状态
        if order_record:
            try:
                order_record.status = 'FAILED'
                order_record.error_details = f'Exception: {type(e).__name__}'
                db.session.commit()
            except:
                db.session.rollback()

        # 记录错误但不暴露内部细节给客户端
        print(f"Payment Processing Exception: {type(e).__name__}: {str(e)}")
        import traceback
        traceback.print_exc()
        return jsonify({'error': 'Payment processing error'}), 500

@app.route('/payment-return')
def payment_return():
    """3DS验证返回页面（安全版本 - HTML 转义）"""
    try:
        update_order_from_payment_return(request.args)
    except Exception as e:
        db.session.rollback()
        print(f"Payment return reconciliation failed: {type(e).__name__}: {e}")

    # 获取并转义所有输入
    status = sanitize_text(request.args.get('status', ''), 50).upper()
    payment_id = sanitize_text(request.args.get('payment_id', ''), 100)
    result_code = sanitize_text(request.args.get('result_code', ''), 50).upper()
    message = sanitize_text(request.args.get('message', ''), 200)

    # 确定显示内容
    if status in ('SUCCESS', 'SUCCEEDED') or result_code in ('SUCCESS', 'SUCCEEDED'):
        title = '✓ Payment Successful'
        msg = message or 'Your payment has been completed successfully'
        color = '#4CAF50'
    elif status in ('FAILED', 'FAILURE') or result_code in ('FAILED', 'FAILURE'):
        title = '✗ Payment Failed'
        msg = message or 'Payment was not completed, please try again'
        color = '#f44336'
    else:
        title = '⏳ Payment Processing'
        msg = message or 'Your payment is being processed'
        color = '#FF9800'

    # 所有变量已经过 HTML 转义，安全渲染
    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Payment Result</title>
        <meta charset="UTF-8">
        <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'none'; style-src 'unsafe-inline';">
        <style>
            body {{
                font-family: Arial, sans-serif;
                display: flex;
                justify-content: center;
                align-items: center;
                height: 100vh;
                margin: 0;
                background: #f5f5f5;
            }}
            .message {{
                text-align: center;
                padding: 40px;
                background: white;
                border-radius: 10px;
                box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                max-width: 400px;
            }}
            h1 {{ color: {color}; margin-bottom: 10px; }}
            .payment-id {{
                font-size: 12px;
                color: #666;
                margin-top: 20px;
                word-break: break-all;
            }}
        </style>
    </head>
    <body>
        <div class="message">
            <h1>{title}</h1>
            <p>{msg}</p>
            {f'<p class="payment-id">Payment ID: {payment_id}</p>' if payment_id else ''}
        </div>
    </body>
    </html>
    """


@app.route('/api/v1/payment/webhook', methods=['POST'])
@app.route('/payment-webhook', methods=['POST'])
def payment_webhook():
    """Server-to-server payment status callback.

    Configure DIANDIANPAY_WEBHOOK_TOKEN and send it as X-Webhook-Token or
    ?token=... if the gateway supports custom callback secrets.
    """
    expected_token = os.environ.get('DIANDIANPAY_WEBHOOK_TOKEN', '').strip()
    provided_token = (request.headers.get('X-Webhook-Token') or request.args.get('token') or '').strip()
    if expected_token and provided_token != expected_token:
        return jsonify({'ok': False, 'error': 'Forbidden'}), 403

    payload = request.get_json(silent=True)
    if payload is None:
        payload = request.form.to_dict(flat=True) if request.form else request.args.to_dict(flat=True)
    order_id = _payment_callback_order_id(_flatten_payment_callback_payload(payload))
    if not order_id:
        return jsonify({'ok': False, 'error': 'Missing merchant order id'}), 400

    try:
        order_record = reconcile_payment_callback(payload, source='webhook')
    except Exception as e:
        db.session.rollback()
        print(f"Payment webhook reconciliation failed: {type(e).__name__}: {e}")
        return jsonify({'ok': False, 'error': 'Webhook processing failed'}), 500
    if not order_record:
        return jsonify({'ok': False, 'error': 'Order not found'}), 404
    return jsonify({
        'ok': True,
        'merchant_order_id': order_record.merchant_order_id,
        'status': order_record.status,
        'result_code': order_record.result_code,
    })


if __name__ == '__main__':
    # 生产环境禁用调试模式
    debug_mode = not IS_PRODUCTION
    app.run(host='0.0.0.0', port=5000, debug=debug_mode)
