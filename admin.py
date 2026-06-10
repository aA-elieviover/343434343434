from flask import Blueprint, current_app, render_template_string, request, session, jsonify
from functools import wraps
from models import db, PaymentOrder, CredentialAudit
from credentials import (
    get_credentials, mask_credential, credential_fingerprint,
    get_fee_rate_pct, save_fee_rate_pct, FEE_RATE_MAX_PCT,
    provider_credential_statuses, save_provider_credentials,
)
from branches import (
    list_branches, create_branch, update_branch, delete_branch, get_branch_by_id, FEE_RATE_MAX_PCT as BRANCH_FEE_MAX,
    get_h5_app_secret,
)
from payment_providers import get_payment_provider, list_payment_providers
from sqlalchemy import func, desc
import os
import time
import json
import hashlib
import uuid
from datetime import datetime
from werkzeug.utils import secure_filename

admin_bp = Blueprint('admin', __name__)

LOGO_UPLOAD_EXTS = {'png', 'jpg', 'jpeg', 'webp', 'gif'}


def _clean_branch_logo_url(value: str) -> str:
    value = (value or '').strip()[:1000]
    if not value:
        return ''
    if value.startswith('/static/uploads/branch_logos/'):
        return value
    if value.startswith(('http://', 'https://')):
        return value
    raise ValueError('Logo URL 必须是 http/https，或使用后台上传图片')


def _save_branch_logo_upload(file_storage, branch_slug: str) -> str:
    if not file_storage or not getattr(file_storage, 'filename', ''):
        return ''
    filename = secure_filename(file_storage.filename or '')
    ext = filename.rsplit('.', 1)[-1].lower() if '.' in filename else ''
    if ext not in LOGO_UPLOAD_EXTS:
        raise ValueError('Logo 只支持 png、jpg、jpeg、webp、gif')
    static_root = os.path.join(current_app.root_path, 'static')
    upload_dir = os.path.join(static_root, 'uploads', 'branch_logos')
    os.makedirs(upload_dir, exist_ok=True)
    safe_slug = secure_filename(branch_slug or 'branch') or 'branch'
    final_name = f"{safe_slug}-{uuid.uuid4().hex[:12]}.{ext}"
    file_storage.save(os.path.join(upload_dir, final_name))
    return f'/static/uploads/branch_logos/{final_name}'

def is_logged_in():
    """检查是否已登录"""
    if not session.get('admin_logged_in'):
        return False
    # 检查session超时（30分钟）
    last_activity = session.get('last_activity')
    if last_activity:
        if datetime.now().timestamp() - last_activity > 1800:  # 30分钟
            session.clear()
            return False
    session['last_activity'] = datetime.now().timestamp()
    return True

@admin_bp.route('/admin/login', methods=['GET', 'POST'])
def admin_panel():
    """统一的管理后台页面 - 包含登录、订单管理、凭证管理"""

    # 处理登录
    if request.method == 'POST' and request.form.get('action') == 'login':
        password = request.form.get('password')
        admin_password = os.environ.get('ADMIN_PASSWORD')

        # 如果未设置管理员密码，拒绝登录（安全加固）
        if not admin_password:
            return render_template_string(ADMIN_TEMPLATE, 
                error="管理员密码未配置，请联系系统管理员", 
                logged_in=False
            )

        if password == admin_password:
            session['admin_logged_in'] = True
            session['last_activity'] = datetime.now().timestamp()
            session['login_ip'] = request.remote_addr
        else:
            return render_template_string(ADMIN_TEMPLATE, 
                error="密码错误！", 
                logged_in=False
            )

    # 处理登出
    if request.args.get('action') == 'logout':
        session.clear()
        return render_template_string(ADMIN_TEMPLATE, logged_in=False)

    # 检查登录状态
    if not is_logged_in():
        return render_template_string(ADMIN_TEMPLATE, logged_in=False)

    # 处理凭证更新（4个字段）
    message = None
    message_type = None
    active_tab = request.args.get('tab', 'orders')
    if active_tab not in ('orders', 'credentials', 'fee', 'branches'):
        active_tab = 'orders'
    if request.method == 'POST' and request.form.get('action') in ('update_credentials', 'update_payment_provider'):
        active_tab = 'credentials'
        provider_code = request.form.get('provider_code') or 'diandianpay'
        provider = get_payment_provider(provider_code)
        provider_fields = [f.get('name') for f in provider.credential_fields if f.get('name')]
        new_data = {field: request.form.get(field, '').strip() for field in provider_fields}

        # 基本格式校验（仅对非空字段）；空字段表示保留原值。
        errors = []
        if new_data.get('private_key') and not new_data['private_key'].startswith('-----BEGIN'):
            # 接受原始base64格式（无PEM头），自动补齐
            if 'PRIVATE KEY' not in new_data['private_key']:
                body = new_data['private_key'].replace('\n', '').replace(' ', '')
                lines = ['-----BEGIN PRIVATE KEY-----']
                for i in range(0, len(body), 64):
                    lines.append(body[i:i+64])
                lines.append('-----END PRIVATE KEY-----')
                new_data['private_key'] = '\n'.join(lines)

        if errors:
            message = '；'.join(errors)
            message_type = 'error'
        else:
            try:
                _, updated_fields = save_provider_credentials(
                    provider.code,
                    new_data,
                    enabled=request.form.get('enabled', '1') == '1',
                    updated_by='admin',
                )
            except ValueError as e:
                message = f'❌ {e}'
                message_type = 'error'
            else:

                # 记录审计日志（对每个已更新字段生成哈希指纹）
                fingerprints = [
                    f'{f}:{credential_fingerprint(v)[7:]}'
                    for f, v in new_data.items() if v and f != 'merchant_id'
                ]
                audit = CredentialAudit(
                    action='UPDATE_PAYMENT_PROVIDER',
                    merchant_id=new_data.get('merchant_id') or get_credentials().get('merchant_id', ''),
                    key_fingerprint=' | '.join(fingerprints) if fingerprints else '',
                    changed_by='admin',
                    ip_address=request.remote_addr,
                    notes=f'provider={provider.code}; 已更新字段: {", ".join(updated_fields)}'
                )
                db.session.add(audit)
                db.session.commit()

                updated_note = ", ".join(updated_fields) if updated_fields else '仅状态'
                message = f'✅ {provider.name} 支付配置已保存并立即生效（已更新: {updated_note}）'
                message_type = 'success'

    # ===== 分部 CRUD =====
    if request.method == 'POST' and request.form.get('action') == 'test_shoplazza':
        active_tab = 'branches'
        try:
            from shoplazza_client import test_connection
            bid = int(request.form.get('branch_id', 0))
            b = get_branch_by_id(bid)
            if not b:
                raise ValueError('分部不存在')
            ok, detail = test_connection(b)
            if ok:
                db.session.commit()
            message = ('✅ ' if ok else '❌ ') + detail
            message_type = 'success' if ok else 'error'
        except (ValueError, TypeError) as e:
            message = f'❌ {e}'
            message_type = 'error'

    if request.method == 'POST' and request.form.get('action') == 'bind_shoplazza':
        active_tab = 'branches'
        try:
            from shoplazza_client import bind_checkout_integration
            bid = int(request.form.get('branch_id', 0))
            b = get_branch_by_id(bid)
            if not b:
                raise ValueError('分部不存在')
            proto = request.headers.get('X-Forwarded-Proto') or request.scheme or 'https'
            host = request.headers.get('X-Forwarded-Host') or request.host
            if host.endswith('.trycloudflare.com'):
                proto = 'https'
            base = f'{proto}://{host}'.rstrip('/')
            version = int(time.time())
            script_src = base + f'/b/{b.slug}/shoplazza-cart.js?v={version}'
            checkout_start = base + f'/b/{b.slug}/checkout-start'
            ok, detail = bind_checkout_integration(b, script_src, checkout_start)
            if not ok:
                b.shoplazza_script_status = 'error'
            audit = CredentialAudit(
                action='BIND_SHOPLAZZA', merchant_id='',
                key_fingerprint=f'branch={b.slug}',
                changed_by='super_admin', ip_address=request.remote_addr,
                notes=detail
            )
            db.session.add(audit)
            db.session.commit()
            message = ('✅ ' if ok else '❌ ') + detail
            message_type = 'success' if ok else 'error'
        except (ValueError, TypeError) as e:
            message = f'❌ {e}'
            message_type = 'error'

    if request.method == 'POST' and request.form.get('action') == 'diagnose_shoplazza_theme':
        active_tab = 'branches'
        try:
            from shoplazza_client import diagnose_theme_integration
            bid = int(request.form.get('branch_id', 0))
            b = get_branch_by_id(bid)
            if not b:
                raise ValueError('分部不存在')
            detail = diagnose_theme_integration(b)
            audit = CredentialAudit(
                action='DIAGNOSE_SHOPLAZZA_THEME', merchant_id='',
                key_fingerprint=f'branch={b.slug}',
                changed_by='super_admin', ip_address=request.remote_addr,
                notes=detail[:4000]
            )
            db.session.add(audit)
            db.session.commit()
            message = '🧪 店匠主题诊断原始返回：\n' + detail
            message_type = 'success'
        except (ValueError, TypeError) as e:
            message = f'❌ {e}'
            message_type = 'error'

    if request.method == 'POST' and request.form.get('action') == 'unbind_shoplazza':
        active_tab = 'branches'
        try:
            from shoplazza_client import unbind_checkout_script
            bid = int(request.form.get('branch_id', 0))
            b = get_branch_by_id(bid)
            if not b:
                raise ValueError('分部不存在')
            ok, detail = unbind_checkout_script(b)
            audit = CredentialAudit(
                action='UNBIND_SHOPLAZZA', merchant_id='',
                key_fingerprint=f'branch={b.slug}',
                changed_by='super_admin', ip_address=request.remote_addr,
                notes=detail
            )
            db.session.add(audit)
            db.session.commit()
            message = ('✅ ' if ok else '❌ ') + detail
            message_type = 'success' if ok else 'error'
        except (ValueError, TypeError) as e:
            message = f'❌ {e}'
            message_type = 'error'

    if request.method == 'POST' and request.form.get('action') == 'create_branch':
        active_tab = 'branches'
        try:
            from shoplazza_client import parse_shoplazza_form
            bt = request.form.get('branch_type', 'standard')
            sf = parse_shoplazza_form(request.form) if bt == 'shoplazza' else None
            h5_fields = {
                'h5_notify_url': request.form.get('h5_notify_url', ''),
                'h5_return_url': request.form.get('h5_return_url', ''),
            } if bt == 'h5_app' else None
            b = create_branch(
                slug=request.form.get('slug', ''),
                name=request.form.get('name', ''),
                password=request.form.get('password', ''),
                fee_rate_pct=request.form.get('fee_rate_pct', '0'),
                branch_type=bt,
                payment_provider_code=request.form.get('payment_provider_code', ''),
                shoplazza_fields=sf,
                h5_fields=h5_fields,
            )
            logo_url = _save_branch_logo_upload(request.files.get('branch_logo_file'), b.slug) or _clean_branch_logo_url(request.form.get('branch_logo_url', ''))
            if logo_url:
                b.branch_logo_url = logo_url
            audit = CredentialAudit(
                action='CREATE_BRANCH', merchant_id='',
                key_fingerprint=f'branch={b.slug}',
                changed_by='super_admin', ip_address=request.remote_addr,
                notes=f'创建分部 {b.slug} ({b.name}) 费率 {b.fee_rate_pct}%'
            )
            db.session.add(audit)
            db.session.commit()
            message = f'✅ 分部已创建：{b.name}（slug={b.slug}）。支付链接：/b/{b.slug}/，后台：/b/{b.slug}/admin'
            if b.branch_type == 'h5_app':
                message += f'。H5 App ID：{b.h5_app_id}；Secret：{get_h5_app_secret(b)}（只显示一次，请保存）'
            message_type = 'success'
        except ValueError as e:
            message = f'❌ {e}'
            message_type = 'error'

    if request.method == 'POST' and request.form.get('action') == 'delete_branch':
        active_tab = 'branches'
        try:
            bid = int(request.form.get('branch_id', 0))
            b = get_branch_by_id(bid)
            if not b:
                raise ValueError('分部不存在')
            slug = b.slug
            name = b.name
            stats = delete_branch(bid)
            audit = CredentialAudit(
                action='DELETE_BRANCH', merchant_id='',
                key_fingerprint=f'branch={slug}',
                changed_by='super_admin', ip_address=request.remote_addr,
                notes=(
                    f'删除分部 {slug} ({name}); '
                    f'保留订单 {stats.get("orders_retained", 0)}；'
                    f'清理 checkout={stats.get("checkout_sessions_deleted", 0)}, '
                    f'cart={stats.get("cart_sessions_deleted", 0)}, '
                    f'h5={stats.get("h5_sessions_deleted", 0)}, '
                    f'notif={stats.get("h5_notifications_deleted", 0)}, '
                    f'events={stats.get("script_events_deleted", 0)}'
                )
            )
            db.session.add(audit)
            db.session.commit()
            message = f'✅ 已删除分部 {name}（slug={slug}）。历史订单保留为无分部/历史直收。'
            message_type = 'success'
        except (ValueError, TypeError) as e:
            db.session.rollback()
            message = f'❌ {e}'
            message_type = 'error'

    if request.method == 'POST' and request.form.get('action') in ('update_branch', 'save_test_shoplazza'):
        active_tab = 'branches'
        try:
            bid = int(request.form.get('branch_id', 0))
            fields = {}
            for k in ('name', 'fee_rate_pct'):
                v = request.form.get(k)
                if v is not None and v != '':
                    fields[k] = v
            if request.form.get('password'):
                fields['password'] = request.form.get('password')
            if request.form.get('active') is not None:
                fields['active'] = request.form.get('active') == '1'
            if request.form.get('branch_type'):
                fields['branch_type'] = request.form.get('branch_type')
            if request.form.get('payment_provider_code') is not None:
                fields['payment_provider_code'] = request.form.get('payment_provider_code')
            bt = fields.get('branch_type')
            bid_preview = int(request.form.get('branch_id', 0))
            b_preview = get_branch_by_id(bid_preview)
            if bt == 'shoplazza' or (b_preview and b_preview.branch_type == 'shoplazza'):
                from shoplazza_client import parse_shoplazza_form
                fields['shoplazza_fields'] = parse_shoplazza_form(request.form)
            if bt == 'h5_app' or (b_preview and b_preview.branch_type == 'h5_app'):
                fields['h5_fields'] = {
                    'h5_notify_url': request.form.get('h5_notify_url', ''),
                    'h5_return_url': request.form.get('h5_return_url', ''),
                }
                fields['h5_reset_secret'] = request.form.get('h5_reset_secret') == '1'
            b = update_branch(bid, **fields)
            uploaded_logo = _save_branch_logo_upload(request.files.get('branch_logo_file'), b.slug)
            if request.form.get('clear_branch_logo') == '1':
                b.branch_logo_url = None
            elif uploaded_logo:
                b.branch_logo_url = uploaded_logo
            else:
                raw_logo_url = (request.form.get('branch_logo_url', '') or '').strip()
                if raw_logo_url:
                    b.branch_logo_url = _clean_branch_logo_url(raw_logo_url)
            audit = CredentialAudit(
                action='UPDATE_BRANCH', merchant_id='',
                key_fingerprint=f'branch={b.slug}',
                changed_by='super_admin', ip_address=request.remote_addr,
                notes=f'更新分部 {b.slug}: ' + ','.join(fields.keys())
            )
            db.session.add(audit)
            if request.form.get('action') == 'save_test_shoplazza':
                from shoplazza_client import test_connection
                ok, detail = test_connection(b)
                message = f'✅ 已保存分部 {b.name}；' + (('✅ ' if ok else '❌ ') + detail)
                message_type = 'success' if ok else 'error'
            else:
                message = f'✅ 分部 {b.name} 已更新'
                if b.branch_type == 'h5_app' and fields.get('h5_reset_secret'):
                    message += f'；新 Secret：{get_h5_app_secret(b)}（只显示一次，请保存）'
                message_type = 'success'
            db.session.commit()
        except (ValueError, TypeError) as e:
            message = f'❌ {e}'
            message_type = 'error'

    # 处理手续费率更新
    if request.method == 'POST' and request.form.get('action') == 'update_fee_rate':
        active_tab = 'fee'
        try:
            new_rate = save_fee_rate_pct(request.form.get('fee_rate_pct', '0'))
            audit = CredentialAudit(
                action='UPDATE_FEE_RATE',
                merchant_id=get_credentials().get('merchant_id', ''),
                key_fingerprint=f'fee_rate_pct={new_rate}',
                changed_by='admin',
                ip_address=request.remote_addr,
                notes=f'手续费率更新为 {new_rate}%'
            )
            db.session.add(audit)
            db.session.commit()
            message = f'✅ 手续费率已保存：{new_rate}%（立即生效）'
            message_type = 'success'
        except ValueError as e:
            message = f'❌ {e}'
            message_type = 'error'

    # 获取查询参数
    search = (request.args.get('search', '') or '').strip()
    last4 = (request.args.get('last4', '') or '').strip()
    email = (request.args.get('email', '') or '').strip()
    status_filter = request.args.get('status', '')
    branch_filter = (request.args.get('branch', '') or '').strip()
    start_date = (request.args.get('start_date', '') or '').strip()
    end_date = (request.args.get('end_date', '') or '').strip()
    min_amount = (request.args.get('min_amount', '') or '').strip()
    max_amount = (request.args.get('max_amount', '') or '').strip()
    page = request.args.get('page', 1, type=int)
    per_page = 50

    # 构建查询
    query = PaymentOrder.query

    if search:
        query = query.filter(PaymentOrder.merchant_order_id.ilike(f'%{search}%'))
    if last4:
        # 只取末 4 位数字精确匹配
        digits = ''.join(c for c in last4 if c.isdigit())[-4:]
        if digits:
            query = query.filter(PaymentOrder.card_last4 == digits)
    if email:
        query = query.filter(PaymentOrder.customer_email.ilike(f'%{email}%'))
    if status_filter:
        query = query.filter(PaymentOrder.status == status_filter)
    if branch_filter:
        if branch_filter == 'hq':
            query = query.filter(PaymentOrder.branch_id.is_(None))
        else:
            try:
                query = query.filter(PaymentOrder.branch_id == int(branch_filter))
            except ValueError:
                pass
    # 日期范围（YYYY-MM-DD，闭区间）
    try:
        if start_date:
            sd = datetime.strptime(start_date, '%Y-%m-%d')
            query = query.filter(PaymentOrder.created_at >= sd)
        if end_date:
            ed = datetime.strptime(end_date, '%Y-%m-%d')
            from datetime import timedelta as _td
            query = query.filter(PaymentOrder.created_at < ed + _td(days=1))
    except ValueError:
        pass
    # 金额范围（美元，转为 cents；防 NaN/Inf/溢出）
    def _to_cents(s):
        try:
            v = float(s)
            if not (v == v) or v in (float('inf'), float('-inf')):
                return None
            return max(0, min(10**12, int(v * 100)))
        except (ValueError, TypeError, OverflowError):
            return None
    mn, mx = _to_cents(min_amount), _to_cents(max_amount)
    if mn is not None:
        query = query.filter(PaymentOrder.amount_cents >= mn)
    if mx is not None:
        query = query.filter(PaymentOrder.amount_cents <= mx)

    # 分页
    orders = query.order_by(desc(PaymentOrder.created_at)).paginate(
        page=page, per_page=per_page, error_out=False
    )

    # 用于分页链接保留所有筛选参数（剔除 page）
    from urllib.parse import urlencode
    filter_qs = urlencode({k: v for k, v in {
        'search': search, 'last4': last4, 'email': email, 'status': status_filter,
        'branch': branch_filter, 'start_date': start_date, 'end_date': end_date,
        'min_amount': min_amount, 'max_amount': max_amount,
    }.items() if v})

    # 统计数据（全部基于当前筛选结果；若用户选了 status，子统计也会被限制 —— 预期行为）
    total_orders = query.with_entities(func.count(PaymentOrder.id)).scalar() or 0
    success_orders = query.with_entities(func.count(PaymentOrder.id)).filter(
        PaymentOrder.status == 'SUCCEEDED'
    ).scalar() or 0
    failed_orders = query.with_entities(func.count(PaymentOrder.id)).filter(
        PaymentOrder.status.in_(['FAILED', 'VALIDATION_ERROR', 'CARD_DECLINED'])
    ).scalar() or 0
    pending_orders = query.with_entities(func.count(PaymentOrder.id)).filter(
        PaymentOrder.status == 'PENDING'
    ).scalar() or 0

    success_amount = query.with_entities(func.sum(PaymentOrder.amount_cents)).filter(
        PaymentOrder.status == 'SUCCEEDED'
    ).scalar() or 0
    failed_amount = query.with_entities(func.sum(PaymentOrder.amount_cents)).filter(
        PaymentOrder.status.in_(['FAILED', 'VALIDATION_ERROR', 'CARD_DECLINED'])
    ).scalar() or 0
    fee_total = query.with_entities(func.sum(PaymentOrder.fee_amount_cents)).filter(
        PaymentOrder.status == 'SUCCEEDED'
    ).scalar() or 0
    base_total = query.with_entities(func.sum(PaymentOrder.base_amount_cents)).filter(
        PaymentOrder.status == 'SUCCEEDED'
    ).scalar() or 0

    stats = {
        'total_orders': total_orders,
        'success_orders': success_orders,
        'failed_orders': failed_orders,
        'pending_orders': pending_orders,
        'success_amount': success_amount / 100,
        'failed_amount': failed_amount / 100,
        'fee_total': fee_total / 100,
        'base_total': base_total / 100,
    }

    # 获取当前凭证（4个字段，脱敏显示）
    current_creds = get_credentials()
    masked_creds = {
        'merchant_id': current_creds['merchant_id'] or '(未设置)',
        'merchant_secret': mask_credential(current_creds['merchant_secret']),
        'private_key': mask_credential(current_creds['private_key'], head=30, tail=10),
        'platform_public_key': mask_credential(current_creds['platform_public_key'], head=30, tail=10),
    }

    # 获取审计日志
    audits = CredentialAudit.query.order_by(desc(CredentialAudit.created_at)).limit(10).all()

    from shoplazza_monitor import script_stats_for_branches
    shoplazza_script_stats = script_stats_for_branches(list_branches(), hours=24)

    return render_template_string(
        ADMIN_TEMPLATE,
        logged_in=True,
        orders=orders,
        stats=stats,
        search=search,
        status_filter=status_filter,
        masked_creds=masked_creds,
        audits=audits,
        fee_rate_pct=get_fee_rate_pct(),
        fee_rate_max=FEE_RATE_MAX_PCT,
        branches=list_branches(),
        payment_providers=list_payment_providers(),
        provider_credentials=provider_credential_statuses(),
        branch_order_counts=_branch_order_counts(),
        last4=last4,
        email=email,
        branch_filter=branch_filter,
        start_date=start_date,
        end_date=end_date,
        min_amount=min_amount,
        max_amount=max_amount,
        filter_qs=filter_qs,
        message=message,
        message_type=message_type,
        active_tab=active_tab,
        shoplazza_script_stats=shoplazza_script_stats,
        gateway_diagnostic=gateway_diagnostic,
        shoplazza_writeback_diagnostic=shoplazza_writeback_diagnostic,
    )


def _branch_order_counts():
    rows = db.session.query(
        PaymentOrder.branch_id, func.count(PaymentOrder.id)
    ).filter(PaymentOrder.branch_id.isnot(None)).group_by(PaymentOrder.branch_id).all()
    return {bid: cnt for bid, cnt in rows}


@admin_bp.route('/admin/unlock-view', methods=['POST'])
def unlock_view():
    """用操作码解锁本次会话的敏感数据查看权限（有效 30 分钟）。"""
    if not is_logged_in():
        return jsonify({'ok': False, 'error': '未登录'}), 401
    from crypto_utils import verify_view_code
    code = (request.get_json(silent=True) or {}).get('code', '')
    if not verify_view_code(code):
        return jsonify({'ok': False, 'error': '操作码错误'}), 403
    session['view_unlocked_until'] = datetime.now().timestamp() + 1800  # 30 分钟
    return jsonify({'ok': True, 'unlocked_until': session['view_unlocked_until']})


def _view_is_unlocked():
    until = session.get('view_unlocked_until', 0)
    return datetime.now().timestamp() < until


def gateway_diagnostic(order) -> str:
    """Human-readable gateway validation detail for admin order lists."""
    if not order:
        return ''
    base_lines = [
        line for line in str(order.error_details or '').splitlines()
        if not line.strip().lower().startswith('shoplazza writeback failed:')
    ]
    base = ('\n'.join(base_lines) or order.result_message or '').strip()
    raw = (order.gateway_response_raw or '').strip()
    if not raw:
        if (order.result_code or '').upper() == 'VALIDATION_ERROR':
            return base or 'Validation error occurred.（旧订单未保存网关原始返回，无法定位具体字段）'
        return base
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return base or raw[:300]

    details = []

    def walk(value, path=''):
        if len(details) >= 6:
            return
        if isinstance(value, dict):
            for key, item in value.items():
                key_s = str(key)
                low = key_s.lower()
                next_path = f'{path}.{key_s}' if path else key_s
                if low in ('field', 'param', 'parameter', 'path') and item:
                    details.append(f'{key_s}: {item}')
                elif low in ('message', 'error_message', 'reason', 'description', 'details') and isinstance(item, str) and item:
                    details.append(item)
                else:
                    walk(item, next_path)
        elif isinstance(value, list):
            for item in value[:6]:
                walk(item, path)

    walk(data)
    seen = []
    for detail in details:
        detail = str(detail).strip()
        if detail and detail not in seen and detail != base:
            seen.append(detail)
    if seen:
        return (base + ' | ' if base else '') + '；'.join(seen[:3])
    if (order.result_code or '').upper() == 'VALIDATION_ERROR':
        return (base or 'Validation error occurred.') + '（网关未返回具体字段，请查看详情里的原始返回）'
    return base


def shoplazza_writeback_diagnostic(order) -> str:
    if not order:
        return ''
    value = (getattr(order, 'shoplazza_writeback_error', None) or '').strip()
    if value:
        return value
    # Backward compatibility for old rows saved before the dedicated column.
    for line in str(order.error_details or '').splitlines():
        if line.strip().lower().startswith('shoplazza writeback failed:'):
            return line.strip()
    return ''


def gateway_error_details(order) -> str:
    if not order:
        return ''
    return '\n'.join(
        line for line in str(order.error_details or '').splitlines()
        if not line.strip().lower().startswith('shoplazza writeback failed:')
    ).strip()


@admin_bp.route('/admin/order/<int:order_id>/details', methods=['GET'])
def order_details(order_id):
    """返回某笔订单的敏感数据（要求本次会话已解锁）。"""
    if not is_logged_in():
        return jsonify({'ok': False, 'error': '未登录'}), 401
    if not _view_is_unlocked():
        return jsonify({'ok': False, 'error': 'locked', 'message': '请先输入操作码解锁'}), 403

    o = db.session.get(PaymentOrder, order_id)
    if not o:
        return jsonify({'ok': False, 'error': '订单不存在'}), 404

    from crypto_utils import decrypt_blob
    sensitive = decrypt_blob(o.sensitive_data_enc) if o.sensitive_data_enc else None
    gateway_response = None
    if o.gateway_response_raw:
        try:
            gateway_response = json.loads(o.gateway_response_raw)
        except (TypeError, ValueError):
            gateway_response = {'raw': str(o.gateway_response_raw)[:2000]}

    # 写入审计日志（谁、何时、查看了哪个订单）
    try:
        audit = CredentialAudit(
            action='VIEW_ORDER_DETAILS',
            merchant_id='',
            key_fingerprint=f'order_id:{order_id} mid:{o.merchant_order_id}',
            changed_by='admin',
            ip_address=request.remote_addr,
            notes=f'查看订单详情：{o.merchant_order_id}'
        )
        db.session.add(audit)
        db.session.commit()
    except Exception as e:
        print(f'audit log failed: {e}')
        db.session.rollback()

    return jsonify({
        'ok': True,
        'order': {
            'merchant_order_id': o.merchant_order_id,
            'created_at': o.created_at.strftime('%Y-%m-%d %H:%M:%S') if o.created_at else '',
            'currency': o.currency,
            'amount': f'{o.amount_cents / 100:.2f}',
            'base_amount': f'{(o.base_amount_cents or 0) / 100:.2f}' if o.base_amount_cents else '',
            'fee_amount': f'{(o.fee_amount_cents or 0) / 100:.2f}' if o.fee_amount_cents else '',
            'status': o.status,
            'result_code': o.result_code or '',
            'result_message': o.result_message or '',
            'card_last4': o.card_last4 or '',
            'customer_name': o.customer_name or '',
            'customer_email': o.customer_email or '',
            'error_details': gateway_error_details(o),
            'shoplazza_writeback_error': shoplazza_writeback_diagnostic(o),
            'gateway_response_raw': gateway_response,
        },
        'sensitive': sensitive,
        'note': '⚠️ CVV 按 PCI-DSS 规定不存储，无法显示。',
    })


@admin_bp.route('/admin/test-credentials', methods=['POST'])
def test_credentials():
    """实时测试当前生效的凭证能否成功调用 diandianpay 网关。
    返回 JSON：{status: 'ok'|'auth_failed'|'signature_failed'|'unreachable', detail, http_code, gateway_code}
    """
    if not is_logged_in():
        return jsonify({'status': 'unauthorized', 'detail': '未登录'}), 401

    from app import generate_rsa_signature, DIANDIANPAY_API_URL
    import requests

    creds = get_credentials()
    merchant_id = creds.get('merchant_id') or ''
    private_key = creds.get('private_key') or ''

    if not merchant_id:
        return jsonify({'status': 'missing', 'detail': '商户ID未配置'})
    if not private_key:
        return jsonify({'status': 'missing', 'detail': '私钥未配置'})

    # 第一步：本地签名测试（payload 结构对齐真实支付接口，避免被业务层当成"字段缺失"误判）
    test_order_id = f'CREDTEST{int(time.time()*1000)}'
    test_payload = {
        'merchant_id': merchant_id,
        'env': {
            'terminal_type': 'WEB',
            'client_ip': '127.0.0.1',
            'browser_info': {'user_agent': 'CredentialTest/1.0'}
        },
        'order': {
            'merchant_order_id': test_order_id,
            'payment_amount': {'value': 100, 'currency': 'USD'},
            'payment_method': {
                'payment_data': {
                    'card_number': '4000000000000002',  # 测试卡号
                    'cvv': '123',
                    'expiry_month': '12',
                    'expiry_year': '30',
                    'card_holder_name': {
                        'first_name': 'Test',
                        'last_name': 'User',
                        'full_name': 'Test User'
                    },
                    'billing_address': {
                        'address1': '1 Test St',
                        'city': 'Test',
                        'state': 'TS',
                        'zip_code': '00000',
                        'country': 'US'
                    }
                }
            },
            'shipping': {
                'email': 'test@example.com',
                'phone': '0000000000'
            }
        },
        'redirect_url': ''
    }

    payload_json = json.dumps(test_payload, separators=(',', ':'), ensure_ascii=False)
    timestamp = str(int(time.time() * 1000))
    timezone = 'Asia/Shanghai'

    try:
        signature = generate_rsa_signature(merchant_id, timestamp, timezone, payload_json, private_key)
    except Exception as e:
        return jsonify({
            'status': 'signature_failed',
            'detail': f'❌ 私钥无法用于签名：{str(e)[:200]}。请检查私钥是否完整、是否真的是 RSA 私钥（不是公钥）。'
        })

    # 第二步：真实调用网关
    headers = {
        'Content-Type': 'application/json; charset=UTF-8',
        'signature': signature,
        'timestamp': timestamp,
        'timezone': timezone
    }

    try:
        resp = requests.post(
            DIANDIANPAY_API_URL,
            data=payload_json.encode('utf-8'),
            headers=headers,
            timeout=15
        )
    except requests.exceptions.Timeout:
        return jsonify({'status': 'unreachable', 'detail': '⚠️ 连接 diandianpay 超时（15秒），请稍后重试。'})
    except requests.exceptions.RequestException as e:
        return jsonify({'status': 'unreachable', 'detail': f'⚠️ 无法连接到支付网关：{type(e).__name__}'})

    # 第三步：解析响应判断是凭证问题还是其他问题
    http_code = resp.status_code
    try:
        body = resp.json()
    except Exception:
        body = {'_raw': resp.text[:300]}

    # 提取错误代码/消息
    err = body.get('error') if isinstance(body, dict) else None
    code = ''
    msg = ''
    if isinstance(err, dict):
        code = str(err.get('code', '')).upper()
        msg = str(err.get('message', ''))
    elif isinstance(body, dict):
        code = str(body.get('status', body.get('result_code', ''))).upper()
        msg = str(body.get('result_message', body.get('message', '')))

    combined = f'{code} {msg}'.upper()

    # 认证类错误关键词
    auth_keywords = [
        'SIGNATURE', 'UNAUTHORIZED', 'UNAUTHENTICATED', 'MERCHANT_NOT_FOUND',
        'INVALID_MERCHANT', 'ACCOUNT_UNAVAILABLE', 'FORBIDDEN', 'INVALID_KEY',
        'AUTH', 'TIMESTAMP', '签名', '商户'
    ]
    if http_code in (401, 403) or any(k in combined for k in auth_keywords):
        return jsonify({
            'status': 'auth_failed',
            'http_code': http_code,
            'gateway_code': code,
            'detail': f'❌ 凭证认证失败：网关返回 {code or http_code} - {msg or "请检查商户ID和私钥是否匹配"}'
        })

    # 走到这里说明签名和身份认证 OK，只是测试卡数据被业务层拒绝（这正是我们想看到的）
    return jsonify({
        'status': 'ok',
        'http_code': http_code,
        'gateway_code': code,
        'detail': f'✅ 凭证已打通！网关接受了签名（返回 {code or "ok"}：{msg or "测试卡被业务层拒绝是正常的"}）。可以正常处理真实支付。'
    })


# ==================== HTML模板 ====================

ADMIN_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{% if logged_in %}支付管理后台{% else %}管理员登录{% endif %}</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background: {% if logged_in %}#f5f7fa{% else %}linear-gradient(135deg, #667eea 0%, #764ba2 100%){% endif %};
            color: #333;
            min-height: 100vh;
        }

        /* 登录页面样式 */
        .login-container {
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .login-box {
            background: white;
            padding: 40px;
            border-radius: 10px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.3);
            width: 100%;
            max-width: 400px;
        }
        .login-box h1 {
            color: #333;
            margin-bottom: 30px;
            text-align: center;
        }
        .form-group {
            margin-bottom: 20px;
        }
        label {
            display: block;
            margin-bottom: 8px;
            color: #555;
            font-weight: 500;
        }
        input[type="password"], input[type="text"], textarea {
            width: 100%;
            padding: 12px;
            border: 2px solid #ddd;
            border-radius: 5px;
            font-size: 14px;
        }
        input:focus, textarea:focus {
            outline: none;
            border-color: #667eea;
        }
        textarea {
            min-height: 150px;
            resize: vertical;
            font-family: monospace;
            font-size: 12px;
        }
        button, .btn {
            padding: 12px 24px;
            background: #667eea;
            color: white;
            border: none;
            border-radius: 5px;
            font-size: 16px;
            font-weight: 600;
            cursor: pointer;
            text-decoration: none;
            display: inline-block;
        }
        button:hover, .btn:hover {
            background: #5568d3;
        }
        .btn-logout {
            background: #888;
            padding: 8px 16px;
            font-size: 14px;
        }
        .error {
            background: #fee;
            color: #c33;
            padding: 12px;
            border-radius: 5px;
            margin-bottom: 20px;
            text-align: center;
        }

        /* 后台页面样式 */
        .header {
            background: white;
            padding: 20px 30px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 30px;
        }
        .header h1 { font-size: 24px; color: #667eea; }
        .container {
            max-width: 1400px;
            margin: 0 auto;
            padding: 0 30px 30px;
        }
        .tabs {
            display: flex;
            gap: 10px;
            margin-bottom: 20px;
        }
        .tab-btn {
            padding: 12px 24px;
            background: white;
            border: 2px solid #ddd;
            border-radius: 5px;
            cursor: pointer;
            font-weight: 600;
            color: #666;
        }
        .tab-btn.active {
            background: #667eea;
            color: white;
            border-color: #667eea;
        }
        .tab-content {
            display: none;
        }
        .tab-content.active {
            display: block;
        }
        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }
        .stat-card {
            background: white;
            padding: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.1);
        }
        .stat-card h3 {
            font-size: 14px;
            color: #888;
            margin-bottom: 10px;
        }
        .stat-card .value {
            font-size: 28px;
            font-weight: bold;
            color: #333;
        }
        .stat-card.success .value { color: #4CAF50; }
        .stat-card.failed .value { color: #f44336; }
        .stat-card.pending .value { color: #FF9800; }
        .filters {
            background: white;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 20px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.1);
        }
        .filters form {
            display: flex;
            gap: 15px;
            flex-wrap: wrap;
            align-items: center;
        }
        .filters input, .filters select {
            padding: 10px;
            border: 2px solid #ddd;
            border-radius: 5px;
            font-size: 14px;
        }
        .filters button {
            padding: 10px 20px;
        }
        .table-container {
            background: white;
            border-radius: 8px;
            overflow-x: auto;
            box-shadow: 0 2px 8px rgba(0,0,0,0.1);
        }
        table {
            width: 100%;
            border-collapse: collapse;
        }
        th {
            background: #f8f9fa;
            padding: 15px;
            text-align: left;
            font-weight: 600;
            color: #555;
            border-bottom: 2px solid #e0e0e0;
            white-space: nowrap;
        }
        td {
            padding: 15px;
            border-bottom: 1px solid #f0f0f0;
        }
        tr:hover { background: #f8f9fa; }
        .status {
            padding: 4px 12px;
            border-radius: 12px;
            font-size: 12px;
            font-weight: 600;
            white-space: nowrap;
        }
        .status.success { background: #e8f5e9; color: #4CAF50; }
        .status.failed { background: #ffebee; color: #f44336; }
        .status.pending { background: #fff3e0; color: #FF9800; }
        .card {
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.1);
            margin-bottom: 20px;
        }
        .card h2 {
            margin-bottom: 20px;
            color: #667eea;
        }
        .alert {
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 20px;
            white-space: pre-wrap;
            overflow-wrap: anywhere;
        }
        .alert.success {
            background: #e8f5e9;
            color: #2e7d32;
            border: 1px solid #4CAF50;
        }
        .alert.error {
            background: #ffebee;
            color: #c62828;
            border: 1px solid #f44336;
        }
        .info-box {
            background: #f8f9fa;
            padding: 15px;
            border-radius: 5px;
            margin-bottom: 20px;
            font-size: 14px;
            color: #666;
        }
        .pagination {
            padding: 20px;
            text-align: center;
        }
        .pagination a {
            display: inline-block;
            padding: 8px 16px;
            margin: 0 5px;
            background: #667eea;
            color: white;
            text-decoration: none;
            border-radius: 5px;
        }
        .pagination a:hover { background: #5568d3; }

        /* 现代化后台视觉覆盖：只调整前端排版，不改变任何业务逻辑 */
        :root {
            --admin-bg: #f3f6fb;
            --admin-surface: #ffffff;
            --admin-surface-soft: #f8fafc;
            --admin-line: #e5e7eb;
            --admin-line-strong: #d8dee8;
            --admin-text: #111827;
            --admin-muted: #64748b;
            --admin-primary: #4f46e5;
            --admin-primary-dark: #4338ca;
            --admin-primary-soft: #eef2ff;
            --admin-green: #16a34a;
            --admin-red: #dc2626;
            --admin-amber: #d97706;
            --admin-shadow: 0 16px 40px rgba(15, 23, 42, .08);
            --admin-radius: 18px;
        }
        body {
            background: {% if logged_in %}radial-gradient(circle at top left, rgba(79, 70, 229, .10), transparent 360px), var(--admin-bg){% else %}linear-gradient(135deg, #667eea 0%, #764ba2 100%){% endif %};
            color: var(--admin-text);
        }
        .header {
            position: sticky;
            top: 0;
            z-index: 50;
            margin: 0 0 26px;
            padding: 18px clamp(18px, 4vw, 42px);
            border-bottom: 1px solid rgba(226, 232, 240, .9);
            background: rgba(255, 255, 255, .86);
            backdrop-filter: blur(14px);
            box-shadow: 0 8px 30px rgba(15, 23, 42, .05);
        }
        .header h1 {
            color: var(--admin-text);
            font-size: 22px;
            letter-spacing: -.02em;
        }
        .container {
            max-width: 1520px;
            padding: 0 clamp(14px, 3vw, 34px) 42px;
        }
        button, .btn, .tab-btn, .pagination a {
            min-height: 40px;
            border-radius: 999px;
            border: 1px solid transparent;
            font-size: 14px;
            line-height: 1;
            transition: transform .15s ease, box-shadow .15s ease, background .15s ease, border-color .15s ease;
        }
        button:hover, .btn:hover, .tab-btn:hover, .pagination a:hover {
            transform: translateY(-1px);
            box-shadow: 0 10px 22px rgba(79, 70, 229, .18);
        }
        .btn-logout {
            background: #111827;
            color: #fff;
            padding: 10px 16px;
            font-size: 13px;
        }
        .tabs {
            position: sticky;
            top: 78px;
            z-index: 40;
            gap: 8px;
            margin-bottom: 22px;
            padding: 8px;
            border: 1px solid var(--admin-line);
            border-radius: 999px;
            background: rgba(255,255,255,.86);
            box-shadow: 0 10px 26px rgba(15, 23, 42, .05);
            backdrop-filter: blur(12px);
            overflow-x: auto;
        }
        .tab-btn {
            flex: 0 0 auto;
            padding: 11px 18px;
            border: 0;
            background: transparent;
            color: var(--admin-muted);
            text-decoration: none;
            white-space: nowrap;
        }
        .tab-btn.active {
            background: var(--admin-primary);
            color: #fff;
            box-shadow: 0 10px 20px rgba(79, 70, 229, .25);
        }
        .stats {
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 14px;
            margin-bottom: 18px;
        }
        .stat-card {
            position: relative;
            overflow: hidden;
            min-height: 122px;
            padding: 18px;
            border: 1px solid rgba(226, 232, 240, .92);
            border-radius: var(--admin-radius);
            background: linear-gradient(180deg, #fff, #fbfdff);
            box-shadow: var(--admin-shadow);
        }
        .stat-card::after {
            content: "";
            position: absolute;
            right: -26px;
            top: -34px;
            width: 94px;
            height: 94px;
            border-radius: 999px;
            background: rgba(79, 70, 229, .08);
        }
        .stat-card h3 {
            position: relative;
            z-index: 1;
            margin-bottom: 12px;
            color: var(--admin-muted);
            font-size: 12px;
            font-weight: 700;
            letter-spacing: .04em;
            text-transform: uppercase;
        }
        .stat-card .value {
            position: relative;
            z-index: 1;
            color: var(--admin-text);
            font-size: clamp(24px, 2.3vw, 32px);
            letter-spacing: -.04em;
        }
        .stat-card.success .value { color: var(--admin-green); }
        .stat-card.failed .value { color: var(--admin-red); }
        .stat-card.pending .value { color: var(--admin-amber); }
        .filters, .table-container, .card {
            border: 1px solid rgba(226, 232, 240, .95);
            border-radius: var(--admin-radius);
            background: rgba(255,255,255,.94);
            box-shadow: var(--admin-shadow);
        }
        .filters {
            padding: 18px;
            margin-bottom: 18px;
        }
        .filters form {
            display: grid !important;
            grid-template-columns: repeat(12, minmax(0, 1fr));
            gap: 12px !important;
            align-items: end !important;
        }
        .filters form > div {
            min-width: 0;
            grid-column: span 2;
        }
        .filters form > div:nth-child(1),
        .filters form > div:nth-child(3),
        .filters form > div:nth-child(5) {
            grid-column: span 3;
        }
        .filters label {
            color: var(--admin-muted) !important;
            font-size: 12px !important;
            font-weight: 700;
            margin-bottom: 6px !important;
        }
        input[type="password"], input[type="text"], input[type="url"], input[type="number"], input[type="date"], select, textarea {
            width: 100%;
            min-height: 42px;
            padding: 10px 12px;
            border: 1px solid var(--admin-line-strong);
            border-radius: 12px;
            background: #fff;
            color: var(--admin-text);
            font-size: 14px;
            box-shadow: 0 1px 2px rgba(15, 23, 42, .03);
        }
        input:focus, select:focus, textarea:focus {
            border-color: var(--admin-primary);
            box-shadow: 0 0 0 4px rgba(79, 70, 229, .10);
        }
        .filters input, .filters select {
            width: 100% !important;
            min-height: 42px;
            border-width: 1px;
            border-radius: 12px;
        }
        .filters button[type="submit"] {
            width: 100%;
            min-height: 42px;
            grid-column: span 1;
            padding: 0 16px !important;
            border-radius: 12px !important;
            background: var(--admin-primary) !important;
            color: #fff !important;
        }
        .filters a {
            display: inline-flex !important;
            align-items: center;
            justify-content: center;
            width: 100%;
            min-height: 42px;
            grid-column: span 1;
            padding: 0 16px !important;
            border-radius: 12px !important;
            background: var(--admin-surface-soft) !important;
            color: var(--admin-muted) !important;
            border: 1px solid var(--admin-line) !important;
            font-size: 13px !important;
            font-weight: 700;
        }
        .filters .filter-summary {
            grid-column: 1 / -1;
            margin-top: 2px;
            padding-top: 12px;
            border-top: 1px solid var(--admin-line);
            color: var(--admin-muted);
            font-size: 13px;
        }
        .table-container {
            overflow-x: auto;
            -webkit-overflow-scrolling: touch;
        }
        .table-scroll {
            overflow-x: auto;
            -webkit-overflow-scrolling: touch;
        }
        table {
            min-width: 980px;
            border-collapse: separate;
            border-spacing: 0;
            font-size: 13px;
        }
        th {
            position: sticky;
            top: 0;
            z-index: 1;
            padding: 14px 16px;
            border-bottom: 1px solid var(--admin-line);
            background: #f8fafc;
            color: #475569;
            font-size: 12px;
            letter-spacing: .03em;
        }
        td {
            padding: 14px 16px;
            color: #334155;
            vertical-align: middle;
        }
        tr:hover { background: #f8fafc; }
        .status {
            display: inline-flex;
            align-items: center;
            min-height: 26px;
            padding: 0 10px;
            border-radius: 999px;
        }
        .status.success { background: #dcfce7; color: #15803d; }
        .status.failed { background: #fee2e2; color: #b91c1c; }
        .status.pending { background: #fef3c7; color: #b45309; }
        .table-action {
            min-height: 34px !important;
            padding: 0 12px !important;
            border-radius: 999px !important;
            background: var(--admin-primary) !important;
            font-size: 12px !important;
        }
        .empty-state {
            padding: 58px 20px !important;
            color: var(--admin-muted) !important;
            background: linear-gradient(180deg, #fff, #f8fafc);
            text-align: center;
        }
        .pagination {
            border-top: 1px solid var(--admin-line);
            color: var(--admin-muted);
        }
        .pagination a {
            background: var(--admin-primary);
            font-size: 13px;
        }
        .card {
            padding: 24px;
        }
        .card h2 {
            color: var(--admin-text);
            letter-spacing: -.02em;
        }
        .provider-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 16px;
            margin-bottom: 20px;
        }
        .provider-card {
            padding: 0;
            overflow: hidden;
        }
        .provider-card-header {
            display: flex;
            align-items: flex-start;
            justify-content: space-between;
            gap: 14px;
            padding: 20px 22px 16px;
            border-bottom: 1px solid var(--admin-line);
            background: linear-gradient(180deg, #ffffff, #f8fafc);
        }
        .provider-title {
            display: flex;
            align-items: center;
            gap: 10px;
            margin-bottom: 6px;
        }
        .provider-title h3 {
            margin: 0;
            font-size: 18px;
            color: var(--admin-text);
            letter-spacing: -.02em;
        }
        .provider-code {
            padding: 3px 8px;
            border-radius: 999px;
            background: var(--admin-primary-soft);
            color: var(--admin-primary);
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 11px;
            font-weight: 700;
        }
        .provider-status {
            display: inline-flex;
            align-items: center;
            min-height: 28px;
            padding: 0 10px;
            border-radius: 999px;
            font-size: 12px;
            font-weight: 800;
            white-space: nowrap;
        }
        .provider-status.ready {
            background: #dcfce7;
            color: #15803d;
        }
        .provider-status.paused {
            background: #fef3c7;
            color: #b45309;
        }
        .provider-status.missing {
            background: #fee2e2;
            color: #b91c1c;
        }
        .provider-card-body {
            padding: 16px 22px 20px;
        }
        .provider-summary {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 10px;
            margin-bottom: 14px;
        }
        .provider-field-summary {
            padding: 10px 12px;
            border: 1px solid var(--admin-line);
            border-radius: 14px;
            background: #fff;
            min-width: 0;
        }
        .provider-field-summary .field-label {
            margin-bottom: 6px;
            color: var(--admin-muted);
            font-size: 11px;
            font-weight: 800;
        }
        .provider-field-summary code {
            display: block;
            max-width: 100%;
            overflow: hidden;
            color: #334155;
            font-size: 12px;
            text-overflow: ellipsis;
            white-space: nowrap;
        }
        .provider-meta {
            margin-bottom: 14px;
            color: var(--admin-muted);
            font-size: 12px;
        }
        .provider-config {
            margin-top: 12px;
            border: 1px solid var(--admin-line);
            border-radius: 16px;
            background: #f8fafc;
            overflow: hidden;
        }
        .provider-config summary {
            cursor: pointer;
            padding: 13px 15px;
            color: var(--admin-primary);
            font-size: 13px;
            font-weight: 800;
            list-style: none;
        }
        .provider-config summary::-webkit-details-marker {
            display: none;
        }
        .provider-config summary::before {
            content: "+ ";
        }
        .provider-config[open] summary::before {
            content: "- ";
        }
        .provider-config-inner {
            padding: 0 15px 15px;
        }
        .provider-form-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 14px;
        }
        .provider-form-grid .form-group.full {
            grid-column: 1 / -1;
        }
        .provider-actions {
            display: flex;
            flex-wrap: wrap;
            gap: 10px;
            align-items: center;
            margin-top: 14px;
        }
        .provider-help {
            margin: 8px 0 0;
            color: var(--admin-muted);
            font-size: 12px;
            line-height: 1.6;
        }
        .alert, .info-box {
            border-radius: 14px;
        }
        .logo-url-advanced {
            margin-top: 8px;
        }
        .logo-url-advanced summary {
            cursor: pointer;
            color: var(--admin-primary);
            font-size: 12px;
            font-weight: 700;
            list-style: none;
        }
        .logo-url-advanced summary::-webkit-details-marker {
            display: none;
        }
        .logo-url-advanced summary::before {
            content: "+ ";
        }
        .logo-url-advanced[open] summary::before {
            content: "- ";
        }
        .logo-url-advanced input {
            margin-top: 8px;
        }
        .logo-url-advanced .hint {
            margin-top: 5px;
            color: var(--admin-muted);
            font-size: 11px;
            line-height: 1.5;
        }
        @media (max-width: 1180px) {
            .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
            .provider-grid { grid-template-columns: 1fr; }
            .filters form > div,
            .filters form > div:nth-child(1),
            .filters form > div:nth-child(3),
            .filters form > div:nth-child(5) {
                grid-column: span 4;
            }
            .filters button[type="submit"], .filters a { grid-column: span 2; }
        }
        @media (max-width: 720px) {
            .header { padding: 14px 16px; }
            .header h1 { font-size: 18px; }
            .container { padding: 0 12px 28px; }
            .tabs { top: 65px; border-radius: 18px; }
            .stats { grid-template-columns: 1fr; }
            .stat-card { min-height: 104px; }
            .provider-card-header {
                flex-direction: column;
                align-items: stretch;
            }
            .provider-summary,
            .provider-form-grid {
                grid-template-columns: 1fr;
            }
            .provider-form-grid .form-group.full {
                grid-column: auto;
            }
            .filters form { grid-template-columns: 1fr; }
            .filters form > div,
            .filters form > div:nth-child(1),
            .filters form > div:nth-child(3),
            .filters form > div:nth-child(5),
            .filters button[type="submit"],
            .filters a {
                grid-column: 1 / -1;
            }
        }
    </style>
</head>
<body>
{% if not logged_in %}
    <!-- 登录页面 -->
    <div class="login-container">
        <div class="login-box">
            <h1>🔐 管理员登录</h1>
            {% if error %}
            <div class="error">{{ error }}</div>
            {% endif %}
            <form method="POST">
                <input type="hidden" name="action" value="login">
                <div class="form-group">
                    <label>管理员密码</label>
                    <input type="password" name="password" required autofocus>
                </div>
                <button type="submit" style="width: 100%;">登录</button>
            </form>
        </div>
    </div>
{% else %}
    <!-- 后台管理页面 -->
    <div class="header">
        <h1>💳 支付管理后台</h1>
        <a href="?action=logout" class="btn btn-logout">退出登录</a>
    </div>

    <div class="container">
        <!-- 标签页 -->
        <div class="tabs">
            <a class="tab-btn {% if active_tab == 'orders' %}active{% endif %}" href="/admin/login?tab=orders">订单管理</a>
            <a class="tab-btn {% if active_tab == 'credentials' %}active{% endif %}" href="/admin/login?tab=credentials">支付管理</a>
            <a class="tab-btn {% if active_tab == 'fee' %}active{% endif %}" href="/admin/login?tab=fee">费率设置</a>
            <a class="tab-btn {% if active_tab == 'branches' %}active{% endif %}" href="/admin/login?tab=branches">分部管理</a>
        </div>

        <!-- 订单管理标签页 -->
        <div id="tab-orders" class="tab-content {% if active_tab == 'orders' %}active{% endif %}">
            <!-- 统计卡片 -->
            <div class="stats">
                <div class="stat-card">
                    <h3>总订单数</h3>
                    <div class="value">{{ stats.total_orders }}</div>
                </div>
                <div class="stat-card success">
                    <h3>成功订单</h3>
                    <div class="value">{{ stats.success_orders }}</div>
                </div>
                <div class="stat-card failed">
                    <h3>失败订单</h3>
                    <div class="value">{{ stats.failed_orders }}</div>
                </div>
                <div class="stat-card pending">
                    <h3>处理中</h3>
                    <div class="value">{{ stats.pending_orders }}</div>
                </div>
                <div class="stat-card success">
                    <h3>成功金额</h3>
                    <div class="value">${{ "%.2f"|format(stats.success_amount) }}</div>
                </div>
                <div class="stat-card failed">
                    <h3>失败金额</h3>
                    <div class="value">${{ "%.2f"|format(stats.failed_amount) }}</div>
                </div>
                <div class="stat-card" style="border-left:4px solid #667eea;">
                    <h3>客户实付（base）</h3>
                    <div class="value" style="color:#667eea;">${{ "%.2f"|format(stats.base_total) }}</div>
                </div>
                <div class="stat-card" style="border-left:4px solid #f59e0b;">
                    <h3>手续费收入</h3>
                    <div class="value" style="color:#f59e0b;">${{ "%.2f"|format(stats.fee_total) }}</div>
                </div>
            </div>

            <!-- 高级筛选 -->
            <div class="filters">
                <form method="GET" style="display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end;">
                    <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">订单号</label>
                        <input type="text" name="search" placeholder="订单号关键字" value="{{ search }}" style="width:170px;"></div>
                    <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">卡号末4位</label>
                        <input type="text" name="last4" placeholder="如 4242" maxlength="4" value="{{ last4 }}" style="width:90px;"></div>
                    <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">客户邮箱</label>
                        <input type="text" name="email" placeholder="email 关键字" value="{{ email }}" style="width:160px;"></div>
                    <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">状态</label>
                        <select name="status">
                            <option value="">全部</option>
                            <option value="SUCCEEDED" {% if status_filter == 'SUCCEEDED' %}selected{% endif %}>成功</option>
                            <option value="FAILED" {% if status_filter == 'FAILED' %}selected{% endif %}>失败</option>
                            <option value="PENDING" {% if status_filter == 'PENDING' %}selected{% endif %}>处理中</option>
                        </select></div>
                    <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">分部</label>
                        <select name="branch">
                            <option value="">全部分部</option>
                            <option value="hq" {% if branch_filter == 'hq' %}selected{% endif %}>无分部 / 历史直收</option>
                            {% for b in branches %}
                            <option value="{{ b.id }}" {% if branch_filter == b.id|string %}selected{% endif %}>{{ b.name }} ({{ b.slug }})</option>
                            {% endfor %}
                        </select></div>
                    <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">起始日期</label>
                        <input type="date" name="start_date" value="{{ start_date }}"></div>
                    <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">结束日期</label>
                        <input type="date" name="end_date" value="{{ end_date }}"></div>
                    <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">最小金额 $</label>
                        <input type="number" name="min_amount" min="0" step="0.01" value="{{ min_amount }}" style="width:90px;"></div>
                    <div><label style="display:block;font-size:11px;color:#666;margin-bottom:3px;">最大金额 $</label>
                        <input type="number" name="max_amount" min="0" step="0.01" value="{{ max_amount }}" style="width:90px;"></div>
                    <button type="submit" style="background:#667eea;color:white;padding:8px 18px;border:none;border-radius:5px;cursor:pointer;">🔍 筛选</button>
                    <a href="/admin/login" style="background:#888;color:white;padding:8px 18px;border-radius:5px;text-decoration:none;font-size:13px;">清除</a>
                </form>
                <div class="filter-summary">共 <strong>{{ orders.total }}</strong> 条匹配，当前显示第 {{ orders.page }} / {{ orders.pages or 1 }} 页</div>
            </div>

            <!-- 订单列表 -->
            <div class="table-container">
                <table>
                    <thead>
                        <tr>
                            <th>订单号</th>
                            <th>时间</th>
                            <th>金额</th>
                            <th>卡头</th>
                            <th>卡号</th>
                            <th>客户</th>
                            <th>通道</th>
                            <th>状态</th>
                            <th>结果码</th>
                            <th>信用卡/网关错误</th>
                            <th>店匠回传</th>
                            <th>操作</th>
                        </tr>
                    </thead>
                    <tbody>
                        {% for order in orders.items %}
                        <tr>
                            <td><strong>{{ order.merchant_order_id }}</strong></td>
                            <td>{{ order.created_at.strftime('%Y-%m-%d %H:%M:%S') if order.created_at else '-' }}</td>
                            <td><strong>{{ order.currency }} {{ "%.2f"|format(order.amount_cents / 100) }}</strong></td>
                            <td><code style="font-family:monospace;font-size:13px;color:#555;">{{ order.card_bin or '------' }}</code></td>
                            <td>•••• {{ order.card_last4 or '****' }}</td>
                            <td>{{ order.customer_name or '-' }}</td>
                            <td><code style="font-size:11px;">{{ order.provider_code or 'diandianpay' }}</code></td>
                            <td>
                                {% if order.status == 'SUCCEEDED' %}
                                <span class="status success">成功</span>
                                {% elif order.status == 'PENDING' %}
                                <span class="status pending">处理中</span>
                                {% else %}
                                <span class="status failed">失败</span>
                                {% endif %}
                            </td>
                            <td>{{ order.result_code or '-' }}</td>
                            <td style="max-width: 300px; overflow: hidden; text-overflow: ellipsis;" title="{{ gateway_diagnostic(order) }}">{{ gateway_diagnostic(order) or '-' }}</td>
                            <td style="max-width: 320px; overflow: hidden; text-overflow: ellipsis; color:#9a3412;" title="{{ shoplazza_writeback_diagnostic(order) }}">{{ shoplazza_writeback_diagnostic(order) or '-' }}</td>
                            <td>
                                <button type="button" class="table-action" onclick="viewOrderDetails({{ order.id }})"
                                    style="padding: 6px 12px; background: #667eea; color: white; border: none; border-radius: 4px; cursor: pointer; font-size: 13px;">
                                    🔍 查看详情
                                </button>
                            </td>
                        </tr>
                        {% else %}
                        <tr>
                            <td colspan="12" class="empty-state">暂无订单记录</td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>

                {% if orders.pages > 1 %}
                <div class="pagination">
                    {% if orders.has_prev %}
                    <a href="?page={{ orders.prev_num }}{% if filter_qs %}&{{ filter_qs }}{% endif %}">‹ 上一页</a>
                    {% endif %}
                    <span style="margin: 0 15px;">第 {{ orders.page }} / {{ orders.pages }} 页 · 共 {{ orders.total }} 条</span>
                    {% if orders.has_next %}
                    <a href="?page={{ orders.next_num }}{% if filter_qs %}&{{ filter_qs }}{% endif %}">下一页 ›</a>
                    {% endif %}
                </div>
                {% endif %}
            </div>
        </div>

        <!-- 支付管理标签页 -->
        <div id="tab-credentials" class="tab-content {% if active_tab == 'credentials' %}active{% endif %}">
            <div class="card">
                <h2>支付通道配置</h2>
                <div class="info-box">
                    每个四方通道独立保存凭证，分部在「分部管理」里选择收款通道。切换分部通道只影响新订单，历史订单会保留原来的 <code>provider_code</code>。
                </div>
            </div>

            {% if message %}
            <div class="alert {{ message_type }}">{{ message }}</div>
            {% endif %}

            <div class="provider-grid">
            {% for status in provider_credentials %}
                <div class="card provider-card">
                    <div class="provider-card-header">
                        <div>
                            <div class="provider-title">
                                <h3>{{ status.name }}</h3>
                                <span class="provider-code">{{ status.code }}</span>
                            </div>
                            <div class="provider-meta">
                                {% if status.updated_at %}
                                    最后更新：{{ status.updated_at.strftime('%Y-%m-%d %H:%M:%S') }}{% if status.updated_by %} by {{ status.updated_by }}{% endif %}
                                {% else %}
                                    尚未保存过新配置
                                {% endif %}
                            </div>
                        </div>
                        {% if status.configured and status.enabled %}
                            <span class="provider-status ready">已配置 / 启用</span>
                        {% elif status.configured %}
                            <span class="provider-status paused">已配置 / 停用</span>
                        {% else %}
                            <span class="provider-status missing">未完整配置</span>
                        {% endif %}
                    </div>

                    <div class="provider-card-body">
                        <div class="provider-summary">
                            {% for field in status.credential_fields %}
                            <div class="provider-field-summary">
                                <div class="field-label">{{ field.label }}</div>
                                <code title="{{ status.masked.get(field.name) }}">{{ status.masked.get(field.name) }}</code>
                            </div>
                            {% endfor %}
                        </div>

                        <details class="provider-config">
                            <summary>配置 / 更新 {{ status.name }} 凭证</summary>
                            <div class="provider-config-inner">
                                <form method="POST">
                                    <input type="hidden" name="action" value="update_payment_provider">
                                    <input type="hidden" name="provider_code" value="{{ status.code }}">
                                    <div class="provider-form-grid">
                                        <div class="form-group">
                                            <label>启用状态</label>
                                            <select name="enabled">
                                                <option value="1" {% if status.enabled %}selected{% endif %}>启用</option>
                                                <option value="0" {% if not status.enabled %}selected{% endif %}>停用</option>
                                            </select>
                                        </div>
                                        {% for field in status.credential_fields %}
                                        <div class="form-group {% if field.type == 'textarea' %}full{% endif %}">
                                            <label>{{ field.label }}{% if field.required %} <span style="color:#dc2626;">*</span>{% endif %}</label>
                                            {% if field.type == 'textarea' %}
                                            <textarea name="{{ field.name }}" rows="5" placeholder="{{ field.placeholder }}（留空表示不修改）"></textarea>
                                            {% else %}
                                            <input type="text" name="{{ field.name }}" placeholder="{{ field.placeholder }}（留空表示不修改）">
                                            {% endif %}
                                        </div>
                                        {% endfor %}
                                    </div>

                                    <div class="provider-actions">
                                        <button type="submit">保存 {{ status.name }} 配置</button>
                                        <span class="provider-help">留空表示不修改原值；切换启用状态会立即影响新订单。</span>
                                    </div>
                                </form>

                                {% if status.code == 'diandianpay' %}
                                <div style="margin-top:16px;padding-top:16px;border-top:1px solid var(--admin-line);">
                                    <h3 style="margin-bottom:8px;font-size:14px;">测试凭证打通情况</h3>
                                    <p class="provider-help">
                                        使用当前生效的商户ID和私钥真实调用 DiandianPay，判断签名和身份认证是否正常。
                                    </p>
                                    <button type="button" id="test-cred-btn" onclick="testCredentials()"
                                        style="background:#28a745;margin-top:10px;">测试 DiandianPay 凭证</button>
                                    <div id="test-cred-result" style="margin-top: 15px;"></div>
                                </div>
                                {% endif %}
                            </div>
                        </details>
                    </div>
                </div>
            {% endfor %}
            </div>

            <div class="card">
                <h2>操作审计日志</h2>
                <div class="table-container">
                    <table>
                        <thead>
                            <tr>
                                <th>时间</th>
                                <th>操作</th>
                                <th>商户ID</th>
                                <th>IP地址</th>
                                <th>备注</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for audit in audits %}
                            <tr>
                                <td>{{ audit.created_at.strftime('%Y-%m-%d %H:%M:%S') if audit.created_at else '-' }}</td>
                                <td>{{ audit.action }}</td>
                                <td>{{ audit.merchant_id }}</td>
                                <td>{{ audit.ip_address }}</td>
                                <td>{{ audit.notes or '-' }}</td>
                            </tr>
                            {% else %}
                            <tr>
                                <td colspan="5" style="text-align: center; padding: 20px; color: #999;">暂无审计记录</td>
                            </tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- 分部管理标签页 -->
        <div id="tab-branches" class="tab-content {% if active_tab == 'branches' %}active{% endif %}">
            <div class="card">
                <h2>🏢 分部管理</h2>
                {% if message %}
                <div class="alert {{ message_type }}">{{ message }}</div>
                {% endif %}
                <p style="color:#666;margin-bottom:14px;line-height:1.7;">
                    每个分部有独立的支付 URL、独立费率、独立子后台登录。<br>
                    分部账号<strong>看不到</strong>完整卡号、凭证、费率，只能查看本分部订单。<br>
                    每个分部可以独立选择收款四方；当前默认通道为 DiandianPay。
                </p>

                <h3 style="font-size:15px;margin:18px 0 10px;color:#555;">➕ 创建新分部</h3>
                <form method="POST" action="/admin/login" enctype="multipart/form-data" style="background:#f8f9fa;padding:16px;border-radius:6px;margin-bottom:24px;">
                    <input type="hidden" name="action" value="create_branch">
                    <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:12px;">
                        <div class="form-group" style="margin:0;">
                            <label>分部 slug（URL用）</label>
                            <input type="text" name="slug" placeholder="如 tokyo, branch-a01" pattern="[a-z0-9][a-z0-9-]{1,38}[a-z0-9]" required>
                        </div>
                        <div class="form-group" style="margin:0;">
                            <label>分部名称</label>
                            <input type="text" name="name" placeholder="如 东京分部" required maxlength="100">
                        </div>
                        <div class="form-group" style="margin:0;">
                            <label>登录密码（≥8位）</label>
                            <input type="password" name="password" required minlength="8">
                        </div>
                        <div class="form-group" style="margin:0;">
                            <label>手续费率 % (0-{{ fee_rate_max }})</label>
                            <input type="number" name="fee_rate_pct" min="0" max="{{ fee_rate_max }}" step="0.01" value="0" required>
                        </div>
                        <div class="form-group" style="margin:0;">
                            <label>分部类型</label>
                            <select name="branch_type" id="create-branch-type" onchange="toggleBranchModeCreateFields()" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                                <option value="standard">标准分部（金额收银页）</option>
                                <option value="shoplazza">店匠分部（独立站白底结账 + Open API）</option>
                                <option value="h5_app">H5 App API 分部（对方系统调用我们的 API）</option>
                            </select>
                        </div>
                        <div class="form-group" style="margin:0;">
                            <label>收款四方通道</label>
                            <select name="payment_provider_code" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                                {% for p in payment_providers %}
                                <option value="{{ p.code }}" {% if p.code == 'diandianpay' %}selected{% endif %}>{{ p.name }}（{{ p.code }}）</option>
                                {% endfor %}
                            </select>
                            <div style="font-size:11px;color:#888;margin-top:4px;">先按分部保存通道，后续新增四方后可在这里切换。</div>
                        </div>
                        <div class="form-group" style="margin:0;">
                            <label>分部 Logo（可选）</label>
                            <input type="file" name="branch_logo_file" id="create-branch-logo-file" accept="image/png,image/jpeg,image/webp,image/gif">
                            <div style="font-size:11px;color:#888;margin-top:4px;">推荐直接上传图片。上传后支付页只显示这个 Logo，不需要再填写 URL。</div>
                            <details class="logo-url-advanced">
                                <summary>不用上传，改用图片 URL</summary>
                                <input type="text" name="branch_logo_url" id="create-branch-logo-url" placeholder="https://cdn.example.com/logo.png">
                                <div class="hint">只有图片已经放在 CDN/外部服务器时才需要填；上传文件时这里会自动忽略。</div>
                            </details>
                        </div>
                    </div>
                    <div id="create-h5-panel" style="display:none;background:#fff;border:1px solid #e0e0e0;border-radius:8px;padding:16px;margin-bottom:16px;">
                        <h4 style="margin:0 0 12px;font-size:14px;color:#333;">H5 App API 接入</h4>
                        <p style="font-size:12px;color:#666;margin:0 0 12px;line-height:1.6;">对方系统通过签名 API 创建支付会话，我们返回 <code>pay_url</code>。商品和价格由对方系统计算并签名提交，<code>items</code> 明细合计必须等于 <code>amount_cents</code>。</p>
                        <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;">
                            <div class="form-group" style="margin:0;">
                                <label>默认支付结果通知 URL（可选）</label>
                                <input type="url" name="h5_notify_url" placeholder="https://app.example.com/pay/notify">
                            </div>
                            <div class="form-group" style="margin:0;">
                                <label>默认支付后返回 URL（可选）</label>
                                <input type="url" name="h5_return_url" placeholder="https://app.example.com/pay/return">
                            </div>
                        </div>
                    </div>
                    <div id="create-shoplazza-panel" style="display:none;background:#fff;border:1px solid #e0e0e0;border-radius:8px;padding:16px;margin-bottom:16px;">
                        <h4 style="margin:0 0 12px;font-size:14px;color:#333;">店匠应用连接</h4>
                        <p style="font-size:12px;color:#666;margin:0 0 12px;line-height:1.6;">
                            在店匠后台创建<strong>私有应用</strong>，勾选订单/商品/主题等权限，复制 <code>Access-Token</code> 与店铺域名（如 <code>peptila.myshoplaza.com</code>）。
                            点击「绑定店匠」必须同时完成 Script Tag、主题 head guard/bridge、App Proxy 注册；任一失败都会回滚并显示失败原因
                            <code>/apps/zf-checkout</code>。为避免店匠 App Proxy 未生效时把买家送到店铺 404，前台默认仍走我们的
                            <code>/checkout-start</code>；只有设置 <code>SHOPLAZZA_APP_PROXY_PRIMARY=true</code> 时才把 App Proxy 作为主跳转。
                            若主题写入失败，请在 Custom Code App 分别粘贴 Cart / 商详页兜底代码。
                            绑定后可在下方「跳转监控」查看 24h 拦截率与漏跳率。
                        </p>
                        <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;">
                            <div class="form-group" style="margin:0;">
                                <label>店铺域名</label>
                                <input type="text" name="shoplazza_store_host" placeholder="peptila.myshoplaza.com">
                            </div>
                            <div class="form-group" style="margin:0;">
                                <label>API 版本</label>
                                <select name="shoplazza_api_version" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                                    <option value="2020-01" selected>2020-01</option>
                                    <option value="2020-07">2020-07</option>
                                    <option value="2025-06">2025-06（开发预览版）</option>
                                </select>
                            </div>
                            <div class="form-group" style="margin:0;grid-column:1/-1;">
                                <label>Access Token</label>
                                <input type="password" name="shoplazza_access_token" autocomplete="new-password" placeholder="私有应用 Token">
                            </div>
                            <div class="form-group" style="margin:0;grid-column:1/-1;">
                                <label>主题 ID（可选）</label>
                                <input type="text" name="shoplazza_theme_id" placeholder="默认主题接口抓不到时填写">
                                <div style="font-size:11px;color:#888;margin-top:4px;">如果 /themes/default-theme 抓不到默认主题，可在店匠主题后台/接口中复制 theme_id 后填这里，绑定会优先使用。</div>
                            </div>
                            <div class="form-group" style="margin:0;">
                                <label>支付渠道 name</label>
                                <input type="text" name="shoplazza_payment_channel_name" placeholder="例如：手动标记支付">
                            </div>
                            <div class="form-group" style="margin:0;">
                                <label>支付渠道 channel</label>
                                <input type="text" name="shoplazza_payment_channel" placeholder="以 /payment/channels 返回为准">
                            </div>
                            <div class="form-group" style="margin:0;grid-column:1/-1;">
                                <label>支付渠道 method</label>
                                <input type="text" name="shoplazza_payment_method" placeholder="以 /payment/channels 返回为准">
                                <div style="font-size:11px;color:#888;margin-top:4px;">先保存 Token 后点「测试连接」，后台会记录真实 /payment/channels 返回；这里按返回值填写，写回订单只使用这组配置。</div>
                            </div>
                            <div class="form-group" style="margin:0;">
                                <label>结账布局</label>
                                <select name="checkout_layout" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                                    <option value="single">单页结账</option>
                                    <option value="steps">智能分页</option>
                                </select>
                            </div>
                            <div class="form-group" style="margin:0;">
                                <label>固定运费（美元）</label>
                                <input type="number" name="shipping_fee" min="0" step="0.01" value="0" placeholder="0.00">
                            </div>
                            <div class="form-group" style="margin:0;grid-column:1/-1;">
                                <label>运费名称</label>
                                <input type="text" name="shipping_label" value="Standard Shipping" maxlength="100">
                            </div>
                            <div class="form-group" style="margin:0;grid-column:1/-1;">
                                <label>配送说明文案</label>
                                <input type="text" name="shipping_note" value="Tracked delivery after payment confirmation" maxlength="180" placeholder="Tracked delivery after payment confirmation">
                                <div style="font-size:11px;color:#888;margin-top:4px;">显示在配送方式下方，可自定义为例如：Payment confirmed, tracking number will be emailed.</div>
                            </div>
                            <div class="form-group" style="margin:0;grid-column:1/-1;">
                                <label>免邮引导文案</label>
                                <input type="text" name="free_shipping_hint" value="Add {amount} more for free shipping" maxlength="180" placeholder="Add {amount} more for free shipping">
                                <div style="font-size:11px;color:#888;margin-top:4px;">未达到免邮时显示；<code>{amount}</code> 会自动替换为还差金额。</div>
                            </div>
                            <div class="form-group" style="margin:0;grid-column:1/-1;">
                                <label>阶梯运费规则</label>
                                <div id="create-shipping-rule-list"></div>
                                <button type="button" onclick="addShippingRuleRow('create')" style="margin-top:8px;background:#eef2ff;color:#3730a3;border:1px solid #c7d2fe;padding:6px 10px;border-radius:5px;cursor:pointer;font-size:12px;">+ 添加运费规则</button>
                                <input type="hidden" name="shipping_rules_mode" value="visual">
                                <textarea name="shipping_rules" rows="3" style="display:none;"></textarea>
                                <div style="font-size:11px;color:#888;margin-top:4px;">固定运费 = 未满任何门槛时收取的运费；例如满 100 免邮时，请先把固定运费填 9.99，再添加“满 100 / 运费 0”。</div>
                            </div>
                            <div class="form-group" style="margin:0;grid-column:1/-1;">
                                <label>优惠码来源</label>
                                <select name="discount_source" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                                    <option value="local">只用我们后台优惠码</option>
                                    <option value="shoplazza_first">店匠官方优先，失败再用我们后台</option>
                                    <option value="shoplazza">只用店匠官方优惠码</option>
                                </select>
                                <div style="font-size:11px;color:#888;margin-top:4px;">店匠官方会查询店铺 Discount API；复杂优惠仍建议先让店匠购物车应用。</div>
                            </div>
                            <div class="form-group" style="margin:0;grid-column:1/-1;">
                                <label>优惠码规则</label>
                                <div id="create-discount-rule-list"></div>
                                <button type="button" onclick="addDiscountRuleRow('create')" style="margin-top:8px;background:#eef2ff;color:#3730a3;border:1px solid #c7d2fe;padding:6px 10px;border-radius:5px;cursor:pointer;font-size:12px;">+ 添加优惠码</button>
                                <input type="hidden" name="discount_rules_mode" value="visual">
                                <textarea name="discount_rules" rows="3" style="display:none;"></textarea>
                                <div style="font-size:11px;color:#888;margin-top:4px;">员工只填：优惠码、折扣类型、优惠值、满多少可用。保存后由后端统一验证。</div>
                            </div>
                            <div class="form-group" style="margin:0;grid-column:1/-1;">
                                <label>离开挽留优惠</label>
                                <select name="exit_offer_enabled" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                                    <option value="0">关闭</option>
                                    <option value="1">开启：客户准备离开时弹出一次优惠提示</option>
                                </select>
                                <div style="font-size:11px;color:#888;margin-top:4px;">不会强制拦截离开；优惠码仍由后端验证。</div>
                            </div>
                            <div class="form-group" style="margin:0;">
                                <label>挽留优惠码</label>
                                <input type="text" name="exit_offer_code" placeholder="例如 SAVE5" maxlength="40" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                            </div>
                            <div class="form-group" style="margin:0;grid-column:1/-1;">
                                <label>海报图片 URL（可选）</label>
                                <input type="url" name="exit_offer_image_url" placeholder="https://cdn.example.com/checkout-offer.jpg" maxlength="500" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                                <div style="font-size:11px;color:#888;margin-top:4px;">建议 1200×700 或 900×600，放促销海报、产品图或品牌图；不填则使用纯文字弹窗。</div>
                            </div>
                            <div class="form-group" style="margin:0;">
                                <label>海报小标题</label>
                                <input type="text" name="exit_offer_kicker" value="Limited checkout offer" maxlength="120" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                            </div>
                            <div class="form-group" style="margin:0;">
                                <label>弹窗标题</label>
                                <input type="text" name="exit_offer_title" value="Wait, take an extra offer" maxlength="120" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                            </div>
                            <div class="form-group" style="margin:0;grid-column:1/-1;">
                                <label>弹窗文案</label>
                                <input type="text" name="exit_offer_message" value="Apply this limited checkout offer before you leave." maxlength="240" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                            </div>
                            <div class="form-group" style="margin:0;">
                                <label>应用按钮文字</label>
                                <input type="text" name="exit_offer_apply_text" value="Apply offer" maxlength="80" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                            </div>
                            <div class="form-group" style="margin:0;">
                                <label>拒绝按钮文字</label>
                                <input type="text" name="exit_offer_decline_text" value="No thanks" maxlength="80" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                            </div>
                        </div>
                    </div>
                    <p style="margin:0 0 12px;color:#888;font-size:12px;">店匠分部使用白底独立结账页 <code>/b/slug/</code>，需在上方填写 Token 后才能拉取商品并回写订单。</p>
                    <button type="submit" style="background:#28a745;color:white;padding:10px 24px;border:none;border-radius:5px;cursor:pointer;">创建分部</button>
                </form>

                <h3 style="font-size:15px;margin:18px 0 10px;color:#555;">📋 已有分部（{{ branches|length }}）</h3>
                {% if not branches %}
                    <div style="text-align:center;padding:30px;color:#999;background:#f8f9fa;border-radius:6px;">暂无分部，创建第一个吧</div>
                {% else %}
                <table style="width:100%;border-collapse:collapse;font-size:13px;">
                    <thead>
                        <tr style="background:#f8f9fa;">
                            <th style="padding:10px;text-align:left;border-bottom:2px solid #ddd;">分部</th>
                            <th style="padding:10px;text-align:left;border-bottom:2px solid #ddd;">支付链接</th>
                            <th style="padding:10px;text-align:left;border-bottom:2px solid #ddd;">后台登录</th>
                            <th style="padding:10px;text-align:left;border-bottom:2px solid #ddd;">费率</th>
                            <th style="padding:10px;text-align:left;border-bottom:2px solid #ddd;">订单数</th>
                            <th style="padding:10px;text-align:left;border-bottom:2px solid #ddd;">状态</th>
                            <th style="padding:10px;text-align:left;border-bottom:2px solid #ddd;">操作</th>
                        </tr>
                    </thead>
                    <tbody>
                    {% for b in branches %}
                        <tr style="border-bottom:1px solid #f0f0f0;">
                            <td style="padding:10px;"><strong>{{ b.name }}</strong>
                                {% if b.branch_type == 'shoplazza' %}<span style="background:#fff3cd;color:#856404;font-size:10px;padding:1px 6px;border-radius:8px;margin-left:4px;">店匠</span>{% endif %}
                                <br><code style="font-size:11px;color:#888;">{{ b.slug }}</code></td>
                            <td style="padding:10px;">
                                <code style="font-size:11px;">/b/{{ b.slug }}/</code>
                                <br><span style="font-size:10px;color:#666;">通道：{{ b.payment_provider_code or 'diandianpay' }}</span>
                                {% if b.branch_type == 'shoplazza' %}
                                <br>
                                <span style="font-size:10px;color:#666;">
                                    {% if b.shoplazza_token_enc and b.shoplazza_store_host %}API 已配置{% else %}待配置 Token{% endif %}
                                    · {{ b.checkout_layout or 'single' }}
                                    {% if b.shoplazza_store_name %} · 店铺名：{{ b.shoplazza_store_name }}{% endif %}
                                    · {% if b.shoplazza_script_status == 'bound' %}<span style="color:#16a34a;">已绑定店匠</span>{% elif b.shoplazza_script_status == 'error' %}<span style="color:#dc2626;">绑定异常</span>{% else %}<span style="color:#9a6700;">未绑定店匠</span>{% endif %}
                                    {% if b.shoplazza_app_proxy_id %} · <span style="color:#16a34a;">App Proxy</span>{% endif %}
                                </span>
                                {% endif %}
                                {% if b.branch_type == 'h5_app' %}
                                <br>
                                <span style="font-size:10px;color:#666;">H5 App ID：<code>{{ b.h5_app_id or '待生成' }}</code></span>
                                {% endif %}
                                <button type="button" onclick="copyToClipboard(window.location.origin + '/b/{{ b.slug }}/')" style="margin-left:4px;background:#667eea;color:white;border:none;padding:2px 8px;border-radius:3px;cursor:pointer;font-size:11px;">复制</button>
                                {% if b.branch_type == 'shoplazza' %}
                                <button type="button" onclick="copyShoplazzaScript('{{ b.slug }}')" style="margin-left:4px;background:#111827;color:white;border:none;padding:2px 8px;border-radius:3px;cursor:pointer;font-size:11px;">复制店匠脚本</button>
                                {% endif %}
                            </td>
                            <td style="padding:10px;">
                                <code style="font-size:11px;">/b/{{ b.slug }}/admin</code>
                            </td>
                            <td style="padding:10px;"><strong>{{ "%.2f"|format(b.fee_rate_pct) }}%</strong></td>
                            <td style="padding:10px;">{{ branch_order_counts.get(b.id, 0) }}</td>
                            <td style="padding:10px;">
                                {% if b.active %}<span style="color:#16a34a;">✓ 启用</span>{% else %}<span style="color:#dc2626;">✗ 停用</span>{% endif %}
                            </td>
                            <td style="padding:10px;">
                                <button type="button" class="edit-branch-btn"
                                    data-id="{{ b.id }}"
                                    data-name="{{ b.name }}"
                                    data-fee="{{ b.fee_rate_pct }}"
                                    data-active="{{ '1' if b.active else '0' }}"
                                    data-type="{{ b.branch_type }}"
                                    data-provider-code="{{ b.payment_provider_code or 'diandianpay' }}"
                                    data-layout="{{ b.checkout_layout or 'single' }}"
                                    data-shipping-cents="{{ b.shipping_fee_cents or 0 }}"
                                    data-shipping-label="{{ b.shipping_label or 'Standard Shipping' }}"
                                    data-shipping-rules="{{ (b.shipping_rules_json or '')|e }}"
                                    data-shipping-note="{{ (b.shipping_note or 'Tracked delivery after payment confirmation')|e }}"
                                    data-free-shipping-hint="{{ (b.free_shipping_hint or 'Add {amount} more for free shipping')|e }}"
                                    data-discount-source="{{ b.discount_source or 'local' }}"
                                    data-discount-rules="{{ (b.discount_rules_json or '')|e }}"
                                    data-exit-offer-enabled="{{ '1' if b.exit_offer_enabled else '0' }}"
                                    data-exit-offer-code="{{ (b.exit_offer_code or '')|e }}"
                                    data-exit-offer-kicker="{{ (b.exit_offer_kicker or 'Limited checkout offer')|e }}"
                                    data-exit-offer-title="{{ (b.exit_offer_title or 'Wait, take an extra offer')|e }}"
                                    data-exit-offer-message="{{ (b.exit_offer_message or 'Apply this limited checkout offer before you leave.')|e }}"
                                    data-exit-offer-image-url="{{ (b.exit_offer_image_url or '')|e }}"
                                    data-exit-offer-apply-text="{{ (b.exit_offer_apply_text or 'Apply offer')|e }}"
                                    data-exit-offer-decline-text="{{ (b.exit_offer_decline_text or 'No thanks')|e }}"
                                    data-store-host="{{ (b.shoplazza_store_host or '')|e }}"
                                    data-api-version="{{ (b.shoplazza_api_version if b.shoplazza_api_version in ['2020-01', '2020-07', '2025-06'] else '2020-01')|e }}"
                                    data-has-token="{{ '1' if b.shoplazza_token_enc else '0' }}"
                                    data-theme-id="{{ (b.shoplazza_theme_id or '')|e }}"
                                    data-payment-channel-name="{{ (b.shoplazza_payment_channel_name or '')|e }}"
                                    data-payment-channel="{{ (b.shoplazza_payment_channel or '')|e }}"
                                    data-payment-method="{{ (b.shoplazza_payment_method or '')|e }}"
                                    data-payment-channels-snapshot="{{ (b.shoplazza_payment_channels_snapshot or '')|e }}"
                                    data-branch-logo-url="{{ (b.branch_logo_url or '')|e }}"
                                    data-h5-app-id="{{ (b.h5_app_id or '')|e }}"
                                    data-h5-notify-url="{{ (b.h5_notify_url or '')|e }}"
                                    data-h5-return-url="{{ (b.h5_return_url or '')|e }}"
                                    style="background:#ffc107;border:none;padding:4px 10px;border-radius:3px;cursor:pointer;font-size:12px;">编辑</button>
                                <form method="POST" action="/admin/login?tab=branches" style="display:inline;"
                                      onsubmit="return confirm('确定删除分部 {{ b.name }}（{{ b.slug }}）？\\n\\n历史订单会保留为无分部/历史直收，分部支付链接、子后台、H5/店匠会话和脚本事件会被清理。此操作不可恢复。')">
                                    <input type="hidden" name="branch_id" value="{{ b.id }}">
                                    <button type="submit" name="action" value="delete_branch"
                                        style="background:#991b1b;color:white;border:none;padding:4px 10px;border-radius:3px;cursor:pointer;font-size:12px;margin-left:4px;">
                                        删除
                                    </button>
                                </form>
                                {% if b.branch_type == 'shoplazza' %}
                                <form method="POST" action="/admin/login?tab=branches" style="display:inline;">
                                    <input type="hidden" name="branch_id" value="{{ b.id }}">
                                    <button type="submit" name="action" value="test_shoplazza"
                                        style="background:#0ea5e9;color:white;border:none;padding:4px 10px;border-radius:3px;cursor:pointer;font-size:12px;margin-left:4px;">
                                        测试连接
                                    </button>
                                </form>
                                <form method="POST" action="/admin/login?tab=branches" style="display:inline;">
                                    <input type="hidden" name="branch_id" value="{{ b.id }}">
                                    <button type="submit" name="action" value="bind_shoplazza"
                                        style="background:#16a34a;color:white;border:none;padding:4px 10px;border-radius:3px;cursor:pointer;font-size:12px;margin-left:4px;">
                                        绑定店匠
                                    </button>
                                </form>
                                <form method="POST" action="/admin/login?tab=branches" style="display:inline;">
                                    <input type="hidden" name="branch_id" value="{{ b.id }}">
                                    <button type="submit" name="action" value="diagnose_shoplazza_theme"
                                        style="background:#7c3aed;color:white;border:none;padding:4px 10px;border-radius:3px;cursor:pointer;font-size:12px;margin-left:4px;">
                                        主题诊断
                                    </button>
                                </form>
                                <form method="POST" action="/admin/login?tab=branches" style="display:inline;" onsubmit="return confirm('确定取消店匠脚本绑定？')">
                                    <input type="hidden" name="branch_id" value="{{ b.id }}">
                                    <button type="submit" name="action" value="unbind_shoplazza"
                                        style="background:#dc2626;color:white;border:none;padding:4px 10px;border-radius:3px;cursor:pointer;font-size:12px;margin-left:4px;">
                                        取消绑定
                                    </button>
                                </form>
                                {% endif %}
                            </td>
                        </tr>
                    {% endfor %}
                    </tbody>
                </table>
                {% endif %}

                {% set shoplazza_branches = branches|selectattr('branch_type', 'equalto', 'shoplazza')|list %}
                {% if shoplazza_branches %}
                <div style="margin-top:24px;padding:16px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;">
                    <h3 style="margin:0 0 8px;font-size:15px;color:#111827;">📡 店匠跳转监控（近 24 小时）</h3>
                    <p style="margin:0 0 14px;font-size:12px;color:#64748b;line-height:1.6;">
                        数据来自前台 <code>shoplazza-cart.js</code> 上报。
                        <strong>成功跳转</strong>只统计已经发起 redirect 的事件；<code>session_ok</code> 只代表 session 创建成功，不再计入跳转成功。
                        <strong>结账尝试</strong>会去重掉 pointer/click 等命中信号；同步错误和跳转错误分开显示，避免正常购物车同步把异常原因淹没。
                    </p>
                    <table style="width:100%;border-collapse:collapse;font-size:12px;">
                        <thead>
                            <tr style="background:#eef2ff;color:#3730a3;text-align:left;">
                                <th style="padding:8px;">分部</th>
                                <th style="padding:8px;">脚本加载</th>
                                <th style="padding:8px;">结账尝试</th>
                                <th style="padding:8px;">Session 已建</th>
                                <th style="padding:8px;">成功跳转</th>
                                <th style="padding:8px;">漏跳恢复</th>
                                <th style="padding:8px;">同步/跳转错误</th>
                                <th style="padding:8px;">跳转率</th>
                                <th style="padding:8px;">漏跳率</th>
                                <th style="padding:8px;">状态</th>
                            </tr>
                        </thead>
                        <tbody>
                        {% for b in shoplazza_branches %}
                            {% set st = shoplazza_script_stats.get(b.id, {}) %}
                            <tr style="border-top:1px solid #e5e7eb;">
                                <td style="padding:8px;"><code>{{ b.slug }}</code>
                                    {% if b.shoplazza_app_proxy_id %}<br><span style="color:#64748b;">App Proxy ✓</span>{% endif %}
                                </td>
                                <td style="padding:8px;">{{ st.get('loads', 0) }}</td>
                                <td style="padding:8px;">{{ st.get('intercepts', 0) }}</td>
                                <td style="padding:8px;">{{ st.get('session_ready', 0) }}</td>
                                <td style="padding:8px;">{{ st.get('successes', 0) }}</td>
                                <td style="padding:8px;">{{ st.get('leaks', 0) }}</td>
                                <td style="padding:8px;">{{ st.get('sync_errors', 0) }} / {{ st.get('redirect_errors', 0) }}</td>
                                <td style="padding:8px;">{{ st.get('success_rate_pct', 0) }}%</td>
                                <td style="padding:8px;">{{ st.get('leak_rate_pct', 0) }}%</td>
                                <td style="padding:8px;">
                                    {% if st.get('health') == 'good' %}<span style="color:#16a34a;">正常</span>
                                    {% elif st.get('health') == 'warn' %}<span style="color:#d97706;">关注</span>
                                    {% elif st.get('health') == 'bad' %}<span style="color:#dc2626;">异常</span>
                                    {% else %}<span style="color:#94a3b8;">暂无数据</span>{% endif %}
                                </td>
                            </tr>
                            {% if st.get('top_events') %}
                            <tr style="background:#fafafa;">
                                <td colspan="10" style="padding:6px 8px 10px;color:#64748b;font-size:11px;">
                                    Top 事件：
                                    {% for ev, cnt in st.get('top_events', []) %}{{ ev }}×{{ cnt }}{% if not loop.last %} · {% endif %}{% endfor %}
                                    {% if st.get('error_events') %}
                                        <br>错误事件：
                                        {% for ev, cnt in st.get('error_events', []) %}{{ ev }}×{{ cnt }}{% if not loop.last %} · {% endif %}{% endfor %}
                                    {% endif %}
                                </td>
                            </tr>
                            {% endif %}
                        {% endfor %}
                        </tbody>
                    </table>
                </div>
                {% endif %}
            </div>
        </div>

        <!-- 编辑分部 modal -->
        <style>
            .edit-branch-sections { display:grid; gap:10px; }
            .edit-section { border:1px solid #e5e7eb; border-radius:10px; background:#fff; overflow:hidden; }
            .edit-section summary { list-style:none; cursor:pointer; padding:12px 14px; background:#f8fafc; display:flex; align-items:center; justify-content:space-between; gap:12px; font-size:14px; font-weight:700; color:#111827; }
            .edit-section summary::-webkit-details-marker { display:none; }
            .edit-section summary span { font-size:12px; font-weight:400; color:#6b7280; }
            .edit-section summary::after { content:"展开"; font-size:11px; color:#64748b; font-weight:700; }
            .edit-section[open] summary::after { content:"收起"; }
            .edit-section-body { padding:14px; display:grid; grid-template-columns:1fr 1fr; gap:12px; }
            .edit-section-body .form-group { margin:0; }
            .edit-section-body .full { grid-column:1/-1; }
            @media (max-width: 720px) { .edit-section-body { grid-template-columns:1fr; } .edit-section-body .full { grid-column:auto; } }
        </style>
        <div id="edit-branch-modal" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.5);z-index:1000;align-items:center;justify-content:center;overflow:auto;padding:20px;">
            <div style="background:white;max-width:760px;width:100%;border-radius:10px;padding:24px;max-height:90vh;overflow:auto;">
                <h3 style="margin-bottom:14px;">✏️ 编辑分部</h3>
                <form method="POST" action="/admin/login?tab=branches" id="edit-branch-form" enctype="multipart/form-data" novalidate>
                    <input type="hidden" name="action" id="edit-branch-action" value="update_branch">
                    <input type="hidden" name="branch_id" id="edit-branch-id">
                    <div class="edit-branch-sections">
                    <details class="edit-section" open>
                        <summary>基础信息 <span>名称、类型、状态、费率、密码</span></summary>
                        <div class="edit-section-body">
                    <div class="form-group">
                        <label>分部名称</label>
                        <input type="text" name="name" id="edit-branch-name" maxlength="100">
                    </div>
                    <div class="form-group">
                        <label>分部类型</label>
                        <select name="branch_type" id="edit-branch-type" onchange="toggleBranchModeEditFields()" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                            <option value="standard">标准分部</option>
                            <option value="shoplazza">店匠分部（独立站结账）</option>
                            <option value="h5_app">H5 App API 分部</option>
                        </select>
                    </div>
                    <div class="form-group">
                        <label>收款四方通道</label>
                        <select name="payment_provider_code" id="edit-payment-provider-code" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                            {% for p in payment_providers %}
                            <option value="{{ p.code }}">{{ p.name }}（{{ p.code }}）</option>
                            {% endfor %}
                        </select>
                        <div style="font-size:11px;color:#888;margin-top:4px;">切换后只影响新支付订单，历史订单保留原通道记录。</div>
                    </div>
                    <div class="form-group">
                        <label>手续费率 % (0-{{ fee_rate_max }})</label>
                        <input type="number" name="fee_rate_pct" id="edit-branch-fee" min="0" max="{{ fee_rate_max }}" step="0.01">
                    </div>
                    <div class="form-group">
                        <label>状态</label>
                        <select name="active" id="edit-branch-active">
                            <option value="1">启用</option>
                            <option value="0">停用（支付链接立即 404，已有订单仍在）</option>
                        </select>
                    </div>
                    <div class="form-group">
                        <label>重置密码（留空则不改，至少8位）</label>
                        <input type="password" name="password" minlength="8">
                    </div>
                    <div class="form-group full">
                        <label>分部 Logo</label>
                        <div id="edit-branch-logo-preview" style="display:none;margin-bottom:8px;">
                            <img id="edit-branch-logo-img" alt="Branch logo" onerror="this.removeAttribute('src');this.closest('#edit-branch-logo-preview').style.display='none';" style="max-width:180px;max-height:70px;object-fit:contain;border:1px solid #e5e7eb;border-radius:8px;padding:6px;background:#fff;">
                        </div>
                        <input type="file" name="branch_logo_file" id="edit-branch-logo-file" accept="image/png,image/jpeg,image/webp,image/gif">
                        <div style="font-size:11px;color:#888;margin-top:4px;">推荐直接上传图片。不上传、不清除，就保留当前 Logo。</div>
                        <details class="logo-url-advanced" id="edit-logo-url-advanced">
                            <summary>不用上传，改用图片 URL</summary>
                            <input type="text" name="branch_logo_url" id="edit-branch-logo-url" maxlength="1000" placeholder="https://cdn.example.com/logo.png">
                            <div class="hint">只有图片已经放在 CDN/外部服务器时才需要填；上传文件时这里会自动忽略。</div>
                        </details>
                        <label style="display:flex;gap:8px;align-items:center;font-weight:normal;margin-top:28px;">
                            <input type="checkbox" name="clear_branch_logo" value="1" id="edit-clear-branch-logo"> 清除分部 Logo
                        </label>
                    </div>
                        </div>
                    </details>
                    <div id="edit-h5-panel" style="display:none;">
                    <details class="edit-section" open>
                        <summary>H5 App API <span>App ID、Secret、通知回调、返回地址</span></summary>
                        <div class="edit-section-body">
                            <div class="form-group">
                                <label>App ID</label>
                                <input type="text" id="edit-h5-app-id" readonly style="background:#f8fafc;">
                            </div>
                            <div class="form-group">
                                <label>Secret</label>
                                <div style="font-size:12px;color:#666;background:#fff7ed;border:1px solid #fed7aa;border-radius:6px;padding:10px;line-height:1.6;">
                                    Secret 只在创建或重置时显示一次；请让对方服务端保存，不要放前端。
                                </div>
                                <label style="display:flex;gap:8px;align-items:center;font-weight:normal;margin-top:8px;">
                                    <input type="checkbox" name="h5_reset_secret" value="1"> 重置 Secret（保存后显示新 Secret）
                                </label>
                            </div>
                            <div class="form-group">
                                <label>默认支付结果通知 URL（可选）</label>
                                <input type="url" name="h5_notify_url" id="edit-h5-notify-url" maxlength="500" placeholder="https://app.example.com/pay/notify">
                            </div>
                            <div class="form-group">
                                <label>默认支付后返回 URL（可选）</label>
                                <input type="url" name="h5_return_url" id="edit-h5-return-url" maxlength="500" placeholder="https://app.example.com/pay/return">
                            </div>
                            <div style="font-size:12px;color:#475569;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:10px;line-height:1.7;">
                                API：<code>POST /api/v1/h5/payment-sessions</code>。请求必须带 <code>external_order_id</code>、<code>amount_cents</code>、<code>currency</code>、<code>items</code>，商品明细合计必须等于金额。签名头：<code>X-App-Id</code>、<code>X-Timestamp</code>、<code>X-Nonce</code>、<code>X-Signature</code>。签名内容：<code>timestamp + "." + nonce + "." + raw_body</code>，算法 HMAC-SHA256。支付成功通知也会使用同一套签名头回调给对方。
                            </div>
                            <div class="form-group" style="grid-column:1/-1;">
                                <label>给 H5 App 技术方的 API 文档</label>
                                <button type="button" onclick="copyH5ApiDocs()" style="background:#111827;color:white;border:none;padding:6px 12px;border-radius:5px;cursor:pointer;font-size:12px;margin-bottom:8px;">复制完整 API 文档</button>
                                <pre id="edit-h5-api-docs" style="white-space:pre-wrap;background:#0f172a;color:#e5e7eb;border-radius:8px;padding:12px;max-height:360px;overflow:auto;font-size:12px;line-height:1.55;"></pre>
                            </div>
                        </div>
                    </details>
                    </div>
                    <div id="edit-shoplazza-panel" style="display:none;">
                    <details class="edit-section" open>
                        <summary>店匠 Open API <span>店铺域名、Token、结账布局</span></summary>
                        <div class="edit-section-body">
                        <div class="form-group">
                            <label>店铺域名</label>
                            <input type="text" name="shoplazza_store_host" id="edit-store-host" placeholder="store.myshoplaza.com">
                        </div>
                        <div class="form-group">
                            <label>API 版本</label>
                            <select name="shoplazza_api_version" id="edit-api-version" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                                <option value="2020-01">2020-01</option>
                                <option value="2020-07">2020-07</option>
                                <option value="2025-06">2025-06（开发预览版）</option>
                            </select>
                        </div>
                        <div class="form-group">
                            <label>Access Token <span id="edit-token-hint" style="font-weight:normal;color:#888;font-size:12px;"></span></label>
                            <input type="password" name="shoplazza_access_token" id="edit-access-token" autocomplete="new-password" placeholder="留空表示不修改">
                        </div>
                        <div class="form-group">
                            <label>主题 ID（可选）</label>
                            <input type="text" name="shoplazza_theme_id" id="edit-theme-id" placeholder="默认主题接口抓不到时填写">
                            <div style="font-size:11px;color:#888;margin-top:4px;">填写后绑定会优先用这个 theme_id，不再依赖 /themes/default-theme。</div>
                        </div>
                        <div class="form-group">
                            <label>支付渠道 name</label>
                            <input type="text" name="shoplazza_payment_channel_name" id="edit-payment-channel-name" placeholder="例如：手动标记支付">
                        </div>
                        <div class="form-group">
                            <label>支付渠道 channel</label>
                            <input type="text" name="shoplazza_payment_channel" id="edit-payment-channel" placeholder="以 /payment/channels 返回为准">
                        </div>
                        <div class="form-group">
                            <label>支付渠道 method</label>
                            <input type="text" name="shoplazza_payment_method" id="edit-payment-method" placeholder="以 /payment/channels 返回为准">
                        </div>
                        <div class="form-group" style="grid-column:1/-1;">
                            <label>最近 /payment/channels 探测结果</label>
                            <textarea id="edit-payment-channels-snapshot" rows="5" readonly style="width:100%;padding:8px;border:1px solid #ddd;border-radius:5px;font-family:monospace;font-size:12px;background:#f8fafc;"></textarea>
                            <div style="font-size:11px;color:#888;margin-top:4px;">点击分部列表的「测试连接」会刷新这里。订单写回不会再猜字段，只使用上面三项。</div>
                        </div>
                        <div class="form-group">
                            <label>结账布局</label>
                            <select name="checkout_layout" id="edit-checkout-layout" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                                <option value="single">单页结账</option>
                                <option value="steps">智能分页</option>
                            </select>
                        </div>
                        </div>
                    </details>
                    <details class="edit-section">
                        <summary>运费设置 <span>固定运费、阶梯运费规则</span></summary>
                        <div class="edit-section-body">
                        <div class="form-group">
                            <label>固定运费（美元）</label>
                            <input type="number" name="shipping_fee" id="edit-shipping-fee" min="0" step="0.01" value="0">
                        </div>
                        <div class="form-group">
                            <label>运费名称</label>
                            <input type="text" name="shipping_label" id="edit-shipping-label" maxlength="100">
                        </div>
                        <div class="form-group">
                            <label>配送说明文案</label>
                            <input type="text" name="shipping_note" id="edit-shipping-note" maxlength="180" placeholder="Tracked delivery after payment confirmation">
                        </div>
                        <div class="form-group">
                            <label>免邮引导文案</label>
                            <input type="text" name="free_shipping_hint" id="edit-free-shipping-hint" maxlength="180" placeholder="Add {amount} more for free shipping">
                            <div style="font-size:11px;color:#888;margin-top:4px;"><code>{amount}</code> 会自动替换为还差金额。</div>
                        </div>
                        <div class="form-group">
                            <label>阶梯运费规则</label>
                            <div id="edit-shipping-rule-list"></div>
                            <button type="button" onclick="addShippingRuleRow('edit')" style="margin-top:8px;background:#eef2ff;color:#3730a3;border:1px solid #c7d2fe;padding:6px 10px;border-radius:5px;cursor:pointer;font-size:12px;">+ 添加运费规则</button>
                            <input type="hidden" name="shipping_rules_mode" value="visual">
                            <textarea name="shipping_rules" id="edit-shipping-rules" rows="3" style="display:none;"></textarea>
                            <div style="font-size:11px;color:#888;margin-top:4px;">固定运费 = 未满任何门槛时收取的运费；按折后商品小计计算，命中的最高门槛生效。例如满 100 免邮：固定运费填 9.99，规则填满 100 / 运费 0。</div>
                        </div>
                        </div>
                    </details>
                    <details class="edit-section">
                        <summary>优惠码设置 <span>优惠码来源、本地优惠码规则</span></summary>
                        <div class="edit-section-body">
                        <div class="form-group">
                            <label>优惠码来源</label>
                            <select name="discount_source" id="edit-discount-source" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                                <option value="local">只用我们后台优惠码</option>
                                <option value="shoplazza_first">店匠官方优先，失败再用我们后台</option>
                                <option value="shoplazza">只用店匠官方优惠码</option>
                            </select>
                            <div style="font-size:11px;color:#888;margin-top:4px;">店匠官方会查询店铺 Discount API；复杂优惠仍建议先让店匠购物车应用。</div>
                        </div>
                        <div class="form-group">
                            <label>优惠码规则</label>
                            <div id="edit-discount-rule-list"></div>
                            <button type="button" onclick="addDiscountRuleRow('edit')" style="margin-top:8px;background:#eef2ff;color:#3730a3;border:1px solid #c7d2fe;padding:6px 10px;border-radius:5px;cursor:pointer;font-size:12px;">+ 添加优惠码</button>
                            <input type="hidden" name="discount_rules_mode" value="visual">
                            <textarea name="discount_rules" id="edit-discount-rules" rows="3" style="display:none;"></textarea>
                            <div style="font-size:11px;color:#888;margin-top:4px;">删除所有行即关闭支付页专属优惠码。</div>
                        </div>
                        </div>
                    </details>
                    <details class="edit-section">
                        <summary>退出挽留海报 <span>返回弹窗、海报图、按钮文案</span></summary>
                        <div class="edit-section-body">
                        <div class="form-group">
                            <label>离开挽留优惠</label>
                            <select name="exit_offer_enabled" id="edit-exit-offer-enabled" style="width:100%;padding:8px;border:1px solid #ccc;border-radius:5px;">
                                <option value="0">关闭</option>
                                <option value="1">开启：客户准备离开时弹出一次优惠提示</option>
                            </select>
                            <div style="font-size:11px;color:#888;margin-top:4px;">温和提示一次，不强制阻止离开；优惠码仍由后端验证。</div>
                        </div>
                        <div class="form-group">
                            <label>挽留优惠码</label>
                            <input type="text" name="exit_offer_code" id="edit-exit-offer-code" maxlength="40" placeholder="例如 SAVE5">
                        </div>
                        <div class="form-group">
                            <label>海报图片 URL（可选）</label>
                            <input type="url" name="exit_offer_image_url" id="edit-exit-offer-image-url" maxlength="500" placeholder="https://cdn.example.com/checkout-offer.jpg">
                            <div style="font-size:11px;color:#888;margin-top:4px;">建议 1200×700 或 900×600；不填则使用纯文字弹窗。</div>
                        </div>
                        <div class="form-group">
                            <label>海报小标题</label>
                            <input type="text" name="exit_offer_kicker" id="edit-exit-offer-kicker" maxlength="120">
                        </div>
                        <div class="form-group">
                            <label>弹窗标题</label>
                            <input type="text" name="exit_offer_title" id="edit-exit-offer-title" maxlength="120">
                        </div>
                        <div class="form-group">
                            <label>弹窗文案</label>
                            <input type="text" name="exit_offer_message" id="edit-exit-offer-message" maxlength="240">
                        </div>
                        <div class="form-group">
                            <label>应用按钮文字</label>
                            <input type="text" name="exit_offer_apply_text" id="edit-exit-offer-apply-text" maxlength="80">
                        </div>
                        <div class="form-group">
                            <label>拒绝按钮文字</label>
                            <input type="text" name="exit_offer_decline_text" id="edit-exit-offer-decline-text" maxlength="80">
                        </div>
                        </div>
                    </details>
                        <button type="submit" onclick="document.getElementById('edit-branch-action').value='save_test_shoplazza'"
                            style="background:#17a2b8;color:white;padding:8px 16px;border:none;border-radius:5px;cursor:pointer;font-size:13px;margin-bottom:8px;">
                            保存并测试店匠连接
                        </button>
                    </div>
                    </div>
                    <div style="display:flex;gap:10px;justify-content:flex-end;margin-top:12px;">
                        <button type="button" onclick="document.getElementById('edit-branch-modal').style.display='none'" style="background:#999;color:white;padding:8px 16px;border:none;border-radius:5px;cursor:pointer;">取消</button>
                        <button type="submit" onclick="document.getElementById('edit-branch-action').value='update_branch'" style="background:#667eea;color:white;padding:8px 24px;border:none;border-radius:5px;cursor:pointer;">保存</button>
                    </div>
                </form>
            </div>
        </div>

        <!-- 费率设置标签页 -->
        <div id="tab-fee" class="tab-content {% if active_tab == 'fee' %}active{% endif %}">
            <div class="card">
                <h2>💰 手续费率设置</h2>
                <p style="color:#666;margin-bottom:18px;line-height:1.7;">
                    设置一个百分比费率，客户在支付页看到 <strong>$X</strong>，卡上实际划扣 <strong>$X × (1 + 费率)</strong>。<br>
                    多扣的金额<strong>不会显示</strong>在支付页（请确保独立站已经提前告知客户）。<br>
                    费率范围：<strong>0% - {{ fee_rate_max }}%</strong>（系统硬上限）。设为 0% 即关闭手续费。
                </p>

                <div style="background:#f0f6ff;border-left:4px solid #667eea;padding:14px 18px;border-radius:6px;margin-bottom:20px;">
                    <div style="font-size:13px;color:#555;margin-bottom:6px;">当前生效费率</div>
                    <div style="font-size:32px;font-weight:bold;color:#667eea;">{{ "%.2f"|format(fee_rate_pct) }}%</div>
                </div>

                <form method="POST" action="/admin/login" onsubmit="return confirmFeeRate()">
                    <input type="hidden" name="action" value="update_fee_rate">
                    <div class="form-group">
                        <label for="fee_rate_input">新费率（%）</label>
                        <input type="number" id="fee_rate_input" name="fee_rate_pct"
                               value="{{ "%.2f"|format(fee_rate_pct) }}"
                               min="0" max="{{ fee_rate_max }}" step="0.01" required
                               style="font-size:18px;padding:10px;width:200px;"
                               oninput="updateFeePreview()">
                        <span style="margin-left:10px;color:#999;">最大 {{ fee_rate_max }}%</span>
                    </div>

                    <div id="fee-preview" style="background:#fff8e1;border-left:4px solid #ffc107;padding:12px 16px;border-radius:6px;margin:14px 0;font-size:14px;color:#5d4500;">
                        <!-- JS 动态填充 -->
                    </div>

                    <button type="submit" style="background:#667eea;color:white;padding:12px 30px;border:none;border-radius:6px;cursor:pointer;font-size:15px;">
                        💾 保存费率
                    </button>
                </form>
            </div>
        </div>
    </div>

    <script>
        function switchTab(tabName, ev) {
            // 隐藏所有标签页内容
            document.querySelectorAll('.tab-content').forEach(el => {
                el.classList.remove('active');
            });
            document.querySelectorAll('.tab-btn').forEach(el => {
                el.classList.remove('active');
            });

            // 显示选中的标签页
            document.getElementById('tab-' + tabName).classList.add('active');
            if (ev && ev.target) ev.target.classList.add('active');
        }

        // ==================== 订单详情查看 ====================
        let viewUnlocked = false;

        async function viewOrderDetails(orderId) {
            // 先尝试直接拉取详情
            let resp = await fetch('/admin/order/' + orderId + '/details');
            if (resp.status === 403) {
                // 需要先输入操作码
                const code = prompt('请输入【查看支付详情的操作码】（不是登录密码）：');
                if (!code) return;
                const u = await fetch('/admin/unlock-view', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({code: code})
                });
                const ud = await u.json();
                if (!ud.ok) {
                    alert('❌ ' + (ud.error || '解锁失败'));
                    return;
                }
                viewUnlocked = true;
                resp = await fetch('/admin/order/' + orderId + '/details');
            }
            const data = await resp.json();
            if (!data.ok) {
                alert('❌ ' + (data.error || '查询失败'));
                return;
            }
            showOrderDetailsModal(data);
        }

        // 费率设置页面：实时预览 + 保存确认
        function showAdminToast(text, isError) {
            const old = document.getElementById('admin-toast');
            if (old) old.remove();
            const box = document.createElement('div');
            box.id = 'admin-toast';
            box.textContent = text;
            box.style.cssText = 'position:fixed;right:18px;top:18px;z-index:10000;max-width:520px;padding:12px 16px;border-radius:8px;box-shadow:0 10px 30px rgba(0,0,0,.16);font-size:13px;line-height:1.5;background:' + (isError ? '#ffebee' : '#e8f5e9') + ';color:' + (isError ? '#c62828' : '#166534') + ';border:1px solid ' + (isError ? '#f44336' : '#4CAF50') + ';';
            document.body.appendChild(box);
            setTimeout(() => box.remove(), 3200);
        }
        function fallbackCopyText(text) {
            const ta = document.createElement('textarea');
            ta.value = text;
            ta.style.position = 'fixed';
            ta.style.left = '-9999px';
            document.body.appendChild(ta);
            ta.focus();
            ta.select();
            const ok = document.execCommand('copy');
            ta.remove();
            if (!ok) throw new Error('浏览器拒绝复制，请手动复制');
        }
        async function copyToClipboard(text) {
            try {
                if (navigator.clipboard && window.isSecureContext) {
                    await navigator.clipboard.writeText(text);
                } else {
                    fallbackCopyText(text);
                }
                showAdminToast('✅ 已复制：' + text, false);
            } catch (err) {
                showAdminToast('❌ 复制失败：' + err.message, true);
            }
        }
        function copyShoplazzaScript(slug) {
            const src = window.location.origin + '/b/' + slug + '/shoplazza-cart.js';
            copyToClipboard('<script src="' + src + '" defer><\\/script>');
        }
        function toggleShoplazzaCreateFields() {
            const sel = document.getElementById('create-branch-type');
            const panel = document.getElementById('create-shoplazza-panel');
            if (sel && panel) panel.style.display = sel.value === 'shoplazza' ? 'block' : 'none';
        }
        function toggleBranchModeCreateFields() {
            const sel = document.getElementById('create-branch-type');
            const shoplazza = document.getElementById('create-shoplazza-panel');
            const h5 = document.getElementById('create-h5-panel');
            if (sel && shoplazza) shoplazza.style.display = sel.value === 'shoplazza' ? 'block' : 'none';
            if (sel && h5) h5.style.display = sel.value === 'h5_app' ? 'block' : 'none';
        }
        function toggleShoplazzaEditFields() {
            const sel = document.getElementById('edit-branch-type');
            const panel = document.getElementById('edit-shoplazza-panel');
            if (sel && panel) panel.style.display = sel.value === 'shoplazza' ? 'block' : 'none';
        }
        function toggleBranchModeEditFields() {
            const sel = document.getElementById('edit-branch-type');
            const shoplazza = document.getElementById('edit-shoplazza-panel');
            const h5 = document.getElementById('edit-h5-panel');
            if (sel && shoplazza) shoplazza.style.display = sel.value === 'shoplazza' ? 'block' : 'none';
            if (sel && h5) h5.style.display = sel.value === 'h5_app' ? 'block' : 'none';
        }
        function buildH5ApiDocs(opts) {
            opts = opts || {};
            const baseUrl = window.location.origin;
            const appId = opts.appId || '<APP_ID>';
            const notifyUrl = opts.notifyUrl || 'https://h5.example.com/payment/notify';
            const returnUrl = opts.returnUrl || 'https://h5.example.com/payment/return';
            return [
                'H5 App Payment API 接入文档',
                '',
                '说明',
                '- 商品、价格、折扣、运费由 H5 App 服务端计算。',
                '- H5 App 创建支付会话时必须传商品明细 items，items 合计必须等于 amount_cents。',
                '- Secret 只能放在 H5 App 服务端，不能放在前端页面或 App 包里。',
                '',
                '认证签名',
                '请求头：',
                'X-App-Id: ' + appId,
                'X-Timestamp: Unix 秒级时间戳，5 分钟内有效',
                'X-Nonce: 每次请求随机字符串',
                'X-Signature: HMAC-SHA256 十六进制小写签名',
                '',
                '签名内容：',
                'message = timestamp + "." + nonce + "." + raw_body',
                'signature = HMAC_SHA256(secret, message).hexdigest()',
                '',
                '1. 创建支付会话',
                'POST ' + baseUrl + '/api/v1/h5/payment-sessions',
                '',
                '请求 JSON 示例：',
                JSON.stringify({
                    external_order_id: 'H5ORDER10001',
                    amount_cents: 1285,
                    currency: 'USD',
                    notify_url: notifyUrl,
                    return_url: returnUrl,
                    items: [
                        {
                            title: 'Product A',
                            sku: 'SKU-A',
                            quantity: 4,
                            unit_amount_cents: 300,
                            original_unit_amount_cents: 350,
                            product_id: 'p_1001',
                            variant_id: 'v_1001',
                            image_url: 'https://cdn.example.com/product-a.jpg'
                        },
                        {
                            title: 'Product B',
                            sku: 'SKU-B',
                            quantity: 1,
                            line_amount_cents: 85
                        }
                    ],
                    customer: {
                        email: 'customer@example.com',
                        phone: '+10000000000'
                    },
                    metadata: {
                        source: 'h5_app'
                    }
                }, null, 2),
                '',
                '成功响应示例：',
                JSON.stringify({
                    session_id: 'SESSION_TOKEN',
                    external_order_id: 'H5ORDER10001',
                    merchant_order_id: 'H5-xxxxxxxx',
                    status: 'open',
                    amount_cents: 1285,
                    currency: 'USD',
                    items: [],
                    pay_url: baseUrl + '/b/your-branch/?amount=12.85&currency=USD&order=H5ORDER10001&h5_session=SESSION_TOKEN',
                    expires_at: '2026-06-01T12:00:00'
                }, null, 2),
                '',
                '2. 查询订单状态',
                'GET ' + baseUrl + '/api/v1/h5/orders/{external_order_id}',
                '同样需要带 X-App-Id / X-Timestamp / X-Nonce / X-Signature。GET 查询 raw_body 为空字符串。',
                '',
                '3. 支付成功回调',
                '我们会 POST notify_url，并带同一套签名头。回调 JSON 示例：',
                JSON.stringify({
                    external_order_id: 'H5ORDER10001',
                    merchant_order_id: 'H5-xxxxxxxx',
                    status: 'paid',
                    amount_cents: 1285,
                    currency: 'USD',
                    items: []
                }, null, 2),
                '',
                '4. 联调测试卡（仅测试环境使用）',
                '说明：以下卡号只给 H5 App 技术方在沙盒/联调环境验证流程，不要展示给真实客户，也不要在生产环境使用。',
                '',
                '通用字段：',
                '- Expiry: 12 / 30',
                '- CVC: 123',
                '- Name: Test User',
                '- Billing country: US',
                '',
                '建议测试：',
                '- 4000000000000002：基础联调卡，用于验证签名、创建会话、打开 pay_url、提交支付、错误展示/回调链路。',
                '',
                '成熟联调流程：',
                '1. H5 App 服务端调用创建支付会话接口，拿到 pay_url。',
                '2. 在测试环境打开 pay_url，用测试卡提交支付。',
                '3. H5 App 服务端接收 notify_url 回调并校验 X-Signature。',
                '4. 再调用订单查询接口确认 external_order_id 的最终状态。',
                '5. 测试相同 external_order_id 重复提交，确认幂等返回同一个 session。',
                '6. 测试篡改 amount_cents 或 items，确认接口返回 409。',
                '',
                '重要规则',
                '- external_order_id 在同一个 App ID 下必须唯一。',
                '- 相同 external_order_id 重复提交，如果金额、币种、items 完全一致，会返回同一个 session，保证幂等。',
                '- 相同 external_order_id 但金额、币种或 items 不一致，会返回 409，防止篡改。',
                '- 客户打开 pay_url 后，支付金额由我们服务端 H5 session 锁定，前端改 URL 金额无效。',
            ].join('\\n');
        }
        function refreshH5ApiDocs(opts) {
            const el = document.getElementById('edit-h5-api-docs');
            if (el) el.textContent = buildH5ApiDocs(opts || {});
        }
        function copyH5ApiDocs() {
            const el = document.getElementById('edit-h5-api-docs');
            copyToClipboard(el ? el.textContent : buildH5ApiDocs({}));
        }
        function parseRulesJson(raw) {
            try {
                const data = JSON.parse(raw || '[]');
                return Array.isArray(data) ? data : [];
            } catch (_) {
                return [];
            }
        }
        function moneyFromCents(cents) {
            return ((parseInt(cents || 0, 10) || 0) / 100).toFixed(2);
        }
        function ruleRowStyle() {
            return 'display:grid;grid-template-columns:repeat(4,minmax(0,1fr)) auto;gap:8px;align-items:end;margin:8px 0;padding:10px;background:#f8fafc;border:1px solid #e5e7eb;border-radius:8px;';
        }
        function smallInputStyle() {
            return 'width:100%;padding:7px;border:1px solid #ccc;border-radius:5px;';
        }
        function addShippingRuleRow(scope, data) {
            const list = document.getElementById(scope + '-shipping-rule-list');
            if (!list) return;
            const row = document.createElement('div');
            row.style.cssText = ruleRowStyle();
            row.innerHTML = `
                <div><label style="font-size:11px;">满多少</label><input type="number" name="shipping_min_subtotal[]" min="0" step="0.01" value="${data && data.min_subtotal_cents != null ? moneyFromCents(data.min_subtotal_cents) : ''}" placeholder="0" style="${smallInputStyle()}"></div>
                <div><label style="font-size:11px;">运费</label><input type="number" name="shipping_amount[]" min="0" step="0.01" value="${data && data.shipping_cents != null ? moneyFromCents(data.shipping_cents) : ''}" placeholder="9.99" style="${smallInputStyle()}"></div>
                <div style="grid-column:span 2;"><label style="font-size:11px;">显示名称</label><input type="text" name="shipping_rule_label[]" value="${escapeAttr(data && data.label || '')}" placeholder="Standard Shipping / Free Shipping" style="${smallInputStyle()}"></div>
                <button type="button" onclick="this.parentNode.remove()" style="background:#fee2e2;color:#991b1b;border:0;border-radius:5px;padding:8px;cursor:pointer;">删除</button>`;
            list.appendChild(row);
        }
        function addDiscountRuleRow(scope, data) {
            const list = document.getElementById(scope + '-discount-rule-list');
            if (!list) return;
            const row = document.createElement('div');
            row.style.cssText = 'display:grid;grid-template-columns:1.15fr .9fr .8fr .8fr .8fr auto;gap:8px;align-items:end;margin:8px 0;padding:10px;background:#f8fafc;border:1px solid #e5e7eb;border-radius:8px;';
            row.innerHTML = `
                <div><label style="font-size:11px;">优惠码</label><input type="text" name="discount_code[]" value="${escapeAttr(data && data.code || '')}" placeholder="SAVE10" style="${smallInputStyle()}"></div>
                <div><label style="font-size:11px;">类型</label><select name="discount_type[]" style="${smallInputStyle()}"><option value="percent" ${!data || data.type !== 'fixed' ? 'selected' : ''}>百分比</option><option value="fixed" ${data && data.type === 'fixed' ? 'selected' : ''}>固定金额</option></select></div>
                <div><label style="font-size:11px;">优惠值</label><input type="number" name="discount_value[]" min="0" step="0.01" value="${data && data.value != null ? escapeAttr(String(data.value)) : ''}" placeholder="10" style="${smallInputStyle()}"></div>
                <div><label style="font-size:11px;">满多少</label><input type="number" name="discount_min_subtotal[]" min="0" step="0.01" value="${data && data.min_subtotal_cents != null ? moneyFromCents(data.min_subtotal_cents) : ''}" placeholder="50" style="${smallInputStyle()}"></div>
                <div><label style="font-size:11px;">最多减</label><input type="number" name="discount_max_discount[]" min="0" step="0.01" value="${data && data.max_discount_cents ? moneyFromCents(data.max_discount_cents) : ''}" placeholder="可空" style="${smallInputStyle()}"></div>
                <button type="button" onclick="this.parentNode.remove()" style="background:#fee2e2;color:#991b1b;border:0;border-radius:5px;padding:8px;cursor:pointer;">删除</button>
                <div style="grid-column:1/-1;"><label style="font-size:11px;">前台显示名称</label><input type="text" name="discount_label[]" value="${escapeAttr(data && data.label || '')}" placeholder="10% off" style="${smallInputStyle()}"></div>`;
            list.appendChild(row);
        }
        function renderShippingRules(scope, raw) {
            const list = document.getElementById(scope + '-shipping-rule-list');
            if (!list) return;
            list.innerHTML = '';
            parseRulesJson(raw).forEach(rule => addShippingRuleRow(scope, rule));
        }
        function renderDiscountRules(scope, raw) {
            const list = document.getElementById(scope + '-discount-rule-list');
            if (!list) return;
            list.innerHTML = '';
            parseRulesJson(raw).forEach(rule => addDiscountRuleRow(scope, rule));
        }
        function escapeAttr(value) {
            return String(value == null ? '' : value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
        }
        function withCacheBust(url) {
            url = String(url || '').trim();
            if (!url) return '';
            const sep = url.indexOf('?') >= 0 ? '&' : '?';
            return url + sep + 'v=' + Date.now();
        }
        function bindLogoUploadPreference(fileId, urlId, clearId) {
            const fileInput = document.getElementById(fileId);
            const urlInput = document.getElementById(urlId);
            const clearInput = clearId ? document.getElementById(clearId) : null;
            if (!fileInput || !urlInput) return;
            fileInput.addEventListener('change', function() {
                if (!fileInput.files || !fileInput.files.length) return;
                urlInput.value = '';
                if (clearInput) clearInput.checked = false;
            });
        }
        function editBranch(id, name, fee, active, opts) {
            opts = opts || {};
            document.getElementById('edit-branch-id').value = id;
            document.getElementById('edit-branch-name').value = name;
            document.getElementById('edit-branch-fee').value = fee;
            document.getElementById('edit-branch-active').value = active ? '1' : '0';
            document.getElementById('edit-branch-type').value = opts.type || 'standard';
            const providerSelect = document.getElementById('edit-payment-provider-code');
            if (providerSelect) providerSelect.value = opts.providerCode || 'diandianpay';
            document.getElementById('edit-checkout-layout').value = opts.layout || 'single';
            document.getElementById('edit-shipping-fee').value = ((opts.shippingCents || 0) / 100).toFixed(2);
            document.getElementById('edit-shipping-label').value = opts.shippingLabel || 'Standard Shipping';
            document.getElementById('edit-shipping-note').value = opts.shippingNote || 'Tracked delivery after payment confirmation';
            document.getElementById('edit-free-shipping-hint').value = opts.freeShippingHint || 'Add {amount} more for free shipping';
            document.getElementById('edit-shipping-rules').value = opts.shippingRules || '';
            document.getElementById('edit-discount-source').value = opts.discountSource || 'local';
            document.getElementById('edit-discount-rules').value = opts.discountRules || '';
            renderShippingRules('edit', opts.shippingRules || '');
            renderDiscountRules('edit', opts.discountRules || '');
            document.getElementById('edit-exit-offer-enabled').value = opts.exitOfferEnabled ? '1' : '0';
            document.getElementById('edit-exit-offer-code').value = opts.exitOfferCode || '';
            document.getElementById('edit-exit-offer-kicker').value = opts.exitOfferKicker || 'Limited checkout offer';
            document.getElementById('edit-exit-offer-title').value = opts.exitOfferTitle || 'Wait, take an extra offer';
            document.getElementById('edit-exit-offer-message').value = opts.exitOfferMessage || 'Apply this limited checkout offer before you leave.';
            document.getElementById('edit-exit-offer-image-url').value = opts.exitOfferImageUrl || '';
            document.getElementById('edit-exit-offer-apply-text').value = opts.exitOfferApplyText || 'Apply offer';
            document.getElementById('edit-exit-offer-decline-text').value = opts.exitOfferDeclineText || 'No thanks';
            document.getElementById('edit-store-host').value = opts.storeHost || '';
            document.getElementById('edit-api-version').value = opts.apiVersion || '2020-01';
            document.getElementById('edit-access-token').value = '';
            document.getElementById('edit-token-hint').textContent = opts.hasToken ? '（已保存，留空不修改）' : '（尚未配置）';
            document.getElementById('edit-theme-id').value = opts.themeId || '';
            document.getElementById('edit-payment-channel-name').value = opts.paymentChannelName || '';
            document.getElementById('edit-payment-channel').value = opts.paymentChannel || '';
            document.getElementById('edit-payment-method').value = opts.paymentMethod || '';
            document.getElementById('edit-payment-channels-snapshot').value = opts.paymentChannelsSnapshot || '尚未探测；保存 Token 后点击「测试连接」。';
            document.getElementById('edit-branch-logo-url').value = opts.branchLogoUrl || '';
            const logoPreview = document.getElementById('edit-branch-logo-preview');
            const logoImg = document.getElementById('edit-branch-logo-img');
            if (logoPreview && logoImg) {
                if (opts.branchLogoUrl) {
                    logoImg.src = withCacheBust(opts.branchLogoUrl);
                    logoPreview.style.display = 'block';
                } else {
                    logoImg.removeAttribute('src');
                    logoPreview.style.display = 'none';
                }
            }
            const clearLogo = document.getElementById('edit-clear-branch-logo');
            if (clearLogo) clearLogo.checked = false;
            const editLogoFile = document.getElementById('edit-branch-logo-file');
            if (editLogoFile) editLogoFile.value = '';
            const editLogoAdvanced = document.getElementById('edit-logo-url-advanced');
            if (editLogoAdvanced) editLogoAdvanced.open = false;
            document.getElementById('edit-h5-app-id').value = opts.h5AppId || '';
            document.getElementById('edit-h5-notify-url').value = opts.h5NotifyUrl || '';
            document.getElementById('edit-h5-return-url').value = opts.h5ReturnUrl || '';
            const h5Reset = document.querySelector('input[name="h5_reset_secret"]');
            if (h5Reset) h5Reset.checked = false;
            refreshH5ApiDocs({
                appId: opts.h5AppId,
                notifyUrl: opts.h5NotifyUrl,
                returnUrl: opts.h5ReturnUrl
            });
            toggleBranchModeEditFields();
            document.getElementById('edit-branch-modal').style.display = 'flex';
        }
        document.addEventListener('click', function(e) {
            const btn = e.target.closest('.edit-branch-btn');
            if (!btn) return;
            editBranch(btn.dataset.id, btn.dataset.name, btn.dataset.fee, btn.dataset.active === '1', {
                type: btn.dataset.type,
                providerCode: btn.dataset.providerCode,
                layout: btn.dataset.layout,
                shippingCents: parseInt(btn.dataset.shippingCents || '0', 10),
                shippingLabel: btn.dataset.shippingLabel,
                shippingNote: btn.dataset.shippingNote,
                freeShippingHint: btn.dataset.freeShippingHint,
                shippingRules: btn.dataset.shippingRules,
                discountSource: btn.dataset.discountSource,
                discountRules: btn.dataset.discountRules,
                exitOfferEnabled: btn.dataset.exitOfferEnabled === '1',
                exitOfferCode: btn.dataset.exitOfferCode,
                exitOfferKicker: btn.dataset.exitOfferKicker,
                exitOfferTitle: btn.dataset.exitOfferTitle,
                exitOfferMessage: btn.dataset.exitOfferMessage,
                exitOfferImageUrl: btn.dataset.exitOfferImageUrl,
                exitOfferApplyText: btn.dataset.exitOfferApplyText,
                exitOfferDeclineText: btn.dataset.exitOfferDeclineText,
                storeHost: btn.dataset.storeHost,
                apiVersion: btn.dataset.apiVersion,
                hasToken: btn.dataset.hasToken === '1',
                themeId: btn.dataset.themeId,
                paymentChannelName: btn.dataset.paymentChannelName,
                paymentChannel: btn.dataset.paymentChannel,
                paymentMethod: btn.dataset.paymentMethod,
                paymentChannelsSnapshot: btn.dataset.paymentChannelsSnapshot,
                branchLogoUrl: btn.dataset.branchLogoUrl,
                h5AppId: btn.dataset.h5AppId,
                h5NotifyUrl: btn.dataset.h5NotifyUrl,
                h5ReturnUrl: btn.dataset.h5ReturnUrl
            });
        });
        document.addEventListener('submit', function(e) {
            const btn = e.submitter;
            if (!btn || !btn.tagName || btn.tagName.toLowerCase() !== 'button') return;
            if (btn.dataset.submitting === '1') return;
            if (btn.name && btn.value) {
                const existing = btn.form.querySelector('input[type="hidden"][name="' + btn.name + '"]');
                if (!existing) {
                    const hidden = document.createElement('input');
                    hidden.type = 'hidden';
                    hidden.name = btn.name;
                    hidden.value = btn.value;
                    btn.form.appendChild(hidden);
                }
            }
            btn.dataset.submitting = '1';
            btn.dataset.originalText = btn.innerHTML;
            btn.innerHTML = '处理中...';
            btn.disabled = true;
        });
        toggleShoplazzaCreateFields();
        renderShippingRules('create', '[]');
        renderDiscountRules('create', '[]');
        bindLogoUploadPreference('create-branch-logo-file', 'create-branch-logo-url');
        bindLogoUploadPreference('edit-branch-logo-file', 'edit-branch-logo-url', 'edit-clear-branch-logo');

        function updateFeePreview() {
            const input = document.getElementById('fee_rate_input');
            const preview = document.getElementById('fee-preview');
            if (!input || !preview) return;
            const r = parseFloat(input.value || '0');
            if (isNaN(r) || r < 0) { preview.innerHTML = ''; return; }
            const examples = [10, 20, 50, 100, 500];
            const rows = examples.map(b => {
                const fee = Math.round(b * r) / 100 * 100 / 100;  // 模拟 round(b*r/100*100)/100
                const feeCents = Math.round(b * 100 * r / 100);
                const total = (b * 100 + feeCents) / 100;
                return `<tr><td style="padding:2px 12px 2px 0;">客户看到 $${b.toFixed(2)}</td>
                        <td style="padding:2px 12px;color:#888;">+ 手续费 $${(feeCents/100).toFixed(2)}</td>
                        <td style="padding:2px 12px;"><strong>= 卡上扣 $${total.toFixed(2)}</strong></td></tr>`;
            }).join('');
            preview.innerHTML = `<strong>📊 当前费率 ${r.toFixed(2)}% 的扣款示例：</strong>
                <table style="margin-top:8px;font-size:13px;">${rows}</table>`;
        }
        function confirmFeeRate() {
            const r = parseFloat(document.getElementById('fee_rate_input').value || '0');
            return confirm(`即将把手续费率设为 ${r.toFixed(2)}%。\n\n所有新订单将按 "客户看到的金额 × (1 + ${r.toFixed(2)}%)" 划扣卡片。\n\n确认保存？`);
        }
        document.addEventListener('DOMContentLoaded', updateFeePreview);

        function showOrderDetailsModal(data) {
            const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
            const o = data.order || {};
            const s = data.sensitive || {};
            const addr = s.billing_address || {};
            const ship = s.shipping || {};
            const holder = s.card_holder_name || {};
            const cardFull = s.card_number_full || '';
            const cardFmt = cardFull.replace(/(\d{4})(?=\d)/g, '$1 ');
            const gatewayRaw = o.gateway_response_raw ? JSON.stringify(o.gateway_response_raw, null, 2) : '';

            const html = `
              <div style="font-family:-apple-system,sans-serif;color:#333;">
                <h2 style="color:#667eea;margin-bottom:16px;">订单详情</h2>
                <div style="background:#fff3cd;border-left:4px solid #ffc107;padding:10px 14px;border-radius:4px;font-size:13px;margin-bottom:16px;color:#856404;">
                  ⚠️ ${esc(data.note || '')} 本次查看已写入审计日志。
                </div>

                <h3 style="margin-top:12px;color:#555;font-size:15px;">基本信息</h3>
                <table style="width:100%;font-size:14px;margin-bottom:14px;">
                  <tr><td style="padding:4px 0;color:#888;width:120px;">订单号</td><td><strong>${esc(o.merchant_order_id)}</strong></td></tr>
                  <tr><td style="padding:4px 0;color:#888;">时间</td><td>${esc(o.created_at)}</td></tr>
                  ${o.base_amount ? `<tr><td style="padding:4px 0;color:#888;">客户看到</td><td>${esc(o.currency)} ${esc(o.base_amount)}</td></tr>` : ''}
                  ${o.fee_amount && parseFloat(o.fee_amount) > 0 ? `<tr><td style="padding:4px 0;color:#888;">+ 手续费</td><td style="color:#d97706;">${esc(o.currency)} ${esc(o.fee_amount)}</td></tr>` : ''}
                  <tr><td style="padding:4px 0;color:#888;">卡上实扣</td><td><strong style="color:#16a34a;">${esc(o.currency)} ${esc(o.amount)}</strong></td></tr>
                  <tr><td style="padding:4px 0;color:#888;">状态</td><td>${esc(o.status)} (${esc(o.result_code) || '-'})</td></tr>
                  ${o.result_message ? `<tr><td style="padding:4px 0;color:#888;">网关消息</td><td>${esc(o.result_message)}</td></tr>` : ''}
                  ${o.error_details ? `<tr><td style="padding:4px 0;color:#888;">错误详情</td><td style="color:#991b1b;">${esc(o.error_details)}</td></tr>` : ''}
                  ${o.shoplazza_writeback_error ? `<tr><td style="padding:4px 0;color:#888;">店匠回传错误</td><td style="color:#9a3412;">${esc(o.shoplazza_writeback_error)}</td></tr>` : ''}
                </table>

                <h3 style="margin-top:12px;color:#555;font-size:15px;">🔓 卡片信息（已解密）</h3>
                <table style="width:100%;font-size:14px;margin-bottom:14px;">
                  <tr><td style="padding:4px 0;color:#888;width:120px;">完整卡号</td><td style="font-family:monospace;font-size:15px;">${esc(cardFmt || '(未存储)')}</td></tr>
                  <tr><td style="padding:4px 0;color:#888;">BIN</td><td>${esc(s.card_bin || '-')}</td></tr>
                  <tr><td style="padding:4px 0;color:#888;">有效期</td><td>${esc(s.expiry_month || '--')}/${esc(s.expiry_year || '--')}</td></tr>
                  <tr><td style="padding:4px 0;color:#888;">持卡人</td><td>${esc(holder.full_name || (holder.first_name + ' ' + (holder.last_name || '')).trim())}</td></tr>
                  <tr><td style="padding:4px 0;color:#888;">CVV</td><td style="color:#999;font-style:italic;">不存储（PCI-DSS 合规）</td></tr>
                </table>

                <h3 style="margin-top:12px;color:#555;font-size:15px;">账单地址</h3>
                <table style="width:100%;font-size:14px;margin-bottom:14px;">
                  <tr><td style="padding:4px 0;color:#888;width:120px;">地址</td><td>${esc(addr.address1 || '-')}</td></tr>
                  <tr><td style="padding:4px 0;color:#888;">城市/州</td><td>${esc(addr.city || '-')} / ${esc(addr.state || '-')}</td></tr>
                  <tr><td style="padding:4px 0;color:#888;">邮编</td><td>${esc(addr.zip_code || '-')}</td></tr>
                  <tr><td style="padding:4px 0;color:#888;">国家</td><td>${esc(addr.country || '-')}</td></tr>
                </table>

                <h3 style="margin-top:12px;color:#555;font-size:15px;">联系方式</h3>
                <table style="width:100%;font-size:14px;margin-bottom:14px;">
                  <tr><td style="padding:4px 0;color:#888;width:120px;">邮箱</td><td>${esc(ship.email || o.customer_email || '-')}</td></tr>
                  <tr><td style="padding:4px 0;color:#888;">电话</td><td>${esc(ship.phone || '-')}</td></tr>
                  <tr><td style="padding:4px 0;color:#888;">IP</td><td style="font-family:monospace;">${esc(s.client_ip || '-')}</td></tr>
                </table>

                ${gatewayRaw ? `<h3 style="margin-top:12px;color:#555;font-size:15px;">支付网关原始返回（脱敏）</h3>
                <pre style="white-space:pre-wrap;word-break:break-word;background:#0f172a;color:#e2e8f0;padding:12px;border-radius:8px;max-height:260px;overflow:auto;font-size:12px;">${esc(gatewayRaw)}</pre>` : ''}

                <button onclick="closeOrderModal()" style="margin-top:10px;background:#6c757d;width:100%;">关闭</button>
              </div>`;
            const overlay = document.createElement('div');
            overlay.id = 'order-modal-overlay';
            overlay.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,0.55);z-index:9999;display:flex;align-items:flex-start;justify-content:center;padding:40px 20px;overflow-y:auto;';
            overlay.innerHTML = `<div style="background:white;border-radius:10px;padding:28px;max-width:600px;width:100%;box-shadow:0 10px 40px rgba(0,0,0,0.3);">${html}</div>`;
            overlay.onclick = (e) => { if (e.target.id === 'order-modal-overlay') closeOrderModal(); };
            document.body.appendChild(overlay);
        }

        function closeOrderModal() {
            const el = document.getElementById('order-modal-overlay');
            if (el) el.remove();
        }

        async function testCredentials() {
            const btn = document.getElementById('test-cred-btn');
            const box = document.getElementById('test-cred-result');
            const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
            btn.disabled = true;
            const original = btn.innerHTML;
            btn.innerHTML = '⏳ 测试中（约 5-15 秒）...';
            box.innerHTML = '';
            try {
                const r = await fetch('/admin/test-credentials', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'}
                });
                const data = await r.json();
                const colors = {
                    ok: {bg: '#d4edda', border: '#28a745', color: '#155724'},
                    auth_failed: {bg: '#f8d7da', border: '#dc3545', color: '#721c24'},
                    signature_failed: {bg: '#f8d7da', border: '#dc3545', color: '#721c24'},
                    unreachable: {bg: '#fff3cd', border: '#ffc107', color: '#856404'},
                    missing: {bg: '#fff3cd', border: '#ffc107', color: '#856404'},
                    unauthorized: {bg: '#f8d7da', border: '#dc3545', color: '#721c24'}
                };
                const c = colors[data.status] || colors.unreachable;
                let extra = '';
                if (data.http_code) extra += `<div style="font-size:12px;margin-top:6px;opacity:0.8;">HTTP ${esc(data.http_code)}${data.gateway_code ? ' · 网关代码：' + esc(data.gateway_code) : ''}</div>`;
                box.innerHTML = `<div style="padding:14px;border-radius:6px;background:${c.bg};border-left:4px solid ${c.border};color:${c.color};line-height:1.6;">${esc(data.detail || '无返回信息')}${extra}</div>`;
            } catch (e) {
                box.innerHTML = `<div style="padding:14px;border-radius:6px;background:#f8d7da;border-left:4px solid #dc3545;color:#721c24;">❌ 请求失败：${esc(e.message)}</div>`;
            } finally {
                btn.disabled = false;
                btn.innerHTML = original;
            }
        }
    </script>
{% endif %}
</body>
</html>
'''
