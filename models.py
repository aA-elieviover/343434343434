from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
import json

db = SQLAlchemy()

class PaymentOrder(db.Model):
    __tablename__ = 'payment_orders'

    id = db.Column(db.Integer, primary_key=True)
    merchant_order_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    currency = db.Column(db.String(3), nullable=False)
    amount_cents = db.Column(db.Integer, nullable=False)

    status = db.Column(db.String(20), nullable=False, index=True)
    result_code = db.Column(db.String(50))
    result_message = db.Column(db.Text)
    error_details = db.Column(db.Text)
    shoplazza_writeback_error = db.Column(db.Text)

    card_last4 = db.Column(db.String(4))
    card_bin = db.Column(db.String(6))  # 卡头前 6 位（BIN，仅超管可见）
    card_brand = db.Column(db.String(20))

    customer_name = db.Column(db.String(200))
    customer_email = db.Column(db.String(200))

    requires_3ds = db.Column(db.Boolean, default=False)
    redirect_url = db.Column(db.Text)

    provider_code = db.Column(db.String(40), default='diandianpay', nullable=False, index=True)
    provider_order_id = db.Column(db.String(128), index=True)
    provider_status = db.Column(db.String(50))
    gateway_response_raw = db.Column(db.Text)
    request_metadata = db.Column(db.Text)

    # 加密后的敏感字段 JSON（含完整卡号、有效期、账单地址、电话等；CVV 永不存储）
    sensitive_data_enc = db.Column(db.Text)

    # 手续费：base 是客户在页面看到的金额，fee 是后台费率加成，amount_cents 是卡上实际划扣金额
    base_amount_cents = db.Column(db.Integer)
    fee_amount_cents = db.Column(db.Integer)

    # 分部归属：NULL = 总部直收（兼容老订单 + 现有 / 路径）
    branch_id = db.Column(db.Integer, db.ForeignKey('branches.id'), nullable=True, index=True)

    # 外部平台订单关联（如店匠跳转收银台）：external_source=平台名，external_order_id=平台订单号
    external_source = db.Column(db.String(20))
    external_order_id = db.Column(db.String(128), index=True)

    def __repr__(self):
        return f'<PaymentOrder {self.merchant_order_id} - {self.status}>'

    def to_dict(self):
        return {
            'id': self.id,
            'merchant_order_id': self.merchant_order_id,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
            'currency': self.currency,
            'amount_cents': self.amount_cents,
            'amount_display': f"{self.currency} {self.amount_cents / 100:.2f}",
            'status': self.status,
            'result_code': self.result_code,
            'result_message': self.result_message,
            'error_details': self.error_details,
            'shoplazza_writeback_error': self.shoplazza_writeback_error,
            'card_last4': self.card_last4,
            'card_brand': self.card_brand,
            'customer_name': self.customer_name,
            'customer_email': self.customer_email,
            'requires_3ds': self.requires_3ds,
            'redirect_url': self.redirect_url,
            'provider_code': self.provider_code,
            'provider_order_id': self.provider_order_id,
            'provider_status': self.provider_status
        }

class MerchantCredential(db.Model):
    """商户凭证存储（单行模式，id=1）"""
    __tablename__ = 'merchant_credentials'

    id = db.Column(db.Integer, primary_key=True)
    merchant_id = db.Column(db.String(100))
    merchant_secret = db.Column(db.Text)
    private_key = db.Column(db.Text)
    platform_public_key = db.Column(db.Text)
    # 敏感数据加密所用的 Fernet 密钥（自动生成）
    encryption_key = db.Column(db.Text)
    # Flask session 签名密钥（自动生成，跨 worker / 多实例共享）
    flask_secret_key = db.Column(db.Text)
    # 手续费率（百分比），范围 0-18；客户看到的金额会乘 (1 + fee_rate_pct/100) 后扣款
    fee_rate_pct = db.Column(db.Float, default=0.0)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    updated_by = db.Column(db.String(100))


class PaymentProviderCredential(db.Model):
    """收款四方配置。branch_id 为空表示全局配置，分部按 provider_code 复用。"""
    __tablename__ = 'payment_provider_credentials'
    __table_args__ = (
        db.UniqueConstraint('provider_code', 'branch_id', name='uq_provider_credentials_scope'),
    )

    id = db.Column(db.Integer, primary_key=True)
    provider_code = db.Column(db.String(40), nullable=False, index=True)
    branch_id = db.Column(db.Integer, db.ForeignKey('branches.id'), nullable=True, index=True)
    enabled = db.Column(db.Boolean, default=True, nullable=False)
    credentials_enc = db.Column(db.Text)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    updated_by = db.Column(db.String(100))

    def __repr__(self):
        scope = f'branch={self.branch_id}' if self.branch_id else 'global'
        return f'<PaymentProviderCredential {self.provider_code} {scope}>'


class Branch(db.Model):
    """分部（子后台）。共用商户号/私钥，独立费率，独立登录账号。
    分部只能看自己 branch_id 的订单，无凭证管理、无费率管理、无查看详情权限。"""
    __tablename__ = 'branches'

    id = db.Column(db.Integer, primary_key=True)
    slug = db.Column(db.String(40), unique=True, nullable=False, index=True)
    name = db.Column(db.String(100), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    fee_rate_pct = db.Column(db.Float, default=0.0, nullable=False)
    branch_type = db.Column(db.String(20), default='standard', nullable=False)  # standard | shoplazza | h5_app
    payment_provider_code = db.Column(db.String(40), default='diandianpay', nullable=False)
    # 店匠独立站收银（仅 branch_type=shoplazza 时使用）
    checkout_layout = db.Column(db.String(20), default='single', nullable=False)  # single | steps
    shipping_fee_cents = db.Column(db.Integer, default=0, nullable=False)
    shipping_label = db.Column(db.String(100), default='Standard Shipping', nullable=False)
    shipping_rules_json = db.Column(db.Text)  # [{"min_subtotal_cents":0,"shipping_cents":999,"label":"Standard"}]
    shipping_note = db.Column(db.String(180), default='Tracked delivery after payment confirmation')
    free_shipping_hint = db.Column(db.String(180), default='Add {amount} more for free shipping')
    discount_source = db.Column(db.String(20), default='local', nullable=False)  # local | shoplazza | shoplazza_first
    discount_rules_json = db.Column(db.Text)  # [{"code":"WELCOME10","type":"percent","value":10,"min_subtotal_cents":5000}]
    exit_offer_enabled = db.Column(db.Boolean, default=False, nullable=False)
    exit_offer_code = db.Column(db.String(40))
    exit_offer_kicker = db.Column(db.String(120), default='Limited checkout offer')
    exit_offer_title = db.Column(db.String(120), default='Wait, take an extra offer')
    exit_offer_message = db.Column(db.String(240), default='Apply this limited checkout offer before you leave.')
    exit_offer_image_url = db.Column(db.Text)
    exit_offer_apply_text = db.Column(db.String(80), default='Apply offer')
    exit_offer_decline_text = db.Column(db.String(80), default='No thanks')
    meta_pixel_id = db.Column(db.String(80))
    tiktok_pixel_id = db.Column(db.String(80))
    google_tag_id = db.Column(db.String(80))
    google_ads_send_to = db.Column(db.String(160))
    shoplazza_store_host = db.Column(db.String(255))  # e.g. store.myshoplaza.com
    shoplazza_store_name = db.Column(db.String(150))  # Synced from Shoplazza /shop
    shoplazza_store_logo = db.Column(db.Text)  # Synced from Shoplazza /shop when available
    branch_logo_url = db.Column(db.Text)  # Manually uploaded/configured branch logo, highest priority
    shoplazza_token_enc = db.Column(db.Text)  # Fernet 加密的 Access Token
    shoplazza_api_version = db.Column(db.String(20), default='2020-01')
    shoplazza_theme_id = db.Column(db.String(128))
    shoplazza_payment_channel_name = db.Column(db.String(120))
    shoplazza_payment_channel = db.Column(db.String(120))
    shoplazza_payment_method = db.Column(db.String(120))
    shoplazza_payment_channels_snapshot = db.Column(db.Text)
    shoplazza_script_tag_id = db.Column(db.String(128))
    shoplazza_script_status = db.Column(db.String(20), default='unbound', nullable=False)  # unbound | bound | error
    shoplazza_script_bound_at = db.Column(db.DateTime)
    shoplazza_app_proxy_id = db.Column(db.String(128))
    shoplazza_app_proxy_path = db.Column(db.String(128))
    shoplazza_theme_backup_json = db.Column(db.Text)
    h5_app_id = db.Column(db.String(64), index=True)
    h5_app_secret_enc = db.Column(db.Text)
    h5_notify_url = db.Column(db.Text)
    h5_return_url = db.Column(db.Text)
    active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    created_by = db.Column(db.String(50), default='super_admin')

    def __repr__(self):
        return f'<Branch {self.slug} ({self.name})>'


class CheckoutSession(db.Model):
    """服务端结账会话：店匠前台只创建 session，结账页和支付都按 session 读取已验证购物车。"""
    __tablename__ = 'checkout_sessions'

    id = db.Column(db.Integer, primary_key=True)
    token = db.Column(db.String(80), unique=True, nullable=False, index=True)
    branch_id = db.Column(db.Integer, db.ForeignKey('branches.id'), nullable=False, index=True)
    source = db.Column(db.String(50), default='shoplazza', nullable=False)
    status = db.Column(db.String(20), default='open', nullable=False, index=True)  # open | paid | expired
    raw_items_json = db.Column(db.Text, nullable=False)
    cart_summary_json = db.Column(db.Text, nullable=False)
    return_url = db.Column(db.Text)
    customer_snapshot_json = db.Column(db.Text)
    shoplazza_pending_order_id = db.Column(db.String(128), index=True)
    shoplazza_pending_created_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    used_at = db.Column(db.DateTime)
    payment_order_id = db.Column(db.Integer, db.ForeignKey('payment_orders.id'), nullable=True, index=True)

    def raw_items(self):
        try:
            return json.loads(self.raw_items_json or '[]')
        except ValueError:
            return []

    def cart_summary(self):
        try:
            return json.loads(self.cart_summary_json or '{}')
        except ValueError:
            return {}

    def customer_snapshot(self):
        try:
            data = json.loads(self.customer_snapshot_json or '{}')
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    def __repr__(self):
        return f'<CheckoutSession {self.token} - {self.status}>'


class ShoplazzaCartSession(db.Model):
    """服务端购物车会话：成熟版从加购开始同步维护，不依赖店匠主题 cart API。"""
    __tablename__ = 'shoplazza_cart_sessions'

    id = db.Column(db.Integer, primary_key=True)
    token = db.Column(db.String(80), unique=True, nullable=False, index=True)
    branch_id = db.Column(db.Integer, db.ForeignKey('branches.id'), nullable=False, index=True)
    status = db.Column(db.String(20), default='active', nullable=False, index=True)  # active | checking_out | checked_out | expired
    items_json = db.Column(db.Text, nullable=False, default='[]')
    cart_snapshot_json = db.Column(db.Text)
    source = db.Column(db.String(50), default='storefront', nullable=False)
    return_url = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    checkout_session_id = db.Column(db.Integer, db.ForeignKey('checkout_sessions.id'), nullable=True, index=True)

    def items(self):
        try:
            data = json.loads(self.items_json or '[]')
            return data if isinstance(data, list) else []
        except ValueError:
            return []

    def cart_snapshot(self):
        try:
            data = json.loads(self.cart_snapshot_json or '{}')
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    def __repr__(self):
        return f'<ShoplazzaCartSession {self.token} - {self.status}>'


class CheckoutScriptEvent(db.Model):
    """店匠前台 shoplazza-cart.js 诊断事件（跳转监控）。"""
    __tablename__ = 'checkout_script_events'

    id = db.Column(db.Integer, primary_key=True)
    branch_id = db.Column(db.Integer, db.ForeignKey('branches.id'), nullable=False, index=True)
    event = db.Column(db.String(40), nullable=False, index=True)
    detail = db.Column(db.String(300))
    href = db.Column(db.String(500))
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f'<CheckoutScriptEvent {self.event} branch={self.branch_id}>'


class H5PaymentSession(db.Model):
    """H5/App API-created payment intent. Amount is locked server-side."""
    __tablename__ = 'h5_payment_sessions'
    __table_args__ = (
        db.UniqueConstraint('branch_id', 'external_order_id', name='uq_h5_branch_external_order'),
    )

    id = db.Column(db.Integer, primary_key=True)
    token = db.Column(db.String(80), unique=True, nullable=False, index=True)
    branch_id = db.Column(db.Integer, db.ForeignKey('branches.id'), nullable=False, index=True)
    external_order_id = db.Column(db.String(128), nullable=False, index=True)
    merchant_order_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    status = db.Column(db.String(20), default='open', nullable=False, index=True)  # open | paid | expired | cancelled
    currency = db.Column(db.String(3), nullable=False, default='USD')
    amount_cents = db.Column(db.Integer, nullable=False)
    items_json = db.Column(db.Text, nullable=False, default='[]')
    customer_json = db.Column(db.Text)
    metadata_json = db.Column(db.Text)
    notify_url = db.Column(db.Text)
    return_url = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    paid_at = db.Column(db.DateTime)
    payment_order_id = db.Column(db.Integer, db.ForeignKey('payment_orders.id'), nullable=True, index=True)

    def customer(self):
        try:
            data = json.loads(self.customer_json or '{}')
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    def items(self):
        try:
            data = json.loads(self.items_json or '[]')
            return data if isinstance(data, list) else []
        except ValueError:
            return []

    def app_metadata(self):
        try:
            data = json.loads(self.metadata_json or '{}')
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    def __repr__(self):
        return f'<H5PaymentSession {self.external_order_id} - {self.status}>'


class H5ApiNonce(db.Model):
    """H5/App API 请求去重 + 限流。每个签名请求的 nonce 落库：
    - 重复 nonce → 拒绝（防重放攻击）
    - 同一 app_id 在 60s 窗口内的行数 → 限流计数"""
    __tablename__ = 'h5_api_nonces'
    __table_args__ = (
        db.UniqueConstraint('app_id', 'nonce', name='uq_h5_nonce_app'),
    )

    id = db.Column(db.Integer, primary_key=True)
    app_id = db.Column(db.String(64), nullable=False, index=True)
    nonce = db.Column(db.String(120), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)

    def __repr__(self):
        return f'<H5ApiNonce {self.app_id}>'


class H5Notification(db.Model):
    """H5/App 支付成功通知发件箱（可靠回调）。支付成功后入队，带签名 POST 给
    分部 notify_url；失败按指数退避自动重试，直到成功或超出最大次数。"""
    __tablename__ = 'h5_notifications'
    __table_args__ = (
        db.UniqueConstraint('h5_session_id', name='uq_h5_notif_session'),
    )

    id = db.Column(db.Integer, primary_key=True)
    branch_id = db.Column(db.Integer, db.ForeignKey('branches.id'), nullable=False, index=True)
    h5_session_id = db.Column(db.Integer, db.ForeignKey('h5_payment_sessions.id'), nullable=True, index=True)
    external_order_id = db.Column(db.String(128), nullable=False, index=True)
    merchant_order_id = db.Column(db.String(64), nullable=False, index=True)
    event = db.Column(db.String(30), default='payment.paid', nullable=False)
    notify_url = db.Column(db.Text, nullable=False)
    payload_json = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), default='pending', nullable=False, index=True)  # pending | sent | failed
    attempts = db.Column(db.Integer, default=0, nullable=False)
    max_attempts = db.Column(db.Integer, default=8, nullable=False)
    next_attempt_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    last_status_code = db.Column(db.Integer)
    last_error = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    sent_at = db.Column(db.DateTime)

    def __repr__(self):
        return f'<H5Notification {self.external_order_id} - {self.status}>'


class CredentialAudit(db.Model):
    __tablename__ = 'credential_audits'

    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    action = db.Column(db.String(50), nullable=False)
    merchant_id = db.Column(db.String(100))
    key_fingerprint = db.Column(db.Text)
    changed_by = db.Column(db.String(100))
    ip_address = db.Column(db.String(100))
    notes = db.Column(db.Text)

    def __repr__(self):
        return f'<CredentialAudit {self.action} at {self.created_at}>'

    def to_dict(self):
        return {
            'id': self.id,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'action': self.action,
            'merchant_id': self.merchant_id,
            'key_fingerprint': self.key_fingerprint,
            'changed_by': self.changed_by,
            'ip_address': self.ip_address,
            'notes': self.notes
        }
