"""分部（子后台）管理模块

设计：
- 分部默认使用全局 diandianpay 通道；可逐步扩展为每个分部选择不同收款通道。
- 分部账号只能看自己 branch_id 的订单；无凭证管理、无费率管理、无完整卡号查看。
- slug 严格白名单，避免路径穿越。
- 密码用 werkzeug PBKDF2 哈希，不存明文。
"""
import re
from functools import wraps
from flask import session, redirect, abort, request
from werkzeug.security import generate_password_hash, check_password_hash
from models import (
    db,
    Branch,
    CheckoutScriptEvent,
    CheckoutSession,
    H5ApiNonce,
    H5Notification,
    H5PaymentSession,
    PaymentOrder,
    PaymentProviderCredential,
    ShoplazzaCartSession,
)
from payment_providers import DEFAULT_PAYMENT_PROVIDER_CODE, get_payment_provider

BRANCH_TYPES = {'standard', 'shoplazza', 'h5_app'}

SLUG_RE = re.compile(r'^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$')
FEE_RATE_MAX_PCT = 18.0


def is_valid_slug(slug: str) -> bool:
    return bool(slug) and bool(SLUG_RE.match(slug))


def get_branch_by_slug(slug: str):
    if not is_valid_slug(slug):
        return None
    return Branch.query.filter_by(slug=slug).first()


def get_branch_by_id(branch_id: int):
    if not branch_id:
        return None
    return db.session.get(Branch, int(branch_id))


def list_branches():
    return Branch.query.order_by(Branch.created_at.desc()).all()


def normalize_payment_provider_code(code: str) -> str:
    """Return a supported provider code, defaulting to the current live gateway."""
    return get_payment_provider(code or DEFAULT_PAYMENT_PROVIDER_CODE).code


def ensure_unique_shoplazza_host(host: str, *, exclude_branch_id: int | None = None):
    """One Shoplazza store can only be bound to one branch."""
    from shoplazza_client import normalize_store_host

    normalized = normalize_store_host(host or '')
    if not normalized:
        return
    query = Branch.query.filter(
        Branch.branch_type == 'shoplazza',
        Branch.shoplazza_store_host == normalized,
    )
    if exclude_branch_id:
        query = query.filter(Branch.id != int(exclude_branch_id))
    existing = query.first()
    if existing:
        raise ValueError(f'店匠店铺 {normalized} 已绑定到分部 {existing.name}（slug={existing.slug}），不能重复绑定')


def create_branch(slug, name, password, fee_rate_pct=0.0, branch_type='standard', shoplazza_fields=None, h5_fields=None, payment_provider_code=None):
    """创建分部。slug 已存在/格式不对/密码太短/费率越界都抛 ValueError。"""
    slug = (slug or '').strip().lower()
    name = (name or '').strip()
    password = password or ''
    branch_type = (branch_type or 'standard').strip().lower()
    if branch_type not in BRANCH_TYPES:
        branch_type = 'standard'
    if not is_valid_slug(slug):
        raise ValueError('slug 必须 3-40 字符，只允许小写字母/数字/连字符，首尾不能是连字符')
    if not name or len(name) > 100:
        raise ValueError('分部名称必填，且不超过 100 字符')
    if len(password) < 8:
        raise ValueError('密码至少 8 位')
    try:
        rate = float(fee_rate_pct)
    except (TypeError, ValueError):
        raise ValueError('费率必须是数字')
    if rate < 0 or rate > FEE_RATE_MAX_PCT:
        raise ValueError(f'费率必须在 0 - {FEE_RATE_MAX_PCT}% 之间')
    if Branch.query.filter_by(slug=slug).first():
        raise ValueError(f'slug "{slug}" 已存在')
    b = Branch(
        slug=slug,
        name=name,
        password_hash=generate_password_hash(password),
        fee_rate_pct=rate,
        branch_type=branch_type,
        payment_provider_code=normalize_payment_provider_code(payment_provider_code),
        active=True,
    )
    if branch_type == 'shoplazza' and shoplazza_fields:
        from shoplazza_client import apply_shoplazza_fields, validate_store_host
        host = shoplazza_fields.get('shoplazza_store_host') or ''
        if host and not validate_store_host(host):
            raise ValueError('店匠店铺域名无效，示例：yourstore.myshoplaza.com')
        ensure_unique_shoplazza_host(host)
        apply_shoplazza_fields(b, shoplazza_fields)
    if branch_type == 'h5_app':
        apply_h5_fields(b, h5_fields or {}, reset_secret=True)
    db.session.add(b)
    db.session.commit()
    return b


def update_branch(branch_id, **fields):
    """更新分部字段（name/active/fee_rate_pct/password 之一）。"""
    b = get_branch_by_id(branch_id)
    if not b:
        raise ValueError('分部不存在')
    if 'name' in fields and fields['name'] is not None:
        n = fields['name'].strip()
        if not n or len(n) > 100:
            raise ValueError('分部名称必填，且不超过 100 字符')
        b.name = n
    if 'active' in fields and fields['active'] is not None:
        b.active = bool(fields['active'])
    if 'fee_rate_pct' in fields and fields['fee_rate_pct'] is not None:
        try:
            rate = float(fields['fee_rate_pct'])
        except (TypeError, ValueError):
            raise ValueError('费率必须是数字')
        if rate < 0 or rate > FEE_RATE_MAX_PCT:
            raise ValueError(f'费率必须在 0 - {FEE_RATE_MAX_PCT}% 之间')
        b.fee_rate_pct = rate
    if 'password' in fields and fields['password']:
        if len(fields['password']) < 8:
            raise ValueError('密码至少 8 位')
        b.password_hash = generate_password_hash(fields['password'])
    if 'branch_type' in fields and fields['branch_type'] is not None:
        bt = (fields['branch_type'] or 'standard').strip().lower()
        if bt not in BRANCH_TYPES:
            raise ValueError('分部类型无效')
        b.branch_type = bt
    if 'payment_provider_code' in fields and fields['payment_provider_code'] is not None:
        b.payment_provider_code = normalize_payment_provider_code(fields['payment_provider_code'])
    if 'shoplazza_fields' in fields and fields['shoplazza_fields'] is not None:
        from shoplazza_client import apply_shoplazza_fields, validate_store_host
        sf = fields['shoplazza_fields']
        host = sf.get('shoplazza_store_host') or ''
        if host and not validate_store_host(host):
            raise ValueError('店匠店铺域名无效，示例：yourstore.myshoplaza.com')
        ensure_unique_shoplazza_host(host, exclude_branch_id=b.id)
        apply_shoplazza_fields(b, sf)
    if 'h5_fields' in fields and fields['h5_fields'] is not None:
        apply_h5_fields(b, fields['h5_fields'], reset_secret=bool(fields.get('h5_reset_secret')))
    db.session.commit()
    return b


def delete_branch(branch_id) -> dict:
    """Delete a branch and operational child records while preserving orders.

    Historical PaymentOrder rows are retained for audit/accounting, but their
    branch_id is cleared so removing an obsolete branch never deletes payments.
    """
    b = get_branch_by_id(branch_id)
    if not b:
        raise ValueError('分部不存在')

    stats = {
        'slug': b.slug,
        'name': b.name,
        'orders_retained': PaymentOrder.query.filter_by(branch_id=b.id).count(),
        'checkout_sessions_deleted': CheckoutSession.query.filter_by(branch_id=b.id).count(),
        'cart_sessions_deleted': ShoplazzaCartSession.query.filter_by(branch_id=b.id).count(),
        'h5_sessions_deleted': H5PaymentSession.query.filter_by(branch_id=b.id).count(),
        'h5_notifications_deleted': H5Notification.query.filter_by(branch_id=b.id).count(),
        'script_events_deleted': CheckoutScriptEvent.query.filter_by(branch_id=b.id).count(),
        'provider_credentials_deleted': PaymentProviderCredential.query.filter_by(branch_id=b.id).count(),
        'h5_nonces_deleted': 0,
    }
    if b.h5_app_id:
        stats['h5_nonces_deleted'] = H5ApiNonce.query.filter_by(app_id=b.h5_app_id).count()
        H5ApiNonce.query.filter_by(app_id=b.h5_app_id).delete(synchronize_session=False)

    # Keep paid/failed order history, but detach it from the branch being deleted.
    PaymentOrder.query.filter_by(branch_id=b.id).update({'branch_id': None}, synchronize_session=False)

    # Delete operational rows in dependency order.
    H5Notification.query.filter_by(branch_id=b.id).delete(synchronize_session=False)
    H5PaymentSession.query.filter_by(branch_id=b.id).delete(synchronize_session=False)
    ShoplazzaCartSession.query.filter_by(branch_id=b.id).delete(synchronize_session=False)
    CheckoutSession.query.filter_by(branch_id=b.id).delete(synchronize_session=False)
    CheckoutScriptEvent.query.filter_by(branch_id=b.id).delete(synchronize_session=False)
    PaymentProviderCredential.query.filter_by(branch_id=b.id).delete(synchronize_session=False)
    db.session.delete(b)
    db.session.commit()
    return stats


def _clean_url(value: str, max_len=500) -> str:
    value = (value or '').strip()[:max_len]
    if value and not re.match(r'^https?://', value, flags=re.IGNORECASE):
        raise ValueError('H5 回调/返回地址必须是 http 或 https URL')
    return value


def generate_h5_credentials(branch) -> str:
    import secrets
    from crypto_utils import encrypt_blob

    if not branch.h5_app_id:
        branch.h5_app_id = 'app_' + secrets.token_urlsafe(18).replace('-', '').replace('_', '')[:24]
    secret = 'sk_' + secrets.token_urlsafe(32).replace('-', '').replace('_', '')
    branch.h5_app_secret_enc = encrypt_blob({'secret': secret})
    return secret


def get_h5_app_secret(branch) -> str:
    from crypto_utils import decrypt_blob

    blob = decrypt_blob(getattr(branch, 'h5_app_secret_enc', '') or '')
    return (blob or {}).get('secret') or ''


def apply_h5_fields(branch, fields: dict, *, reset_secret: bool = False) -> str:
    branch.h5_notify_url = _clean_url((fields or {}).get('h5_notify_url') or '')
    branch.h5_return_url = _clean_url((fields or {}).get('h5_return_url') or '')
    generated = ''
    if reset_secret or not branch.h5_app_id or not branch.h5_app_secret_enc:
        generated = generate_h5_credentials(branch)
    return generated


def verify_branch_password(slug, password):
    b = get_branch_by_slug(slug)
    if not b or not b.active or not password:
        return None
    if check_password_hash(b.password_hash, password):
        return b
    return None


# ============== 费率：分部独立，回退到全局 ==============

def get_fee_rate_for_branch(branch_id):
    """指定分部的费率；branch_id=None（总部直收）回退到全局费率。"""
    if branch_id:
        b = get_branch_by_id(branch_id)
        if b:
            v = float(b.fee_rate_pct or 0)
            return max(0.0, min(v, FEE_RATE_MAX_PCT))
    # 总部直收 → 用全局费率
    from credentials import get_fee_rate_pct
    return get_fee_rate_pct()


def apply_fee_markup_for_branch(base_cents, branch_id):
    """按指定分部费率给基础金额加价；返回 (base, fee, total) 全部为分。"""
    try:
        base = int(base_cents)
    except (TypeError, ValueError):
        return 0, 0, 0
    rate = get_fee_rate_for_branch(branch_id)
    if rate <= 0 or base <= 0:
        return base, 0, base
    fee = int(round(base * rate / 100.0))
    return base, fee, base + fee


# ============== 认证装饰器 ==============

def super_admin_required(f):
    """仅超级管理员可访问；未登录返回 403。"""
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get('admin_logged_in'):
            abort(403)
        return f(*args, **kwargs)
    return wrapper


def branch_admin_required(f):
    """仅当前分部的管理员可访问；
    URL 必带 <slug> 参数，与 session 中的 branch_admin_slug 必须匹配。"""
    @wraps(f)
    def wrapper(slug, *args, **kwargs):
        if not is_valid_slug(slug):
            abort(404)
        logged_slug = session.get('branch_admin_slug')
        if not logged_slug or logged_slug != slug:
            return redirect(f'/b/{slug}/admin')
        b = get_branch_by_slug(slug)
        if not b or not b.active:
            session.pop('branch_admin_slug', None)
            session.pop('branch_admin_id', None)
            abort(404)
        return f(slug, *args, branch=b, **kwargs)
    return wrapper
