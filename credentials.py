"""凭证/支付通道配置管理模块。"""
import os
import hashlib
from models import db, MerchantCredential, PaymentProviderCredential
from payment_providers import DEFAULT_PAYMENT_PROVIDER_CODE, get_payment_provider, list_payment_providers


CREDENTIAL_FIELDS = ('merchant_id', 'merchant_secret', 'private_key', 'platform_public_key')

ENV_VAR_MAP = {
    'merchant_id': 'DIANDIANPAY_MERCHANT_ID',
    'merchant_secret': 'DIANDIANPAY_MERCHANT_SECRET',
    'private_key': 'DIANDIANPAY_PRIVATE_KEY',
    'platform_public_key': 'DIANDIANPAY_PLATFORM_PUBLIC_KEY',
}


def _get_row():
    """获取数据库凭证单行记录"""
    row = db.session.get(MerchantCredential, 1)
    if row is None:
        row = MerchantCredential(id=1)
        db.session.add(row)
        db.session.commit()
    return row


def get_credentials():
    """读取4个凭证，DB优先，回退到环境变量"""
    row = _get_row()
    result = {}
    for field in CREDENTIAL_FIELDS:
        db_value = getattr(row, field, None)
        if db_value:
            result[field] = db_value
        else:
            result[field] = os.environ.get(ENV_VAR_MAP[field], '')
    return result


def save_credentials(data, updated_by='admin'):
    """保存凭证到数据库（空值表示不更新该字段）"""
    row = _get_row()
    for field in CREDENTIAL_FIELDS:
        value = (data.get(field) or '').strip()
        if value:
            setattr(row, field, value)
    row.updated_by = updated_by
    db.session.commit()


def _provider_row(provider_code, branch_id=None):
    return PaymentProviderCredential.query.filter_by(
        provider_code=provider_code,
        branch_id=branch_id,
    ).first()


def _decrypt_provider_credentials(row):
    if not row or not row.credentials_enc:
        return {}
    from crypto_utils import decrypt_blob
    data = decrypt_blob(row.credentials_enc) or {}
    return data if isinstance(data, dict) else {}


def get_provider_credentials(provider_code=None, branch_id=None):
    """读取指定四方凭证。优先新表；DiandianPay 兼容旧单行凭证/环境变量。"""
    provider = get_payment_provider(provider_code or DEFAULT_PAYMENT_PROVIDER_CODE)
    row = _provider_row(provider.code, branch_id)
    if row and row.enabled:
        data = _decrypt_provider_credentials(row)
        if data:
            return data
    if provider.code == DEFAULT_PAYMENT_PROVIDER_CODE and branch_id is None:
        return get_credentials()
    return {}


def save_provider_credentials(provider_code, data, enabled=True, updated_by='admin', branch_id=None):
    """保存指定四方凭证。空字段表示保留原值，便于局部更新。"""
    provider = get_payment_provider(provider_code)
    existing = get_provider_credentials(provider.code, branch_id=branch_id)
    merged = dict(existing or {})
    touched = []

    for field in provider.credential_fields:
        name = field.get('name')
        if not name:
            continue
        value = (data.get(name) or '').strip()
        if value:
            merged[name] = value
            touched.append(name)

    if not touched and not _provider_row(provider.code, branch_id):
        raise ValueError('请至少填写一个凭证字段')

    row = _provider_row(provider.code, branch_id)
    if row is None:
        row = PaymentProviderCredential(provider_code=provider.code, branch_id=branch_id)
        db.session.add(row)

    from crypto_utils import encrypt_blob
    row.credentials_enc = encrypt_blob(merged)
    row.enabled = bool(enabled)
    row.updated_by = updated_by

    # DiandianPay 继续同步旧单行凭证，保证旧代码/旧环境完全兼容。
    if provider.code == DEFAULT_PAYMENT_PROVIDER_CODE and branch_id is None and touched:
        save_credentials({name: merged.get(name, '') for name in touched}, updated_by=updated_by)
    else:
        db.session.commit()

    return row, touched


def provider_credential_statuses():
    """后台展示用：列出所有已注册四方的配置状态和脱敏值。"""
    statuses = []
    for provider in list_payment_providers():
        code = provider['code']
        row = _provider_row(code)
        data = get_provider_credentials(code)
        required = [f['name'] for f in provider.get('credential_fields', []) if f.get('required')]
        configured = bool(data) and all((data.get(name) or '').strip() for name in required)
        masked = {}
        for field in provider.get('credential_fields', []):
            name = field.get('name')
            if name:
                masked[name] = mask_credential(str(data.get(name) or ''), head=30 if 'key' in name else 6, tail=10 if 'key' in name else 4)
        statuses.append({
            'code': code,
            'name': provider['name'],
            'credential_fields': provider.get('credential_fields', []),
            'enabled': bool(row.enabled) if row else True,
            'configured': configured,
            'masked': masked,
            'updated_at': row.updated_at if row else None,
            'updated_by': row.updated_by if row else None,
        })
    return statuses


def mask_credential(value, head=6, tail=4):
    """脱敏显示凭证"""
    if not value:
        return '(未设置)'
    value = value.strip()
    if len(value) <= head + tail:
        return '*' * len(value)
    return f'{value[:head]}...{value[-tail:]} (长度: {len(value)})'


def credential_fingerprint(value):
    """生成凭证的SHA-256指纹"""
    if not value:
        return ''
    return 'SHA256:' + hashlib.sha256(value.encode()).hexdigest()[:16]


# ============== 手续费率（百分比，硬上限 18%） ==============

FEE_RATE_MAX_PCT = 18.0


def get_fee_rate_pct():
    """读取手续费率百分比；空或越界都视为 0。"""
    try:
        row = _get_row()
        v = float(row.fee_rate_pct or 0)
        if v < 0:
            v = 0.0
        if v > FEE_RATE_MAX_PCT:
            v = FEE_RATE_MAX_PCT
        return v
    except Exception:
        return 0.0


def save_fee_rate_pct(value):
    """保存手续费率；超出 [0, 18] 抛 ValueError。"""
    try:
        v = float(value)
    except (TypeError, ValueError):
        raise ValueError('费率必须是数字')
    if v < 0 or v > FEE_RATE_MAX_PCT:
        raise ValueError(f'费率必须在 0 - {FEE_RATE_MAX_PCT}% 之间')
    row = _get_row()
    row.fee_rate_pct = v
    db.session.commit()
    return v


def apply_fee_markup(base_cents):
    """按当前费率给基础金额加价；返回 (base, fee, total) 全部为分。"""
    try:
        base = int(base_cents)
    except (TypeError, ValueError):
        return 0, 0, 0
    rate = get_fee_rate_pct()
    if rate <= 0 or base <= 0:
        return base, 0, base
    # 四舍五入到整数分
    fee = int(round(base * rate / 100.0))
    return base, fee, base + fee
