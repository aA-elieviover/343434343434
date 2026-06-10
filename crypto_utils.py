"""敏感数据加密 + 应用密钥引导

设计要点：
- Fernet 密钥与 Flask SECRET_KEY 都持久化到数据库（merchant_credentials 行 id=1），
  保证 gunicorn 多 worker、autoscale 多实例间一致。
- 引导走 Postgres 原子事务（INSERT ON CONFLICT + SELECT FOR UPDATE），避免竞态：
  第一个 worker 加锁后生成并写入，后续 worker 阻塞读到同一个密钥。
- 加密失败必须向上抛，调用方需 fail-closed。
"""
import os
import hmac
import json
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import text

_CACHED_FERNET = None


def _bootstrap_keys(engine):
    """原子地确保 encryption_key 与 flask_secret_key 存在，返回 (fernet_key, secret_key)。
    在 app 启动时调用一次即可。兼容 Postgres 与 SQLite。"""
    is_pg = engine.dialect.name == 'postgresql'

    def _ensure_column(conn, table, col, coltype):
        if is_pg:
            conn.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {col} {coltype}"))
        else:
            cols = [r[1] for r in conn.execute(text(f"PRAGMA table_info({table})")).fetchall()]
            if col not in cols:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {coltype}"))

    with engine.begin() as conn:
        # 密钥列（本文件直接用到）
        _ensure_column(conn, 'merchant_credentials', 'encryption_key', 'TEXT')
        _ensure_column(conn, 'merchant_credentials', 'flask_secret_key', 'TEXT')
        # 费率/手续费列（让新环境自愈，否则费率页/支付链路会 500）
        _ensure_column(conn, 'merchant_credentials', 'fee_rate_pct', 'DOUBLE PRECISION' if is_pg else 'REAL')
        _ensure_column(conn, 'payment_orders', 'base_amount_cents', 'INTEGER')
        _ensure_column(conn, 'payment_orders', 'fee_amount_cents', 'INTEGER')
        # 分部归属列（让 SQLAlchemy create_all 之外的旧库自愈）
        _ensure_column(conn, 'payment_orders', 'branch_id', 'INTEGER')

        if is_pg:
            # PG：FOR UPDATE 行锁解决多 worker 竞态
            conn.execute(text("INSERT INTO merchant_credentials (id) VALUES (1) ON CONFLICT (id) DO NOTHING"))
            row = conn.execute(text(
                "SELECT encryption_key, flask_secret_key FROM merchant_credentials WHERE id=1 FOR UPDATE"
            )).fetchone()
        else:
            # SQLite：单文件本身就有写锁，简化即可
            conn.execute(text("INSERT OR IGNORE INTO merchant_credentials (id) VALUES (1)"))
            row = conn.execute(text(
                "SELECT encryption_key, flask_secret_key FROM merchant_credentials WHERE id=1"
            )).fetchone()

        enc_key = row[0] if row else None
        sec_key = row[1] if row else None
        updates = {}
        if not enc_key:
            enc_key = Fernet.generate_key().decode('ascii')
            updates['encryption_key'] = enc_key
        if not sec_key:
            sec_key = os.urandom(32).hex()
            updates['flask_secret_key'] = sec_key
        if updates:
            sets = ", ".join(f"{k}=:{k}" for k in updates)
            conn.execute(text(f"UPDATE merchant_credentials SET {sets} WHERE id=1"), updates)
    return enc_key, sec_key


def init_app_keys(app, db):
    """app 启动调用：把 SECRET_KEY 绑到 app.config，把 Fernet 密钥缓存到本进程。"""
    global _CACHED_FERNET
    with app.app_context():
        enc_key, sec_key = _bootstrap_keys(db.engine)
    app.config['SECRET_KEY'] = sec_key
    _CACHED_FERNET = Fernet(enc_key.encode('ascii'))


def _get_fernet():
    """惰性读取：兜底场景（init_app_keys 没被调用）下也能工作。"""
    global _CACHED_FERNET
    if _CACHED_FERNET is not None:
        return _CACHED_FERNET
    from models import db
    enc_key, _ = _bootstrap_keys(db.engine)
    _CACHED_FERNET = Fernet(enc_key.encode('ascii'))
    return _CACHED_FERNET


def encrypt_blob(data: dict) -> str:
    """加密 dict → base64 字符串。失败抛异常（调用方 fail-closed）。"""
    if data is None:
        return ''
    f = _get_fernet()
    payload = json.dumps(data, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    return f.encrypt(payload).decode('ascii')


def decrypt_blob(token: str):
    """解密 → dict；密文损坏返回 None。"""
    if not token:
        return None
    f = _get_fernet()
    try:
        raw = f.decrypt(token.encode('ascii'))
        return json.loads(raw.decode('utf-8'))
    except (InvalidToken, ValueError):
        return None


def verify_view_code(code: str) -> bool:
    expected = os.environ.get('ADMIN_VIEW_CODE', '')
    if not expected or not code:
        return False
    return hmac.compare_digest(code.encode('utf-8'), expected.encode('utf-8'))
