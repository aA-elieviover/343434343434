"""Long-tail customer audit: previews, old tokens, stale carts, and old sessions."""
from __future__ import annotations

from datetime import datetime, timedelta

import shoplazza_client
from app import app
from models import Branch, CheckoutSession, PaymentOrder, ShoplazzaCartSession, db
from werkzeug.security import generate_password_hash


BRANCH = "peptila"
created_cart_tokens: set[str] = set()
created_checkout_tokens: set[str] = set()
created_audit_branch = False


def fake_fetch_cart_summary(branch, items, cart_snapshot=None):
    subtotal = 0
    lines = []
    for raw in items:
        qty = max(1, min(100000, int(raw.get("qty") or raw.get("quantity") or 1)))
        price = 5200
        line = price * qty
        subtotal += line
        lines.append(
            {
                "product_id": raw.get("product_id"),
                "variant_id": raw.get("variant_id"),
                "qty": qty,
                "name": "Longtail item",
                "variant": "",
                "price_cents": price,
                "line_cents": line,
                "original_line_cents": line,
                "discount_cents": 0,
                "image": "",
            }
        )
    return {
        "items": lines,
        "currency": "USD",
        "subtotal_cents": subtotal,
        "original_subtotal_cents": subtotal,
        "total_discount_cents": 0,
        "shipping_cents": 0,
        "total_cents": subtotal,
    }


def remember(cart=None, checkout=None):
    if cart:
        created_cart_tokens.add(cart)
    if checkout:
        created_checkout_tokens.add(checkout)


def cleanup():
    with app.app_context():
        for token in list(created_cart_tokens):
            row = ShoplazzaCartSession.query.filter_by(token=token).first()
            if row:
                db.session.delete(row)
        for token in list(created_checkout_tokens):
            row = CheckoutSession.query.filter_by(token=token).first()
            if row:
                db.session.delete(row)
        db.session.commit()


def ensure_audit_branch():
    global created_audit_branch
    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        if branch:
            return
        db.session.add(Branch(
            slug=BRANCH,
            name="Audit Shoplazza Branch",
            password_hash=generate_password_hash("audit-password"),
            fee_rate_pct=0,
            branch_type="shoplazza",
            active=True,
        ))
        db.session.commit()
        created_audit_branch = True


def cleanup_audit_branch():
    if not created_audit_branch:
        return
    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        if branch:
            ShoplazzaCartSession.query.filter_by(branch_id=branch.id).delete(synchronize_session=False)
            CheckoutSession.query.filter_by(branch_id=branch.id).delete(synchronize_session=False)
            PaymentOrder.query.filter_by(branch_id=branch.id).delete(synchronize_session=False)
            db.session.delete(branch)
            db.session.commit()


def main() -> int:
    client = app.test_client()
    errors: list[str] = []
    original_fetch = shoplazza_client.fetch_cart_summary
    shoplazza_client.fetch_cart_summary = fake_fetch_cart_summary
    ensure_audit_branch()
    try:
        with app.app_context():
            before_cart_rows = ShoplazzaCartSession.query.count()

        # Many visitors only preview the store and official cart is empty:
        # backend should not mint cart sessions for empty replace syncs.
        for _ in range(20):
            r = client.post("/api/v1/shoplazza/cart-session", json={"branch": BRANCH, "items": [], "mode": "replace"})
            data = r.get_json() or {}
            if r.status_code != 200 or data.get("status") != "empty" or data.get("cart_session_id"):
                errors.append(f"empty preview minted cart: status={r.status_code} data={data}")
                break
        with app.app_context():
            after_empty_preview_rows = ShoplazzaCartSession.query.count()
        if after_empty_preview_rows != before_cart_rows:
            errors.append(f"empty preview row leak: before={before_cart_rows} after={after_empty_preview_rows}")

        # Old customer with expired cart-session token returns with a real official cart:
        # server should rotate to a new active token, not reuse expired one.
        r = client.post(
            "/api/v1/shoplazza/cart-session",
            json={"branch": BRANCH, "items": [{"product_id": "old-p", "variant_id": "old-v", "qty": 2}], "mode": "replace"},
        )
        data = r.get_json() or {}
        old_token = data.get("cart_session_id")
        if r.status_code != 200 or not old_token:
            errors.append(f"old cart create failed: status={r.status_code} data={data}")
            raise RuntimeError("cannot continue longtail audit without old cart token")
        remember(cart=old_token)
        with app.app_context():
            row = ShoplazzaCartSession.query.filter_by(token=old_token).first()
            if not row:
                errors.append(f"old cart token not persisted: token={old_token}")
                raise RuntimeError("cannot continue longtail audit without persisted old cart")
            row.expires_at = datetime.utcnow() - timedelta(days=1)
            db.session.commit()
        r = client.post(
            "/api/v1/shoplazza/cart-session",
            json={
                "branch": BRANCH,
                "cart_session_id": old_token,
                "items": [{"product_id": "new-p", "variant_id": "new-v", "qty": 3}],
                "mode": "replace",
            },
        )
        data = r.get_json() or {}
        new_token = data.get("cart_session_id")
        remember(cart=new_token)
        if r.status_code != 200 or not new_token or new_token == old_token or data.get("count") != 3:
            errors.append(f"expired token did not rotate: status={r.status_code} data={data}")

        # Old checkout page after 45 minutes should expire and reject payment.
        r = client.post(
            "/api/v1/checkout/session",
            json={"branch": BRANCH, "items": [{"product_id": "exp-p", "variant_id": "exp-v", "qty": 1}]},
        )
        checkout_token = (r.get_json() or {}).get("session_id")
        remember(checkout=checkout_token)
        with app.app_context():
            row = CheckoutSession.query.filter_by(token=checkout_token).first()
            row.expires_at = datetime.utcnow() - timedelta(minutes=1)
            db.session.commit()
        r = client.get(f"/api/v1/checkout/session/{checkout_token}")
        if r.status_code != 410:
            errors.append(f"expired checkout GET accepted: status={r.status_code} data={r.get_json()}")

        # Stale checking_out carts represent a checkout claim that never completed.
        # Current behavior is audited here; if it blocks forever this test should fail.
        r = client.post(
            "/api/v1/shoplazza/cart-session",
            json={"branch": BRANCH, "items": [{"product_id": "stuck-p", "variant_id": "stuck-v", "qty": 1}], "mode": "replace"},
        )
        stuck_token = (r.get_json() or {}).get("cart_session_id")
        remember(cart=stuck_token)
        with app.app_context():
            row = ShoplazzaCartSession.query.filter_by(token=stuck_token).first()
            row.status = "checking_out"
            row.updated_at = datetime.utcnow() - timedelta(minutes=20)
            db.session.commit()
        r = client.post(
            "/api/v1/checkout/session",
            json={"branch": BRANCH, "cart_session_id": stuck_token, "items": [{"product_id": "stuck-p", "variant_id": "stuck-v", "qty": 1}]},
        )
        if r.status_code != 200:
            errors.append(f"stale checking_out cart cannot recover: status={r.status_code} data={r.get_json()}")
        else:
            remember(checkout=(r.get_json() or {}).get("session_id"))
    finally:
        shoplazza_client.fetch_cart_summary = original_fetch
        cleanup()
        cleanup_audit_branch()

    print({"errors": len(errors)})
    for err in errors:
        print("[BUG]", err)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
