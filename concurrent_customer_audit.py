"""Concurrent customer-flow audit for Shoplazza headless checkout.

This intentionally avoids the real payment gateway and OpenAPI network calls.
It stress-tests our cart/session boundaries with many independent customers.
"""
from __future__ import annotations

import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import shoplazza_client
from app import app
from models import Branch, CheckoutSession, PaymentOrder, ShoplazzaCartSession, db
from werkzeug.security import generate_password_hash


BRANCH = "peptila"
USER_COUNT = 40
MAX_WORKERS = 12

created_cart_tokens: set[str] = set()
created_checkout_tokens: set[str] = set()
created_lock = threading.Lock()
created_audit_branch = False


def fake_fetch_cart_summary(branch, items, cart_snapshot=None):
    """Deterministic pricing: v*-a = $52.00, v*-b = $12.34, everything else $25.00."""
    result_items = []
    subtotal = 0
    for raw in items[:50]:
        variant_id = str(raw.get("variant_id") or raw.get("variantId") or "")
        product_id = str(raw.get("product_id") or raw.get("productId") or "")
        qty = max(1, min(100000, int(raw.get("qty") or raw.get("quantity") or 1)))
        price = 5200 if variant_id.endswith("-a") else 1234 if variant_id.endswith("-b") else 2500
        line = price * qty
        subtotal += line
        result_items.append(
            {
                "product_id": product_id,
                "variant_id": variant_id,
                "name": f"Audit {variant_id}",
                "variant": variant_id,
                "qty": qty,
                "price_cents": price,
                "line_cents": line,
                "original_line_cents": line,
                "discount_cents": 0,
                "image": "",
            }
        )
    return {
        "items": result_items,
        "currency": "USD",
        "subtotal_cents": subtotal,
        "original_subtotal_cents": subtotal,
        "total_discount_cents": 0,
        "shipping_cents": int(getattr(branch, "shipping_fee_cents", 0) or 0),
        "total_cents": subtotal + int(getattr(branch, "shipping_fee_cents", 0) or 0),
    }


def remember(cart_token=None, checkout_token=None):
    with created_lock:
        if cart_token:
            created_cart_tokens.add(cart_token)
        if checkout_token:
            created_checkout_tokens.add(checkout_token)


def customer_flow(user_id: int) -> list[str]:
    errors: list[str] = []
    client = app.test_client()
    qty_a = 1000 + user_id * 37
    qty_b = 1 + (user_id % 23)
    expected_qty = qty_a + qty_b
    expected_subtotal = qty_a * 5200 + qty_b * 1234
    items = [
        {"product_id": f"p-{user_id}-a", "variant_id": f"v-{user_id}-a", "qty": qty_a},
        {"product_id": f"p-{user_id}-b", "variant_id": f"v-{user_id}-b", "qty": qty_b},
    ]

    r = client.post("/api/v1/shoplazza/cart-session", json={"branch": BRANCH, "items": items, "mode": "replace"})
    data = r.get_json() or {}
    cart_token = data.get("cart_session_id")
    remember(cart_token=cart_token)
    if r.status_code != 200 or not cart_token:
        return [f"user {user_id}: cart create failed status={r.status_code} data={data}"]
    if data.get("count") != expected_qty:
        errors.append(f"user {user_id}: cart count {data.get('count')} != {expected_qty}")

    r = client.get(f"/api/v1/shoplazza/cart-session/{cart_token}")
    data = r.get_json() or {}
    if r.status_code != 200 or data.get("count") != expected_qty:
        errors.append(f"user {user_id}: cart get mismatch status={r.status_code} data={data}")

    # Tampered request items must be ignored because cart_session_id is authoritative.
    r = client.post(
        "/api/v1/checkout/session",
        json={
            "branch": BRANCH,
            "cart_session_id": cart_token,
            "items": [{"product_id": "evil", "variant_id": "evil", "qty": 99999}],
        },
    )
    data = r.get_json() or {}
    checkout_token = data.get("session_id")
    remember(checkout_token=checkout_token)
    cart = data.get("cart") or {}
    cart_items = cart.get("items") or []
    if r.status_code != 200 or not checkout_token:
        errors.append(f"user {user_id}: checkout create failed status={r.status_code} data={data}")
        return errors
    actual_qty = sum(int(i.get("qty") or 0) for i in cart_items)
    if actual_qty != expected_qty:
        errors.append(f"user {user_id}: checkout qty {actual_qty} != {expected_qty}")
    if int(cart.get("subtotal_cents") or 0) != expected_subtotal:
        errors.append(f"user {user_id}: subtotal {cart.get('subtotal_cents')} != {expected_subtotal}")
    if any(i.get("variant_id") == "evil" for i in cart_items):
        errors.append(f"user {user_id}: tampered item leaked into checkout")

    r = client.get(f"/api/v1/shoplazza/cart-session/{cart_token}")
    if r.status_code != 410:
        errors.append(f"user {user_id}: checked-out cart still readable status={r.status_code}")

    # Old checked_out token should not be reused; a new active cart token should be minted.
    r = client.post(
        "/api/v1/shoplazza/cart-session",
        json={
            "branch": BRANCH,
            "cart_session_id": cart_token,
            "items": [{"product_id": f"p-{user_id}-new", "variant_id": f"v-{user_id}-new", "qty": 2}],
            "mode": "replace",
        },
    )
    data = r.get_json() or {}
    new_cart_token = data.get("cart_session_id")
    remember(cart_token=new_cart_token)
    if r.status_code != 200 or not new_cart_token or new_cart_token == cart_token:
        errors.append(f"user {user_id}: checked_out token reused status={r.status_code} data={data}")

    return errors


def double_click_race() -> list[str]:
    """Simulate the same cart checkout button being clicked twice at nearly the same time."""
    errors: list[str] = []
    client = app.test_client()
    r = client.post(
        "/api/v1/shoplazza/cart-session",
        json={"branch": BRANCH, "items": [{"product_id": "race-p", "variant_id": "race-v-a", "qty": 7}], "mode": "replace"},
    )
    cart_token = (r.get_json() or {}).get("cart_session_id")
    remember(cart_token=cart_token)
    if not cart_token:
        return ["race: failed to create cart token"]

    def hit():
        local_client = app.test_client()
        resp = local_client.post(
            "/api/v1/checkout/session",
            json={"branch": BRANCH, "cart_session_id": cart_token, "items": [{"product_id": "evil", "variant_id": "evil", "qty": 1}]},
        )
        body = resp.get_json() or {}
        remember(checkout_token=body.get("session_id"))
        return resp.status_code, body.get("session_id"), body

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [f.result() for f in [pool.submit(hit), pool.submit(hit)]]

    successes = [r for r in results if r[0] == 200]
    success_tokens = {r[1] for r in successes if r[1]}
    if len(success_tokens) > 1:
        errors.append(f"race: duplicate checkout sessions created {successes}")
    elif len(successes) >= 1 and len(success_tokens) == 1:
        print("  [OK] double-click race reused one checkout session")
    else:
        errors.append(f"race: no checkout session succeeded {results}")
    return errors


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
    original_fetch = shoplazza_client.fetch_cart_summary
    shoplazza_client.fetch_cart_summary = fake_fetch_cart_summary
    random.seed(30)
    start = time.time()
    errors: list[str] = []
    ensure_audit_branch()
    try:
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
            futures = [pool.submit(customer_flow, i) for i in range(1, USER_COUNT + 1)]
            for future in as_completed(futures):
                errors.extend(future.result())
        errors.extend(double_click_race())
    finally:
        shoplazza_client.fetch_cart_summary = original_fetch
        cleanup()
        cleanup_audit_branch()

    elapsed = time.time() - start
    print({"users": USER_COUNT, "errors": len(errors), "elapsed_sec": round(elapsed, 2)})
    for err in errors[:50]:
        print("[BUG]", err)
    if len(errors) > 50:
        print(f"... {len(errors) - 50} more")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
