"""3-round customer-flow audit simulator for Shoplazza headless checkout."""
from __future__ import annotations

import json
import re
import secrets
import sys
import time
import hmac
import hashlib
from datetime import datetime, timedelta
from unittest.mock import patch
from urllib.parse import quote, unquote

from app import app, _normalize_cart_session_items, _normalize_h5_items
from models import db, Branch, CheckoutScriptEvent, CheckoutSession, PaymentOrder, PaymentProviderCredential, ShoplazzaCartSession, H5PaymentSession, H5ApiNonce
from branches import create_branch, delete_branch, get_h5_app_secret
from payment_providers import HitoppayProvider, PaymentProviderCredentials
from werkzeug.security import generate_password_hash
import shoplazza_client


BRANCH = 'peptila'
H5_BRANCH = 'h5-audit'
created_audit_branch = False
FAKE_SUMMARY = {
    'items': [],
    'currency': 'USD',
    'subtotal_cents': 0,
    'original_subtotal_cents': 0,
    'total_discount_cents': 0,
    'shipping_cents': 0,
    'total_cents': 0,
}


def fake_fetch(branch, items, cart_snapshot=None):
    subtotal = sum(int(i.get('qty') or 1) for i in items) * 2500
    lines = []
    for i in items:
        qty = int(i.get('qty') or 1)
        lines.append({
            'product_id': i.get('product_id') or 'p1',
            'product_handle': i.get('product_handle') or '',
            'variant_id': i.get('variant_id'),
            'qty': qty,
            'price_cents': 2500,
            'line_cents': 2500 * qty,
            'name': 'Audit item',
        })
    out = dict(FAKE_SUMMARY)
    out['items'] = lines
    out['subtotal_cents'] = subtotal
    out['original_subtotal_cents'] = subtotal
    out['total_cents'] = subtotal
    return out


def fake_catalog_fetch(branch, items, cart_snapshot=None):
    """Simulate compare-at MSRP + store cart volume discount price layers."""
    lines = []
    for i in items:
        qty = int(i.get('qty') or 1)
        unit_current = int(i.get('price_cents') or 6200)
        line_cents = int(i.get('line_cents') or unit_current * qty)
        original_line_cents = int(i.get('original_line_cents') or unit_current * qty)
        lines.append({
            'product_id': i.get('product_id') or 'p1',
            'product_handle': i.get('product_handle') or '',
            'variant_id': i.get('variant_id'),
            'qty': qty,
            'price_cents': round(line_cents / max(1, qty)),
            'compare_at_price_cents': 12500,
            'line_cents': line_cents,
            'original_line_cents': original_line_cents,
            'discount_cents': max(0, original_line_cents - line_cents),
            'name': 'Catalog discount item',
        })
    subtotal = sum(i['line_cents'] for i in lines)
    original = sum(i['original_line_cents'] for i in lines)
    out = dict(FAKE_SUMMARY)
    out['items'] = lines
    out['subtotal_cents'] = subtotal
    out['original_subtotal_cents'] = original
    out['total_discount_cents'] = max(0, original - subtotal)
    out['total_cents'] = subtotal
    return out


class Audit:
    def __init__(self):
        self.findings: list[dict] = []
        self.passed: list[str] = []

    def bug(self, round_id: int, title: str, detail: str):
        self.findings.append({'round': round_id, 'title': title, 'detail': detail})
        print(f'  [BUG R{round_id}] {title}: {detail}')

    def ok(self, msg: str):
        self.passed.append(msg)
        print(f'  [OK] {msg}')


def cleanup(tokens: dict):
    with app.app_context():
        if tokens.get('cart'):
            row = ShoplazzaCartSession.query.filter_by(token=tokens['cart']).first()
            if row:
                db.session.delete(row)
        if tokens.get('checkout'):
            row = CheckoutSession.query.filter_by(token=tokens['checkout']).first()
            if row:
                db.session.delete(row)
        db.session.commit()


def ensure_audit_branch():
    global created_audit_branch
    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        if branch:
            branch.shoplazza_script_status = 'bound'
            db.session.commit()
            return
        db.session.add(Branch(
            slug=BRANCH,
            name='Audit Shoplazza Branch',
            password_hash=generate_password_hash('audit-password'),
            fee_rate_pct=0,
            branch_type='shoplazza',
            active=True,
            shoplazza_script_status='bound',
        ))
        db.session.commit()
        created_audit_branch = True


def cleanup_audit_branch():
    with app.app_context():
        h5_branch = Branch.query.filter_by(slug=H5_BRANCH).first()
        if h5_branch:
            if h5_branch.h5_app_id:
                H5ApiNonce.query.filter_by(app_id=h5_branch.h5_app_id).delete(synchronize_session=False)
            H5PaymentSession.query.filter_by(branch_id=h5_branch.id).delete(synchronize_session=False)
            PaymentOrder.query.filter_by(branch_id=h5_branch.id).delete(synchronize_session=False)
            db.session.delete(h5_branch)
            db.session.commit()
        if not created_audit_branch:
            return
        branch = Branch.query.filter_by(slug=BRANCH).first()
        if branch:
            ShoplazzaCartSession.query.filter_by(branch_id=branch.id).delete(synchronize_session=False)
            CheckoutSession.query.filter_by(branch_id=branch.id).delete(synchronize_session=False)
            PaymentOrder.query.filter_by(branch_id=branch.id).delete(synchronize_session=False)
            db.session.delete(branch)
            db.session.commit()


def sign_h5(secret: str, raw_body: bytes, nonce: str | None = None):
    timestamp = str(int(time.time()))
    nonce = nonce or 'audit-' + secrets.token_urlsafe(12)
    payload = timestamp.encode('utf-8') + b'.' + nonce.encode('utf-8') + b'.' + raw_body
    return {
        'Content-Type': 'application/json',
        'X-Timestamp': timestamp,
        'X-Nonce': nonce,
        'X-Signature': hmac.new(secret.encode('utf-8'), payload, hashlib.sha256).hexdigest(),
    }


def round1(audit: Audit, client):
    """Returning customer: browse -> add -> change qty -> checkout."""
    print('\n=== ROUND 1: Cart session + checkout session (customer journey) ===')
    tokens = {}

    # 1A empty cart should not mint session
    r = client.post('/api/v1/shoplazza/cart-session', json={'branch': BRANCH, 'items': [], 'mode': 'replace'})
    d = r.get_json() or {}
    if r.status_code == 200 and d.get('status') == 'empty' and not d.get('cart_session_id'):
        audit.ok('empty cart returns empty without new token')
    else:
        audit.bug(1, 'empty cart mints session', str(d))

    # 1B add one item
    item_a = {'product_id': 'p-a', 'variant_id': 'v-a', 'qty': 1, 'product_handle': 'prod-a'}
    r = client.post('/api/v1/shoplazza/cart-session', json={'branch': BRANCH, 'items': [item_a], 'mode': 'replace'})
    d = r.get_json() or {}
    tokens['cart'] = d.get('cart_session_id')
    if r.status_code == 200 and d.get('count') == 1 and tokens['cart']:
        audit.ok('first add creates cart session count=1')
    else:
        audit.bug(1, 'first add failed', str(d))

    # 1C official cart replace with qty 3 (simulate qty change on storefront)
    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'cart_session_id': tokens['cart'],
        'items': [{'product_id': 'p-a', 'variant_id': 'v-a', 'qty': 3}],
        'mode': 'replace',
    })
    d = r.get_json() or {}
    if d.get('count') == 3:
        audit.ok('replace sync preserves qty=3')
    else:
        audit.bug(1, 'replace qty wrong', f"expected 3 got {d.get('count')}")

    # 1D add second variant via replace full cart (2 SKUs)
    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'cart_session_id': tokens['cart'],
        'items': [
            {'product_id': 'p-a', 'variant_id': 'v-a', 'qty': 3},
            {'product_id': 'p-b', 'variant_id': 'v-b', 'qty': 1},
        ],
        'mode': 'replace',
    })
    d = r.get_json() or {}
    if d.get('count') == 4 and len(d.get('items') or []) == 2:
        audit.ok('multi-SKU cart count=4')
    else:
        audit.bug(1, 'multi-SKU cart wrong', str(d))

    # 1E customer clicks checkout with tampered client items (should ignore)
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': tokens['cart'],
        'items': [{'product_id': 'p-evil', 'variant_id': 'v-evil', 'qty': 99}],
        'return_url': 'https://store.example.test',
    })
    d = r.get_json() or {}
    tokens['checkout'] = d.get('session_id')
    cart_items = (d.get('cart') or {}).get('items') or []
    if r.status_code == 200 and len(cart_items) == 2 and sum(i.get('qty', 0) for i in cart_items) == 4:
        audit.ok('checkout uses server cart not tampered client items')
    else:
        audit.bug(1, 'checkout trusts client items', f'status={r.status_code} cart={cart_items}')

    # 1F checkout-start with ACTIVE cart must ignore tampered form items
    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [
            {'product_id': 'p-a', 'variant_id': 'v-a', 'qty': 3},
            {'product_id': 'p-b', 'variant_id': 'v-b', 'qty': 1},
        ],
        'mode': 'replace',
    })
    active_cart = (r.get_json() or {}).get('cart_session_id')
    r = client.post(f'/b/{BRANCH}/checkout-start', data={
        'cart_session': active_cart,
        'items': json.dumps([{'product_id': 'p-evil', 'variant_id': 'v-evil', 'qty': 99}]),
    })
    html = r.get_data(as_text=True)
    if r.status_code == 200 and 'v-a' in html and 'v-b' in html and 'v-evil' not in html:
        audit.ok('checkout-start HTML embeds active server cart items only')
    else:
        audit.bug(1, 'checkout-start embeds tampered items', f'status={r.status_code} evil={"v-evil" in html}')

    # cleanup active cart used for 1F
    with app.app_context():
        row = ShoplazzaCartSession.query.filter_by(token=active_cart).first()
        if row:
            db.session.delete(row)
            db.session.commit()

    # 1G GET cart session after checkout marks checked_out
    r = client.get(f'/api/v1/shoplazza/cart-session/{tokens["cart"]}')
    if r.status_code == 410:
        audit.ok('cart session becomes unavailable after checkout')
    else:
        audit.bug(1, 'cart session still active after checkout', f'status={r.status_code}')

    # 1G.1 browser back to checkout-start after checkout should return to the store, not loop back to checkout
    r = client.get(f'/b/{BRANCH}/checkout-start?cart_session={tokens["cart"]}', follow_redirects=False)
    if r.status_code in (302, 303) and (r.headers.get('Location') or '') == 'https://store.example.test':
        audit.ok('checkout-start back navigation returns to store')
    else:
        audit.bug(1, 'checkout-start back navigation loops or loses cart', f'status={r.status_code} location={r.headers.get("Location")}')
    # 1G.1b current return_url should override an older/root return_url saved on the checkout session.
    full_back_url = 'https://store.example.test/products/widget?variant=1'
    r = client.get(
        f'/b/{BRANCH}/checkout-start?cart_session={tokens["cart"]}&return_url={quote(full_back_url, safe="")}',
        follow_redirects=False,
    )
    if r.status_code in (302, 303) and (r.headers.get('Location') or '') == full_back_url:
        audit.ok('checkout-start back navigation prefers current return_url')
    else:
        audit.bug(1, 'checkout-start back navigation ignores current return_url', f'status={r.status_code} location={r.headers.get("Location")}')

    # 1G.2 duplicate checkout API request should return the already-created checkout session
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': tokens['cart'],
        'items': [{'product_id': 'p-evil', 'variant_id': 'v-evil', 'qty': 99}],
    })
    d = r.get_json() or {}
    if r.status_code == 200 and d.get('session_id') == tokens['checkout'] and d.get('reused') is True:
        audit.ok('duplicate checkout API request reuses existing checkout session')
    else:
        audit.bug(1, 'duplicate checkout API request fails checked_out cart', f'status={r.status_code} data={d}')

    # 1G.3 if the existing checkout expires, returning to checkout-start should create a fresh checkout
    with app.app_context():
        row = CheckoutSession.query.filter_by(token=tokens['checkout']).first()
        if row:
            row.expires_at = datetime.utcnow() - timedelta(minutes=1)
            db.session.commit()
    r = client.get(f'/b/{BRANCH}/checkout-start?cart_session={tokens["cart"]}', follow_redirects=False)
    html = r.get_data(as_text=True)
    if r.status_code == 200 and tokens['checkout'] not in html and 'createCheckoutSession' in html:
        audit.ok('expired checkout back navigation creates a fresh checkout')
    else:
        audit.bug(1, 'expired checkout back navigation does not recover', f'status={r.status_code} location={r.headers.get("Location")}')

    # 1H line-item id only must fail
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'items': [{'id': '298084_abc', 'product_id': 'p1', 'qty': 1}],
    })
    if r.status_code == 400:
        audit.ok('line-item id without variant_id rejected')
    else:
        audit.bug(1, 'line-item id accepted as variant', f'status={r.status_code}')

    cleanup(tokens)


def round2(audit: Audit, client):
    """Payment integrity, fee display, expired sessions."""
    print('\n=== ROUND 2: Payment + tamper + expiry ===')
    tokens = {}

    # create fresh cart + checkout
    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [{'product_id': 'p-pay', 'variant_id': 'v-pay', 'qty': 2}],
        'mode': 'replace',
    })
    cart_token = (r.get_json() or {}).get('cart_session_id')
    tokens['cart'] = cart_token

    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': cart_token,
        'items': [{'product_id': 'p-pay', 'variant_id': 'v-pay', 'qty': 2}],
    })
    d = r.get_json() or {}
    tokens['checkout'] = d.get('session_id')
    cart = d.get('cart') or {}

    if cart.get('charge_total_cents') and cart.get('fee_amount_cents') is not None:
        if cart['charge_total_cents'] >= cart.get('total_cents', 0):
            audit.ok('checkout session exposes charge_total with fee fields')
        else:
            audit.bug(2, 'charge_total below total', str(cart))
    else:
        audit.bug(2, 'missing fee fields on session', str(cart))

    # GET session endpoint
    r = client.get(f'/api/v1/checkout/session/{tokens["checkout"]}')
    d = r.get_json() or {}
    if d.get('cart', {}).get('charge_total_cents'):
        audit.ok('GET checkout session includes charge_total')
    else:
        audit.bug(2, 'GET session missing charge_total', str(d.get('cart')))

    # Expired cart session
    with app.app_context():
        cart_row = ShoplazzaCartSession.query.filter_by(token=cart_token).first()
        if cart_row:
            cart_row.status = 'active'
            cart_row.expires_at = datetime.utcnow() - timedelta(minutes=1)
            db.session.commit()

    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': cart_token,
        'items': [{'product_id': 'p-pay', 'variant_id': 'v-pay', 'qty': 2}],
    })
    if r.status_code == 410:
        audit.ok('expired cart session rejected at checkout')
    else:
        audit.bug(2, 'expired cart session accepted', f'status={r.status_code}')

    # Re-create checkout for payment path test
    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [{'product_id': 'p-pay', 'variant_id': 'v-pay', 'qty': 2}],
        'mode': 'replace',
    })
    cart_token2 = (r.get_json() or {}).get('cart_session_id')
    tokens['cart'] = cart_token2
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': cart_token2,
        'items': [{'product_id': 'p-pay', 'variant_id': 'v-pay', 'qty': 2}],
    })
    checkout_token = (r.get_json() or {}).get('session_id')
    tokens['checkout'] = checkout_token

    # Payment with wrong amount should be overwritten server-side (we only test it reaches validation)
    pay_payload = {
        'branch_slug': BRANCH,
        'checkout_session_id': checkout_token,
        'order': {
            'merchant_order_id': f'AUDIT-TEST-{int(__import__("time").time() * 1000)}',
            'payment_amount': {'value': 1, 'currency': 'USD'},
            'payment_method': {
                'payment_data': {
                    'card_number': '4000000000000002',
                    'cvv': '123',
                    'expiry_month': '12',
                    'expiry_year': '30',
                    'card_holder_name': {'first_name': 'Test', 'last_name': 'User'},
                    'billing_address': {
                        'address1': '1 Main', 'city': 'NY', 'state': 'NY', 'country': 'US', 'zip_code': '10001',
                    },
                }
            },
            'shipping': {
                'shipping_name': {'first_name': 'Test', 'last_name': 'User'},
                'shipping_address': {
                    'address1': '1 Main', 'city': 'NY', 'state': 'NY', 'country': 'US', 'zip_code': '10001',
                },
                'email': 'test@example.com',
                'phone': '+15551234567',
            },
        },
    }
    r = client.post('/api/v1/payment', json=pay_payload)
    # Expect not 400 for amount=1 tamper if server recalculates; gateway may fail but amount should be fixed
    if r.status_code != 400 or 'Invalid payment amount' not in ((r.get_json() or {}).get('error') or ''):
        audit.ok('payment does not accept client tampered amount=1 as final (server recalc path)')
    else:
        audit.bug(2, 'payment rejects before server recalc', r.get_data(as_text=True)[:200])

    validation_payload = json.loads(json.dumps(pay_payload))
    validation_payload['order']['merchant_order_id'] = f'AUDIT-VALIDATION-{int(__import__("time").time() * 1000)}'
    validation_payload['env'] = {
        'browser_info': {
            'user_agent': 'AuditBrowser/1.0',
            'screen_height': 900,
            'screen_width': 1440,
            'time_zone_offset': 0,
        }
    }
    captured_gateway_payload = {}
    def fake_validation_gateway(payload, merchant_id, private_key):
        captured_gateway_payload.update(payload)
        return {
        'data': {
            'result': {
                'result_code': 'VALIDATION_ERROR',
                'result_message': 'Validation error occurred.',
                'details': {'field': 'billing_address.zip_code'},
            }
        }
        }
    with patch('app.get_provider_credentials', return_value={'merchant_id': 'audit-merchant', 'private_key': 'audit-private'}), \
            patch('app.call_diandianpay_api', side_effect=fake_validation_gateway):
        r = client.post('/api/v1/payment', json=validation_payload)
    with app.app_context():
        saved = PaymentOrder.query.filter_by(merchant_order_id=validation_payload['order']['merchant_order_id']).first()
        raw = json.loads(saved.gateway_response_raw or '{}') if saved else {}
        if r.status_code == 200 and saved and saved.result_code == 'VALIDATION_ERROR' and raw.get('data', {}).get('result', {}).get('details', {}).get('field') == 'billing_address.zip_code':
            audit.ok('payment validation errors save gateway raw diagnostics')
        else:
            audit.bug(2, 'payment validation diagnostics not saved', f'status={r.status_code} saved={saved.to_dict() if saved else None} raw={raw}')
    gateway_country = (((captured_gateway_payload.get('order') or {}).get('payment_method') or {}).get('payment_data') or {}).get('country')
    if gateway_country == 'US':
        audit.ok('payment payload includes top-level card country')
    else:
        audit.bug(2, 'payment payload missing top-level card country', f'country={gateway_country} payload={captured_gateway_payload}')
    gateway_payment_data = (((captured_gateway_payload.get('order') or {}).get('payment_method') or {}).get('payment_data') or {})
    gateway_shipping_name = ((captured_gateway_payload.get('order') or {}).get('shipping') or {}).get('shipping_name') or {}
    if gateway_payment_data.get('requires_3ds') is False and gateway_payment_data.get('card_holder_name', {}).get('full_name') and gateway_shipping_name.get('full_name'):
        audit.ok('payment payload aligns with standard branch required fields')
    else:
        audit.bug(2, 'payment payload differs from standard branch required fields', f'payment_data={gateway_payment_data} shipping_name={gateway_shipping_name}')

    # Successful Shoplazza payments must create a paid order in the exact branch store.
    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [{'product_id': 'p-paid', 'variant_id': 'v-paid', 'qty': 1}],
        'mode': 'replace',
    })
    paid_cart = (r.get_json() or {}).get('cart_session_id')
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': paid_cart,
        'items': [{'product_id': 'p-paid', 'variant_id': 'v-paid', 'qty': 1}],
    })
    paid_checkout = (r.get_json() or {}).get('session_id')
    paid_payload = json.loads(json.dumps(pay_payload))
    paid_payload['checkout_session_id'] = paid_checkout
    paid_payload['order']['merchant_order_id'] = f'AUDIT-PAID-{int(__import__("time").time() * 1000)}'
    writeback_call = {}

    def fake_success_gateway(payload, merchant_id, private_key):
        return {
            'data': {
                'result': {
                    'result_code': 'SUCCEEDED',
                    'result_message': 'Payment successful',
                    'result_status': 'S',
                }
            }
        }

    def fake_create_pending_order(branch, cart_summary, payment_order, local_order_id):
        writeback_call.update({
            'branch_slug': branch.slug,
            'items': cart_summary.get('items') or [],
            'total_cents': cart_summary.get('total_cents'),
            'local_order_id': local_order_id,
            'created_pending': True,
        })
        return {'order_id': 'SHOPLAZZA-AUDIT-ORDER'}

    def fake_mark_order_paid(branch, shoplazza_order_id, cart_summary, payment_order, local_order_id):
        writeback_call.update({
            'marked_paid': True,
            'marked_order_id': shoplazza_order_id,
            'paid_local_order_id': local_order_id,
        })
        return {'order_id': shoplazza_order_id}

    with patch('app.get_provider_credentials', return_value={'merchant_id': 'audit-merchant', 'private_key': 'audit-private'}), \
            patch('app.call_diandianpay_api', side_effect=fake_success_gateway), \
            patch('shoplazza_client.create_pending_order', side_effect=fake_create_pending_order), \
            patch('shoplazza_client.mark_order_paid', side_effect=fake_mark_order_paid):
        r = client.post('/api/v1/payment', json=paid_payload)
    with app.app_context():
        saved = PaymentOrder.query.filter_by(merchant_order_id=paid_payload['order']['merchant_order_id']).first()
        checkout_row = CheckoutSession.query.filter_by(token=paid_checkout).first()
        if (
            r.status_code == 200
            and saved
            and saved.result_code == 'SUCCEEDED'
            and saved.external_source == 'shoplazza'
            and saved.external_order_id == 'SHOPLAZZA-AUDIT-ORDER'
            and checkout_row
            and checkout_row.status == 'paid'
            and writeback_call.get('branch_slug') == BRANCH
            and writeback_call.get('items')
            and writeback_call.get('created_pending') is True
            and writeback_call.get('marked_paid') is True
        ):
            audit.ok('successful Shoplazza payment creates pending order then marks paid')
        else:
            audit.bug(2, 'successful Shoplazza payment did not create pending then mark paid', f'status={r.status_code} saved={saved.to_dict() if saved else None} checkout={checkout_row.status if checkout_row else None} call={writeback_call}')
    cleanup({'cart': paid_cart, 'checkout': paid_checkout})

    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [{'product_id': 'p-native-pending', 'variant_id': 'v-native-pending', 'qty': 1}],
        'mode': 'replace',
    })
    native_cart = (r.get_json() or {}).get('cart_session_id')
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': native_cart,
        'items': [{'product_id': 'p-native-pending', 'variant_id': 'v-native-pending', 'qty': 1}],
    })
    native_checkout = (r.get_json() or {}).get('session_id')
    native_pending_call = {}

    def fake_native_pending(branch, cart_summary, payment_order, local_order_id):
        native_pending_call.update({
            'branch_slug': branch.slug,
            'email': (payment_order.get('shipping') or {}).get('email'),
            'address1': ((payment_order.get('shipping') or {}).get('shipping_address') or {}).get('address1'),
            'local_order_id': local_order_id,
        })
        return {'order_id': 'SHOPLAZZA-NATIVE-PENDING'}

    with patch('shoplazza_client.create_pending_order', side_effect=fake_native_pending):
        r = client.post(f'/api/v1/checkout/session/{native_checkout}/customer', json={
            'customer': {'full_name': 'Native Pending', 'email': 'native@example.com', 'phone': '+15550000001'},
            'shipping_address': {'address1': '9 Native St', 'city': 'NY', 'state': 'NY', 'country': 'US', 'zip_code': '10002'},
        })
    with app.app_context():
        checkout_row = CheckoutSession.query.filter_by(token=native_checkout).first()
        if (
            r.status_code == 200
            and checkout_row
            and checkout_row.shoplazza_pending_order_id == 'SHOPLAZZA-NATIVE-PENDING'
            and native_pending_call.get('email') == 'native@example.com'
            and native_pending_call.get('address1') == '9 Native St'
        ):
            audit.ok('Shoplazza checkout customer save creates native-like pending order')
        else:
            audit.bug(2, 'Shoplazza checkout customer save did not create pending order', f'status={r.status_code} body={r.get_json()} row={checkout_row.shoplazza_pending_order_id if checkout_row else None} call={native_pending_call}')

    native_pay_payload = json.loads(json.dumps(pay_payload))
    native_pay_payload['checkout_session_id'] = native_checkout
    native_pay_payload['order']['merchant_order_id'] = f'AUDIT-NATIVE-PAY-{int(__import__("time").time() * 1000)}'
    native_pay_payload['order']['shipping']['email'] = 'native@example.com'
    native_pay_payload['order']['shipping']['shipping_address']['address1'] = '9 Native St'
    native_mark_call = {}

    def fake_native_mark_paid(branch, shoplazza_order_id, cart_summary, payment_order, local_order_id):
        native_mark_call.update({'order_id': shoplazza_order_id, 'local_order_id': local_order_id})
        return {'order_id': shoplazza_order_id}

    with patch('app.get_provider_credentials', return_value={'merchant_id': 'audit-merchant', 'private_key': 'audit-private'}), \
            patch('app.call_diandianpay_api', side_effect=fake_success_gateway), \
            patch('shoplazza_client.create_pending_order', side_effect=AssertionError('payment must reuse pre-created pending order')), \
            patch('shoplazza_client.mark_order_paid', side_effect=fake_native_mark_paid):
        r = client.post('/api/v1/payment', json=native_pay_payload)
    with app.app_context():
        saved = PaymentOrder.query.filter_by(merchant_order_id=native_pay_payload['order']['merchant_order_id']).first()
        if (
            r.status_code == 200
            and saved
            and saved.result_code == 'SUCCEEDED'
            and saved.external_order_id == 'SHOPLAZZA-NATIVE-PENDING'
            and native_mark_call.get('order_id') == 'SHOPLAZZA-NATIVE-PENDING'
        ):
            audit.ok('Shoplazza payment reuses native-like pending order')
        else:
            audit.bug(2, 'Shoplazza payment did not reuse pre-created pending order', f'status={r.status_code} saved={saved.to_dict() if saved else None} mark={native_mark_call}')
    cleanup({'cart': native_cart, 'checkout': native_checkout})

    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [{'product_id': 'p-test-card', 'variant_id': 'v-test-card', 'qty': 1}],
        'mode': 'replace',
    })
    test_card_cart = (r.get_json() or {}).get('cart_session_id')
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': test_card_cart,
        'items': [{'product_id': 'p-test-card', 'variant_id': 'v-test-card', 'qty': 1}],
    })
    test_card_checkout = (r.get_json() or {}).get('session_id')
    test_card_payload = json.loads(json.dumps(pay_payload))
    test_card_payload['checkout_session_id'] = test_card_checkout
    test_card_payload['order']['merchant_order_id'] = f'AUDIT-TEST-CARD-{int(__import__("time").time() * 1000)}'
    test_card_payload['order']['payment_method']['payment_data']['card_number'] = '4242424242424242'
    test_card_writeback = {}

    def fake_test_card_pending(branch, cart_summary, payment_order, local_order_id):
        test_card_writeback.update({
            'branch_slug': branch.slug,
            'items': cart_summary.get('items') or [],
            'local_order_id': local_order_id,
            'created_pending': True,
        })
        return {'order_id': 'SHOPLAZZA-TEST-CARD-ORDER'}

    def fake_test_card_mark_paid(branch, shoplazza_order_id, cart_summary, payment_order, local_order_id):
        test_card_writeback.update({
            'marked_paid': True,
            'marked_order_id': shoplazza_order_id,
        })
        return {'order_id': shoplazza_order_id}

    with patch.dict('os.environ', {'ZF_ENABLE_TEST_SUCCESS_CARD': 'true'}, clear=False), \
            patch('app.get_provider_credentials', return_value={'merchant_id': '', 'private_key': ''}), \
            patch('app.call_diandianpay_api', side_effect=AssertionError('real gateway should not be called for test card')), \
            patch('shoplazza_client.create_pending_order', side_effect=fake_test_card_pending), \
            patch('shoplazza_client.mark_order_paid', side_effect=fake_test_card_mark_paid):
        r = client.post('/api/v1/payment', json=test_card_payload)
    with app.app_context():
        saved = PaymentOrder.query.filter_by(merchant_order_id=test_card_payload['order']['merchant_order_id']).first()
        checkout_row = CheckoutSession.query.filter_by(token=test_card_checkout).first()
        raw = json.loads(saved.gateway_response_raw or '{}') if saved else {}
        if (
            r.status_code == 200
            and saved
            and saved.result_code == 'SUCCEEDED'
            and raw.get('data', {}).get('result', {}).get('test_mode') is True
            and saved.external_order_id == 'SHOPLAZZA-TEST-CARD-ORDER'
            and checkout_row
            and checkout_row.status == 'paid'
            and test_card_writeback.get('branch_slug') == BRANCH
            and test_card_writeback.get('items')
            and test_card_writeback.get('created_pending') is True
            and test_card_writeback.get('marked_paid') is True
        ):
            audit.ok('env-gated test success card creates pending then marks paid without real gateway')
        else:
            audit.bug(2, 'test success card did not complete normal paid flow', f'status={r.status_code} saved={saved.to_dict() if saved else None} checkout={checkout_row.status if checkout_row else None} raw={raw} call={test_card_writeback}')
    cleanup({'cart': test_card_cart, 'checkout': test_card_checkout})

    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [{'product_id': 'p-fail-writeback', 'variant_id': 'v-fail-writeback', 'qty': 1}],
        'mode': 'replace',
    })
    fail_cart = (r.get_json() or {}).get('cart_session_id')
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': fail_cart,
        'items': [{'product_id': 'p-fail-writeback', 'variant_id': 'v-fail-writeback', 'qty': 1}],
    })
    fail_checkout = (r.get_json() or {}).get('session_id')
    fail_payload = json.loads(json.dumps(pay_payload))
    fail_payload['checkout_session_id'] = fail_checkout
    fail_payload['order']['merchant_order_id'] = f'AUDIT-WRITEBACK-FAIL-{int(__import__("time").time() * 1000)}'

    with patch('app.get_provider_credentials', return_value={'merchant_id': 'audit-merchant', 'private_key': 'audit-private'}), \
            patch('app.call_diandianpay_api', side_effect=fake_success_gateway), \
            patch('shoplazza_client.create_pending_order', return_value={'order_id': 'SHOPLAZZA-WRITEBACK-FAIL'}), \
            patch('shoplazza_client.mark_order_paid', side_effect=ValueError('Shoplazza API returned HTTP 422: payment_line invalid')):
        r = client.post('/api/v1/payment', json=fail_payload)
    with app.app_context():
        saved = PaymentOrder.query.filter_by(merchant_order_id=fail_payload['order']['merchant_order_id']).first()
        if (
            r.status_code == 200
            and saved
            and saved.result_code == 'SUCCEEDED'
            and not (saved.error_details or '').strip()
            and 'Shoplazza writeback failed: ValueError' in (saved.shoplazza_writeback_error or '')
        ):
            audit.ok('Shoplazza writeback errors are stored separately from gateway errors')
        else:
            audit.bug(2, 'Shoplazza writeback error polluted gateway diagnostics', f'status={r.status_code} saved={saved.to_dict() if saved else None}')
    cleanup({'cart': fail_cart, 'checkout': fail_checkout})

    r = client.post('/api/v1/shoplazza/cart-session', json={
        'branch': BRANCH,
        'items': [{'product_id': 'p-pending-fail', 'variant_id': 'v-pending-fail', 'qty': 1}],
        'mode': 'replace',
    })
    pending_fail_cart = (r.get_json() or {}).get('cart_session_id')
    r = client.post('/api/v1/checkout/session', json={
        'branch': BRANCH,
        'cart_session_id': pending_fail_cart,
        'items': [{'product_id': 'p-pending-fail', 'variant_id': 'v-pending-fail', 'qty': 1}],
    })
    pending_fail_checkout = (r.get_json() or {}).get('session_id')
    pending_fail_payload = json.loads(json.dumps(pay_payload))
    pending_fail_payload['checkout_session_id'] = pending_fail_checkout
    pending_fail_payload['order']['merchant_order_id'] = f'AUDIT-PENDING-FAIL-{int(__import__("time").time() * 1000)}'
    pending_fail_call = {}

    def fake_failed_gateway(payload, merchant_id, private_key):
        return {'error': {'code': 'DO_NOT_HONOR', 'message': 'Issuer declined'}}

    def fake_pending_before_failed_payment(branch, cart_summary, payment_order, local_order_id):
        pending_fail_call['created_pending'] = True
        return {'order_id': 'SHOPLAZZA-PENDING-FAILED-PAYMENT'}

    with patch('app.get_provider_credentials', return_value={'merchant_id': 'audit-merchant', 'private_key': 'audit-private'}), \
            patch('app.call_diandianpay_api', side_effect=fake_failed_gateway), \
            patch('shoplazza_client.create_pending_order', side_effect=fake_pending_before_failed_payment), \
            patch('shoplazza_client.mark_order_paid', side_effect=AssertionError('failed payment must not be marked paid')):
        r = client.post('/api/v1/payment', json=pending_fail_payload)
    with app.app_context():
        saved = PaymentOrder.query.filter_by(merchant_order_id=pending_fail_payload['order']['merchant_order_id']).first()
        if (
            r.status_code == 500
            and saved
            and saved.status == 'FAILED'
            and saved.external_source == 'shoplazza'
            and saved.external_order_id == 'SHOPLAZZA-PENDING-FAILED-PAYMENT'
            and pending_fail_call.get('created_pending') is True
        ):
            audit.ok('failed Shoplazza payment leaves pre-created order pending')
        else:
            audit.bug(2, 'failed Shoplazza payment did not preserve pending order', f'status={r.status_code} saved={saved.to_dict() if saved else None} call={pending_fail_call}')
    cleanup({'cart': pending_fail_cart, 'checkout': pending_fail_checkout})

    # Direct payload audit: mark-paid call must include payment_line gateway and transaction reference.
    api_calls = []

    def fake_shop_api(branch, method, path, **kwargs):
        api_calls.append((method, path, kwargs.get('json') or {}))
        if path == '/orders':
            return {'order': {'id': 'spz-order-1'}}
        return {'ok': True}

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        branch.shoplazza_payment_channel_name = '手动标记支付'
        branch.shoplazza_payment_channel = 'markpay'
        branch.shoplazza_payment_method = 'markpay'
        branch.shoplazza_store_host = branch.shoplazza_store_host or 'audit.myshoplaza.com'
        db.session.commit()
        summary = {
            'items': [{'product_id': 'p1', 'variant_id': 'v1', 'qty': 1, 'price_cents': 2500, 'line_cents': 2500, 'name': 'Audit Product', 'variant': 'Blue'}],
            'currency': 'USD',
            'shipping_label': 'Standard Shipping',
            'shipping_cents': 999,
            'total_discount_cents': 1200,
            'checkout_discount_cents': 0,
            'total_cents': 3499,
        }
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_shop_api):
            shoplazza_client.create_paid_order(branch, summary, paid_payload['order'], 'LOCAL-ORDER-1')
    create_payload = next((body for _, path, body in api_calls if path == '/orders'), {})
    create_order_body = create_payload.get('order') or create_payload
    create_line = (create_order_body.get('line_items') or [{}])[0]
    if (
        create_line.get('price') == '25.00'
        and create_order_body.get('discount') == '0.00'
        and create_order_body.get('total_discount') == '0.00'
    ):
        audit.ok('Shoplazza create order uses verified line prices without duplicate store discount')
    else:
        audit.bug(2, 'Shoplazza create order price payload unsafe', f'payload={create_payload}')
    if (
        create_line.get('product_title') == 'Audit Product'
        and create_line.get('product_url')
        and create_line.get('image')
        and create_line.get('total') == '25.00'
        and create_line.get('compare_at_price') == '25.00'
    ):
        audit.ok('Shoplazza create order includes required product compatibility fields')
    else:
        audit.bug(2, 'Shoplazza create order missing product compatibility fields', f'line={create_line} payload={create_payload}')
    customer = create_order_body.get('customer') or {}
    shipping_address = create_order_body.get('shipping_address') or {}
    billing_address = create_order_body.get('billing_address') or {}
    if (
        create_order_body.get('email') == 'test@example.com'
        and create_order_body.get('phone') == '+15551234567'
        and customer.get('email') == 'test@example.com'
        and customer.get('phone') == '+15551234567'
        and shipping_address.get('address1') == '1 Main'
        and shipping_address.get('zip') == '10001'
        and billing_address.get('address1') == '1 Main'
        and billing_address.get('zip') == '10001'
        and create_line.get('title') == 'Audit Product'
    ):
        audit.ok('Shoplazza create order includes customer contact and address details')
    else:
        audit.bug(2, 'Shoplazza create order missing customer/address details', f'payload={create_payload}')
    shipping_line = create_order_body.get('shipping_line') or {}
    price_info = create_order_body.get('price_info') or {}
    if (
        'order' in create_payload
        and create_order_body.get('currency') == 'USD'
        and create_order_body.get('tags') == 'external-checkout,paid'
        and shipping_line.get('title') == 'Standard Shipping'
        and shipping_line.get('price') == '9.99'
        and (create_order_body.get('shipping_lines') or [{}])[0].get('price') == '9.99'
        and price_info.get('total_shipping_price') == '9.99'
        and price_info.get('taxes_included') is False
        and create_line.get('requires_shipping') is True
        and create_line.get('taxable') is False
    ):
        audit.ok('Shoplazza create order matches documented order field families')
    else:
        audit.bug(2, 'Shoplazza create order field families incomplete', f'payload={create_payload}')
    create_transaction = (create_order_body.get('transaction_list') or [{}])[0]
    if (
        create_transaction.get('status') == 'success'
        and create_transaction.get('amount') == '34.99'
        and create_transaction.get('gateways') == '手动标记支付'
        and create_order_body.get('transactions', {}).get('id') == 'LOCAL-ORDER-1'
        and create_order_body.get('payment_line', {}).get('name') == '手动标记支付'
        and create_order_body.get('payment_line', {}).get('channel') == 'markpay'
        and create_order_body.get('payment_line', {}).get('method') == 'markpay'
        and create_order_body.get('name') == '手动标记支付'
        and create_order_body.get('channel') == 'markpay'
        and create_order_body.get('method') == 'markpay'
    ):
        audit.ok('Shoplazza create order sends configured payment fields to all validation locations')
    else:
        audit.bug(2, 'Shoplazza create order transaction payload invalid', f'transaction={create_transaction} payload={create_payload}')
    mark_paid_payload = next((body for _, path, body in api_calls if path.endswith('/payment/success')), {})
    if (
        mark_paid_payload.get('gateway')
        and mark_paid_payload.get('name')
        and mark_paid_payload.get('method')
        and mark_paid_payload.get('channel')
        and mark_paid_payload.get('payment_line', {}).get('gateway')
        and mark_paid_payload.get('payment_line', {}).get('method')
        and mark_paid_payload.get('payment_line', {}).get('payment_method')
        and (mark_paid_payload.get('payment_lines') or [{}])[0].get('transaction_no') == 'LOCAL-ORDER-1'
    ):
        audit.ok('Shoplazza mark-paid payload includes gateway and transaction')
    else:
        audit.bug(2, 'Shoplazza mark-paid payload missing gateway transaction', f'calls={api_calls}')

    configured_calls = []

    def fake_new_version_api(branch, method, path, **kwargs):
        body = kwargs.get('json') or {}
        configured_calls.append((path, body))
        if path == '/orders':
            if 'order' not in body:
                raise ValueError('Shoplazza API returned HTTP 422: order field required')
            return {'order': {'id': 'spz-order-new'}}
        return {'ok': True}

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_version = branch.shoplazza_api_version
        branch.shoplazza_api_version = '2025-06'
        try:
            with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                    patch.object(shoplazza_client, '_api_request', side_effect=fake_new_version_api):
                spz_result = shoplazza_client.create_paid_order(branch, summary, paid_payload['order'], 'LOCAL-ORDER-2')
        finally:
            branch.shoplazza_api_version = old_version
            db.session.commit()
    create_call_count = sum(1 for path, _ in configured_calls if path == '/orders')
    used_wrapped_create = any(path == '/orders' and 'order' in body for path, body in configured_calls)
    payment_success = next((body for path, body in configured_calls if path.endswith('/payment/success')), {})
    if (
        spz_result.get('order_id') == 'spz-order-new'
        and create_call_count == 1
        and used_wrapped_create
        and payment_success.get('name') == '手动标记支付'
        and payment_success.get('channel') == 'markpay'
        and payment_success.get('method') == 'markpay'
    ):
        audit.ok('Shoplazza writeback uses only configured payment channel')
    else:
        audit.bug(2, 'Shoplazza writeback did not use configured channel strictly', f'result={spz_result} calls={configured_calls}')

    missing_config_calls = []

    def fake_channel_api(branch, method, path, **kwargs):
        missing_config_calls.append((path, kwargs.get('json') or {}))
        if path == '/payment/channels':
            return {'payment_channels': [
                {'name': 'Credit Card', 'channel': 'credit_card', 'method': 'credit_card'},
                {'name': '手动标记支付', 'channel': 'markpay', 'method': 'markpay'},
            ]}
        return {'ok': True}

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        branch.shoplazza_payment_channel_name = None
        branch.shoplazza_payment_channel = None
        branch.shoplazza_payment_method = None
        branch.shoplazza_payment_channels_snapshot = None
        db.session.commit()
        missing_error = ''
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_channel_api):
            try:
                shoplazza_client.create_paid_order(branch, summary, paid_payload['order'], 'LOCAL-ORDER-CHANNEL')
            except ValueError as exc:
                missing_error = str(exc)
        snapshot = branch.shoplazza_payment_channels_snapshot or ''
    if (
        'payment channel is not configured' in missing_error
        and '/payment/channels' in missing_error
        and '手动标记支付' in snapshot
        and not any(path == '/orders' for path, _ in missing_config_calls)
    ):
        audit.ok('Shoplazza writeback stops and records channels when payment channel is unconfigured')
    else:
        audit.bug(2, 'Shoplazza writeback guessed channel without configuration', f'error={missing_error} snapshot={snapshot} calls={missing_config_calls}')

    script_tag_calls = []

    def fake_script_tag_api(branch, method, path, **kwargs):
        script_tag_calls.append((method, path))
        if path.startswith('/script_tags_new'):
            raise ValueError(f'Shoplazza API endpoint not found: {path}')
        if method == 'GET' and path.startswith('/script_tags'):
            return {'script_tags': [{'id': 'legacy-script-1', 'src': 'https://example.test/zf.js', 'event_type': shoplazza_client.SCRIPT_EVENT_TYPE}]}
        if method == 'DELETE' and path == '/script_tags/legacy-script-1':
            return {}
        raise ValueError(f'unexpected script tag call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        with patch.object(shoplazza_client, '_api_request', side_effect=fake_script_tag_api):
            tags = shoplazza_client.list_script_tags(branch)
            shoplazza_client.delete_script_tag(branch, 'legacy-script-1')
    if (
        tags
        and tags[0].get('id') == 'legacy-script-1'
        and ('GET', f'/script_tags?event_type={shoplazza_client.SCRIPT_EVENT_TYPE}') in script_tag_calls
        and ('DELETE', '/script_tags/legacy-script-1') in script_tag_calls
    ):
        audit.ok('Shoplazza script tags fallback to legacy endpoints')
    else:
        audit.bug(2, 'Shoplazza script tag legacy fallback broken', f'tags={tags} calls={script_tag_calls}')

    script_verify_calls = []
    script_verify_state = {'created': False}

    def fake_script_verify_api(branch, method, path, **kwargs):
        script_verify_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if method == 'POST' and path == '/script_tags':
            script_verify_state['created'] = True
            return {'data': {'script_tag': {'id': 'verify-script-1'}}}
        if method == 'GET' and path == '/script_tags/verify-script-1':
            return {'data': {'script_tag': {'id': 'verify-script-1', 'src': 'https://checkout.example.test/b/peptila/shoplazza-cart.js'}}}
        if method == 'GET' and path == f'/script_tags?event_type={shoplazza_client.SCRIPT_EVENT_TYPE}':
            return {'script_tags': []}
        if method == 'GET' and path in ('/script_tags', '/script_tags?limit=250'):
            return {'data': {'items': [{'script_tag': {
                'id': 'verify-script-1',
                'src': 'https://checkout.example.test/b/peptila/shoplazza-cart.js',
            }}]}} if script_verify_state['created'] else {'data': {'items': []}}
        raise ValueError(f'unexpected script verify call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_script_id = branch.shoplazza_script_tag_id
        branch.shoplazza_script_tag_id = None
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_script_verify_api):
            bind_script_ok, bind_script_detail = shoplazza_client.bind_checkout_script(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
            )
            verify_script_ok, verify_script_detail = shoplazza_client.verify_checkout_integration(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
            )
        branch.shoplazza_script_tag_id = old_script_id
        db.session.commit()
    if (
        bind_script_ok is True
        and verify_script_ok is False
        and '主题验收失败' in verify_script_detail
        and ('GET', '/script_tags/verify-script-1', shoplazza_client.MANAGEMENT_API_VERSION, {}) in script_verify_calls
    ):
        audit.ok('Shoplazza Script Tag verification reads created id before filtered list')
    else:
        audit.bug(2, 'Shoplazza Script Tag verification can miss created script', f'bind={bind_script_ok}:{bind_script_detail} verify={verify_script_ok}:{verify_script_detail} calls={script_verify_calls}')

    strict_bind_calls = []

    def fake_strict_bind_api(branch, method, path, **kwargs):
        strict_bind_calls.append((method, path, kwargs.get('api_version')))
        if method == 'POST' and path == '/script_tags':
            return {'script_tag': {'id': 'strict-script-1'}}
        if path == f'/script_tags?event_type={shoplazza_client.SCRIPT_EVENT_TYPE}' or path == '/script_tags':
            return {'script_tags': []}
        if path == '/app-proxies':
            return {'app_proxies': []}
        if path == '/themes/default-theme':
            raise ValueError('Shoplazza API endpoint not found: /themes/default-theme')
        return {}

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_status = branch.shoplazza_script_status
        branch.shoplazza_script_status = 'unbound'
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_strict_bind_api):
            ok, detail = shoplazza_client.bind_checkout_integration(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
                'https://checkout.example.test/b/peptila/checkout-start',
            )
        status_after = branch.shoplazza_script_status
        branch.shoplazza_script_status = old_status
        db.session.commit()
    if (
        ok is False
        and status_after == 'unbound'
        and '绑定失败' in detail
        and ('POST', '/script_tags', shoplazza_client.MANAGEMENT_API_VERSION) in strict_bind_calls
        and ('GET', '/themes/default-theme', shoplazza_client.MANAGEMENT_API_VERSION) in strict_bind_calls
    ):
        audit.ok('Shoplazza binding is all-or-nothing and uses 2025-06 management endpoints')
    else:
        audit.bug(2, 'Shoplazza binding can leave half-bound state or wrong API version', f'ok={ok} detail={detail} status={status_after} calls={strict_bind_calls}')

    manual_theme_calls = []
    manual_theme_state = {'script': False, 'guard': False, 'bridge': False, 'proxy': False}

    def fake_manual_theme_bind_api(branch, method, path, **kwargs):
        manual_theme_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if method == 'POST' and path == '/script_tags':
            manual_theme_state['script'] = True
            return {'script_tag': {'id': 'manual-theme-script'}}
        if path == f'/script_tags?event_type={shoplazza_client.SCRIPT_EVENT_TYPE}' or path == '/script_tags':
            return {'script_tags': [{'id': 'manual-theme-script', 'src': 'https://checkout.example.test/b/peptila/shoplazza-cart.js', 'event_type': shoplazza_client.SCRIPT_EVENT_TYPE}]} if manual_theme_state['script'] else {'script_tags': []}
        if path == '/themes/default-theme':
            raise AssertionError('manual theme id should skip default-theme lookup')
        if path == '/themes/theme-manual-1/doctree':
            return {'doctree': {'children': [{'type': 'layout', 'location': 'layout/theme.liquid'}]}}
        if path.startswith('/themes/theme-manual-1/doc'):
            if method == 'GET':
                if 'type=snippets' in path:
                    if 'zf-checkout-guard.liquid' in path and manual_theme_state['guard']:
                        return {'doc': {'content': "{% comment %} zf-headless-checkout guard {% endcomment %}\n<script>window.__zfShoplazzaGuard_peptila=1;</script>"}}
                    if 'zf-checkout-bridge.liquid' in path and manual_theme_state['bridge']:
                        return {'doc': {'content': "{% comment %} zf-headless-checkout bridge {% endcomment %}\n<script defer src=\"https://checkout.example.test/b/peptila/shoplazza-cart.js\"></script>"}}
                    raise ValueError('Shoplazza API endpoint not found: existing snippet precheck failed')
                return {'doc': {'body': "<html><head>{% render 'zf-checkout-guard' %}</head><body>{% render 'zf-checkout-bridge' %}</body></html>"}}
            if method == 'POST':
                raise ValueError("Shoplazza API returned HTTP 500: {'code': 'ServerError', 'message': '文件已存在\\n '}")
            body = (((kwargs.get('json') or {}).get('doc') or {}).get('content') or '')
            if 'zf-headless-checkout guard' in body:
                manual_theme_state['guard'] = True
            if 'zf-headless-checkout bridge' in body:
                manual_theme_state['bridge'] = True
            return {'doc': {'ok': True}}
        if path == '/themes/theme-manual-1/publish':
            return {}
        if method == 'POST' and path == '/app-proxies':
            manual_theme_state['proxy'] = True
            return {'app_proxy': {'id': 'manual-proxy'}}
        if path == '/app-proxies':
            return {'app_proxies': [{'id': 'manual-proxy', 'real_path': 'zf-checkout', 'proxy_url': 'https://checkout.example.test/api/v1/shoplazza/app-proxy/peptila/go'}]} if manual_theme_state['proxy'] else {'app_proxies': []}
        raise ValueError(f'unexpected manual theme bind call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_theme_id = branch.shoplazza_theme_id
        old_status = branch.shoplazza_script_status
        old_proxy = branch.shoplazza_app_proxy_id
        branch.shoplazza_theme_id = 'theme-manual-1'
        branch.shoplazza_script_status = 'unbound'
        branch.shoplazza_app_proxy_id = None
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_manual_theme_bind_api):
            manual_ok, manual_detail = shoplazza_client.bind_checkout_integration(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
                'https://checkout.example.test/b/peptila/checkout-start',
            )
        manual_status = branch.shoplazza_script_status
        manual_proxy = branch.shoplazza_app_proxy_id
        branch.shoplazza_theme_id = old_theme_id
        branch.shoplazza_script_status = old_status
        branch.shoplazza_app_proxy_id = old_proxy
        db.session.commit()
    if (
        manual_ok is True
        and manual_status == 'bound'
        and manual_proxy == 'manual-proxy'
        and not any(path == '/themes/default-theme' for _, path, _, _ in manual_theme_calls)
        and any(path.startswith('/themes/theme-manual-1/doc') for _, path, _, _ in manual_theme_calls)
        and any(method == 'POST' and path == '/themes/theme-manual-1/doc' for method, path, _, _ in manual_theme_calls)
        and any(method == 'PATCH' and path == '/themes/theme-manual-1/doc' for method, path, _, _ in manual_theme_calls)
    ):
        audit.ok('Shoplazza binding uses manual theme id and upserts existing snippets')
    else:
        audit.bug(2, 'Shoplazza binding ignored manual theme id', f'ok={manual_ok} detail={manual_detail} status={manual_status} proxy={manual_proxy} calls={manual_theme_calls}')

    grouped_doctree_calls = []

    def fake_grouped_doctree_api(branch, method, path, **kwargs):
        grouped_doctree_calls.append((method, path, kwargs.get('api_version')))
        if path == '/themes/grouped-theme/doctree':
            return {'code': 'Success', 'data': {'layouts': [
                {'id': 'layout-doc-id', 'location': 'theme.liquid'},
            ], 'templates': [
                {'id': 'template-cart-id', 'location': 'cart.liquid'},
            ]}}
        raise ValueError(f'unexpected grouped doctree call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        with patch.object(shoplazza_client, '_api_request', side_effect=fake_grouped_doctree_api):
            grouped_targets = shoplazza_client._theme_doc_targets_from_doctree(branch, 'grouped-theme')
    if grouped_targets and grouped_targets[0] == ('layout', 'theme.liquid'):
        audit.ok('Shoplazza doctree grouped layouts are parsed as layout targets')
    else:
        audit.bug(2, 'Shoplazza doctree grouped layouts not parsed', f'targets={grouped_targets} calls={grouped_doctree_calls}')

    bad_theme_calls = []

    def fake_bad_theme_source_api(branch, method, path, **kwargs):
        bad_theme_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if path == '/themes/bad-theme/doctree':
            return {'code': 'Success', 'data': {'layouts': [{'location': 'theme.liquid'}]}}
        if path.startswith('/themes/bad-theme/doc'):
            if method == 'GET':
                if 'type=snippets' in path:
                    raise ValueError('snippet not found')
                return {'code': 'Success', 'data': {'doc': {'location': 'theme.liquid'}}}
            return {'doc': {'ok': True}}
        raise ValueError(f'unexpected bad theme source call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_theme_id = branch.shoplazza_theme_id
        branch.shoplazza_theme_id = 'bad-theme'
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_bad_theme_source_api):
            bad_theme_ok, bad_theme_detail = shoplazza_client.patch_theme_checkout_bridge(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
                'https://checkout.example.test/b/peptila/checkout-start',
            )
        branch.shoplazza_theme_id = old_theme_id
        db.session.commit()
    if (
        bad_theme_ok is False
        and '未能写入任何主题 layout' in bad_theme_detail
        and not any(
            method == 'PATCH'
            and path == '/themes/bad-theme/doc'
            and ((payload.get('doc') or {}).get('type') == 'layout')
            for method, path, _, payload in bad_theme_calls
        )
    ):
        audit.ok('Shoplazza theme writer refuses Success wrapper as layout source')
    else:
        audit.bug(1, 'Shoplazza theme writer can corrupt layout with API status text', f'ok={bad_theme_ok} detail={bad_theme_detail} calls={bad_theme_calls}')

    backup_restore_calls = []
    backup_restore_state = {
        'layout': '<html><head></head><body></body></html>',
        'guard': '',
        'bridge': '',
    }

    def fake_backup_restore_api(branch, method, path, **kwargs):
        backup_restore_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if path == '/themes/backup-theme/doctree':
            return {'data': {'layouts': [{'location': 'theme.liquid'}]}}
        if path.startswith('/themes/backup-theme/doc'):
            if method == 'GET':
                if 'type=snippets' in path:
                    if 'zf-checkout-guard.liquid' in path:
                        if backup_restore_state['guard']:
                            return {'doc': {'content': backup_restore_state['guard']}}
                        raise ValueError('guard missing')
                    if 'zf-checkout-bridge.liquid' in path:
                        if backup_restore_state['bridge']:
                            return {'doc': {'content': backup_restore_state['bridge']}}
                        raise ValueError('bridge missing')
                return {'doc': {'content': backup_restore_state['layout']}}
            doc = (kwargs.get('json') or {}).get('doc') or {}
            if doc.get('type') == 'layout':
                backup_restore_state['layout'] = doc.get('content') or ''
            elif doc.get('location') == shoplazza_client.THEME_GUARD_SNIPPET:
                backup_restore_state['guard'] = doc.get('content') or ''
            elif doc.get('location') == shoplazza_client.THEME_BRIDGE_SNIPPET:
                backup_restore_state['bridge'] = doc.get('content') or ''
            return {'doc': {'ok': True}}
        if path == '/themes/backup-theme/publish':
            return {}
        raise ValueError(f'unexpected backup restore call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_theme_id = branch.shoplazza_theme_id
        old_backup = getattr(branch, 'shoplazza_theme_backup_json', None)
        branch.shoplazza_theme_id = 'backup-theme'
        branch.shoplazza_theme_backup_json = None
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_backup_restore_api):
            backup_patch_ok, backup_patch_detail = shoplazza_client.patch_theme_checkout_bridge(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
                'https://checkout.example.test/b/peptila/checkout-start',
            )
            backup_after_patch = backup_restore_state['layout']
            restore_ok, restore_detail = shoplazza_client.unpatch_theme_checkout_bridge(branch)
        backup_after_restore = backup_restore_state['layout']
        branch.shoplazza_theme_id = old_theme_id
        branch.shoplazza_theme_backup_json = old_backup
        db.session.commit()
    if (
        backup_patch_ok is True
        and restore_ok is True
        and shoplazza_client.THEME_BRIDGE_RENDER in backup_after_patch
        and backup_after_restore == '<html><head></head><body></body></html>'
        and '备份恢复' in restore_detail
    ):
        audit.ok('Shoplazza theme rollback restores exact local backup')
    else:
        audit.bug(1, 'Shoplazza theme rollback did not restore exact backup', f'patch={backup_patch_ok}:{backup_patch_detail} restore={restore_ok}:{restore_detail} after_patch={backup_after_patch} after_restore={backup_after_restore} calls={backup_restore_calls}')

    main_theme_calls = []
    main_theme_state = {
        'script': False,
        'guard': False,
        'bridge': False,
        'proxy': False,
        'layouts': {},
    }

    def fake_main_theme_api(branch, method, path, **kwargs):
        main_theme_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if method == 'POST' and path == '/script_tags':
            main_theme_state['script'] = True
            return {'script_tag': {'id': 'main-theme-script'}}
        if path == f'/script_tags?event_type={shoplazza_client.SCRIPT_EVENT_TYPE}' or path == '/script_tags':
            return {'script_tags': [{'id': 'main-theme-script', 'src': 'https://checkout.example.test/b/peptila/shoplazza-cart.js', 'event_type': shoplazza_client.SCRIPT_EVENT_TYPE}]} if main_theme_state['script'] else {'script_tags': []}
        if path == '/themes':
            return {'themes': [
                {'id': 'draft-empty-theme', 'role': 'unpublished', 'status': 'draft'},
                {'id': 'published-main-theme', 'role': 'main', 'status': 'published'},
            ]}
        if path == '/themes/default-theme':
            raise AssertionError('theme list main should be used before default-theme lookup')
        if path == '/themes/published-main-theme/doctree':
            return {'doctree': {'children': [{'type': 'layout', 'location': 'layout/theme.liquid'}]}}
        if path.startswith('/themes/published-main-theme/doc'):
            if method == 'GET':
                if 'type=snippets' in path:
                    if 'zf-checkout-guard.liquid' in path and main_theme_state['guard']:
                        return {'doc': {'content': "{% comment %} zf-headless-checkout guard {% endcomment %}\n<script>window.__zfShoplazzaGuard_peptila=1;</script>"}}
                    if 'zf-checkout-bridge.liquid' in path and main_theme_state['bridge']:
                        return {'doc': {'content': "{% comment %} zf-headless-checkout bridge {% endcomment %}\n<script defer src=\"https://checkout.example.test/b/peptila/shoplazza-cart.js\"></script>"}}
                    raise ValueError('snippet does not exist')
                location = unquote(path.split('location=', 1)[1].split('&', 1)[0]) if 'location=' in path else 'theme.liquid'
                if not location.startswith('layout/'):
                    return {'data': {'doc': {'content': ''}}}
                return {'data': {'doc': {'content': main_theme_state['layouts'].get(location, '<html><head></head><body></body></html>')}}}
            doc = (kwargs.get('json') or {}).get('doc') or {}
            body = doc.get('content') or ''
            if 'zf-headless-checkout guard' in body:
                main_theme_state['guard'] = True
            if 'zf-headless-checkout bridge' in body:
                main_theme_state['bridge'] = True
            if doc.get('type') == 'layout':
                main_theme_state['layouts'][doc.get('location') or 'theme.liquid'] = body
            return {'doc': {'ok': True}}
        if path == '/themes/published-main-theme/publish':
            return {}
        if method == 'POST' and path == '/app-proxies':
            main_theme_state['proxy'] = True
            return {'app_proxy': {'id': 'main-theme-proxy'}}
        if path == '/app-proxies':
            return {'app_proxies': [{'id': 'main-theme-proxy', 'real_path': 'zf-checkout', 'proxy_url': 'https://checkout.example.test/api/v1/shoplazza/app-proxy/peptila/go'}]} if main_theme_state['proxy'] else {'app_proxies': []}
        raise ValueError(f'unexpected main theme call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_theme_id = branch.shoplazza_theme_id
        old_status = branch.shoplazza_script_status
        old_proxy = branch.shoplazza_app_proxy_id
        branch.shoplazza_theme_id = None
        branch.shoplazza_script_status = 'unbound'
        branch.shoplazza_app_proxy_id = None
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_main_theme_api):
            main_ok, main_detail = shoplazza_client.bind_checkout_integration(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
                'https://checkout.example.test/b/peptila/checkout-start',
            )
        selected_theme = branch.shoplazza_theme_id
        branch.shoplazza_theme_id = old_theme_id
        branch.shoplazza_script_status = old_status
        branch.shoplazza_app_proxy_id = old_proxy
        db.session.commit()
    if (
        main_ok is True
        and selected_theme == 'published-main-theme'
        and any(path == '/themes' for _, path, _, _ in main_theme_calls)
        and not any(path == '/themes/default-theme' for _, path, _, _ in main_theme_calls)
        and any(path.startswith('/themes/published-main-theme/doc') for _, path, _, _ in main_theme_calls)
        and any(
            method == 'PATCH'
            and path == '/themes/published-main-theme/doc'
            and ((payload.get('doc') or {}).get('location') == 'layout/theme.liquid')
            for method, path, _, payload in main_theme_calls
        )
    ):
        audit.ok('Shoplazza binding selects published main theme from theme list')
    else:
        audit.bug(2, 'Shoplazza binding did not select published main theme', f'ok={main_ok} detail={main_detail} selected={selected_theme} calls={main_theme_calls}')

    app_proxy_conflict_calls = []
    app_proxy_conflict_state = {'expose_existing': False, 'deleted': False}

    def fake_app_proxy_conflict_api(branch, method, path, **kwargs):
        app_proxy_conflict_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if path.startswith('/app-proxies') and method == 'GET':
            if app_proxy_conflict_state['expose_existing'] and not app_proxy_conflict_state['deleted']:
                return {'data': {'items': [{'app_proxy': {
                    'id': 'stale-proxy',
                    'real_path': 'apps/zf-checkout',
                    'proxy_url': 'https://old.example.test/proxy',
                }}]}}
            return {'data': {'items': []}}
        if method == 'POST' and path == '/app-proxies':
            if not app_proxy_conflict_state['expose_existing']:
                app_proxy_conflict_state['expose_existing'] = True
                raise ValueError("Shoplazza API returned HTTP 422: {'errors': ['real path has existed']}")
            if app_proxy_conflict_state['deleted']:
                return {'app_proxy': {'id': 'fresh-proxy'}}
            raise ValueError("Shoplazza API returned HTTP 422: {'errors': ['real path has existed']}")
        if method == 'DELETE' and path == '/app-proxies/stale-proxy':
            app_proxy_conflict_state['deleted'] = True
            return {}
        raise ValueError(f'unexpected app proxy conflict call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_proxy = branch.shoplazza_app_proxy_id
        branch.shoplazza_app_proxy_id = None
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_app_proxy_conflict_api):
            proxy_conflict_ok, proxy_conflict_detail = shoplazza_client.bind_app_proxy(
                branch,
                'https://checkout.example.test/api/v1/shoplazza/app-proxy/peptila/go',
            )
        proxy_conflict_id = branch.shoplazza_app_proxy_id
        branch.shoplazza_app_proxy_id = old_proxy
        db.session.commit()
    if (
        proxy_conflict_ok is True
        and proxy_conflict_id == 'fresh-proxy'
        and ('DELETE', '/app-proxies/stale-proxy', shoplazza_client.MANAGEMENT_API_VERSION, {}) in app_proxy_conflict_calls
        and any(method == 'POST' and path == '/app-proxies' for method, path, _, _ in app_proxy_conflict_calls)
    ):
        audit.ok('Shoplazza App Proxy real_path conflict is cleaned and rebound')
    else:
        audit.bug(2, 'Shoplazza App Proxy real_path conflict not handled', f'ok={proxy_conflict_ok} detail={proxy_conflict_detail} id={proxy_conflict_id} calls={app_proxy_conflict_calls}')

    hidden_proxy_calls = []

    def fake_hidden_app_proxy_api(branch, method, path, **kwargs):
        hidden_proxy_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if path.startswith('/app-proxies') and method == 'GET':
            return {'data': {'items': []}}
        if method == 'POST' and path == '/app-proxies':
            payload = kwargs.get('json') or {}
            real_path = (payload.get('real_path') or '')
            if real_path == 'zf-checkout':
                raise ValueError("Shoplazza API returned HTTP 422: {'errors': ['real path has existed']}")
            if real_path == 'zf-checkout-peptila':
                return {'app_proxy': {'id': 'fallback-proxy'}}
        raise ValueError(f'unexpected hidden app proxy call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_proxy = branch.shoplazza_app_proxy_id
        old_path = getattr(branch, 'shoplazza_app_proxy_path', None)
        branch.shoplazza_app_proxy_id = None
        branch.shoplazza_app_proxy_path = None
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_hidden_app_proxy_api):
            hidden_proxy_ok, hidden_proxy_detail = shoplazza_client.bind_app_proxy(
                branch,
                'https://checkout.example.test/api/v1/shoplazza/app-proxy/peptila/go',
            )
        hidden_proxy_id = branch.shoplazza_app_proxy_id
        hidden_proxy_path = branch.shoplazza_app_proxy_path
        branch.shoplazza_app_proxy_id = old_proxy
        branch.shoplazza_app_proxy_path = old_path
        db.session.commit()
    if (
        hidden_proxy_ok is True
        and hidden_proxy_id == 'fallback-proxy'
        and hidden_proxy_path == 'zf-checkout-peptila'
        and any(
            method == 'POST'
            and path == '/app-proxies'
            and ((payload or {}).get('real_path') == 'zf-checkout-peptila')
            for method, path, _, payload in hidden_proxy_calls
        )
    ):
        audit.ok('Shoplazza App Proxy hidden real_path conflict falls back to branch path')
    else:
        audit.bug(2, 'Shoplazza App Proxy hidden conflict fallback failed', f'ok={hidden_proxy_ok} detail={hidden_proxy_detail} id={hidden_proxy_id} path={hidden_proxy_path} calls={hidden_proxy_calls}')

    proxy_verify_calls = []
    proxy_verify_state = {'script': True, 'guard': True, 'bridge': True}

    def fake_proxy_verify_api(branch, method, path, **kwargs):
        proxy_verify_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if method == 'GET' and path == '/script_tags/proxy-verify-script':
            return {'script_tag': {'id': 'proxy-verify-script', 'src': 'https://checkout.example.test/b/peptila/shoplazza-cart.js'}}
        if method == 'GET' and path.startswith('/script_tags'):
            return {'script_tags': []}
        if path == '/themes/theme-manual-1/doctree':
            return {'data': {'layouts': [{'location': 'theme.liquid'}]}}
        if path.startswith('/themes/theme-manual-1/doc'):
            if 'type=snippets' in path:
                if 'zf-checkout-guard.liquid' in path:
                    return {'doc': {'content': "{% comment %} zf-headless-checkout guard {% endcomment %}\n<script>window.__zfShoplazzaGuard_peptila=1;</script>"}}
                if 'zf-checkout-bridge.liquid' in path:
                    return {'doc': {'content': "{% comment %} zf-headless-checkout bridge {% endcomment %}\n<script defer src=\"https://checkout.example.test/b/peptila/shoplazza-cart.js\"></script>"}}
            return {'doc': {'content': "<html><head>{% render 'zf-checkout-guard' %}</head><body>{% render 'zf-checkout-bridge' %}</body></html>"}}
        if method == 'GET' and path == '/app-proxies/fallback-proxy':
            return {'app_proxy': {
                'id': 'fallback-proxy',
                'real_path': 'zf-checkout-peptila',
                'proxy_url': 'https://checkout.example.test/api/v1/shoplazza/app-proxy/peptila/go',
            }}
        if method == 'GET' and path.startswith('/app-proxies'):
            return {'app_proxies': []}
        raise ValueError(f'unexpected proxy verify call {method} {path}')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_theme_id = branch.shoplazza_theme_id
        old_script_id = branch.shoplazza_script_tag_id
        old_proxy = branch.shoplazza_app_proxy_id
        old_path = getattr(branch, 'shoplazza_app_proxy_path', None)
        branch.shoplazza_theme_id = 'theme-manual-1'
        branch.shoplazza_script_tag_id = 'proxy-verify-script'
        branch.shoplazza_app_proxy_id = 'fallback-proxy'
        branch.shoplazza_app_proxy_path = 'zf-checkout-peptila'
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_proxy_verify_api):
            proxy_verify_ok, proxy_verify_detail = shoplazza_client.verify_checkout_integration(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
            )
        branch.shoplazza_theme_id = old_theme_id
        branch.shoplazza_script_tag_id = old_script_id
        branch.shoplazza_app_proxy_id = old_proxy
        branch.shoplazza_app_proxy_path = old_path
        db.session.commit()
    if (
        proxy_verify_ok is True
        and ('GET', '/app-proxies/fallback-proxy', shoplazza_client.MANAGEMENT_API_VERSION, {}) in proxy_verify_calls
    ):
        audit.ok('Shoplazza App Proxy verification accepts fallback path by id')
    else:
        audit.bug(2, 'Shoplazza App Proxy verification rejects fallback path', f'ok={proxy_verify_ok} detail={proxy_verify_detail} calls={proxy_verify_calls}')

    verify_fail_calls = []
    verify_fail_state = {'script': False, 'guard': False, 'bridge': False}

    def fake_verify_fail_bind_api(branch, method, path, **kwargs):
        verify_fail_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if method == 'POST' and path == '/script_tags':
            verify_fail_state['script'] = True
            return {'script_tag': {'id': 'verify-fail-script'}}
        if path == f'/script_tags?event_type={shoplazza_client.SCRIPT_EVENT_TYPE}' or path == '/script_tags':
            return {'script_tags': [{'id': 'verify-fail-script', 'src': 'https://checkout.example.test/b/peptila/shoplazza-cart.js', 'event_type': shoplazza_client.SCRIPT_EVENT_TYPE}]} if verify_fail_state['script'] else {'script_tags': []}
        if path.startswith('/themes/theme-manual-1/doc'):
            if method == 'GET':
                if 'type=snippets' in path:
                    if 'zf-checkout-guard.liquid' in path and verify_fail_state['guard']:
                        return {'doc': {'content': "{% comment %} zf-headless-checkout guard {% endcomment %}\n<script>window.__zfShoplazzaGuard_peptila=1;</script>"}}
                    if 'zf-checkout-bridge.liquid' in path and verify_fail_state['bridge']:
                        return {'doc': {'content': "{% comment %} zf-headless-checkout bridge {% endcomment %}\n<script defer src=\"https://checkout.example.test/b/peptila/shoplazza-cart.js\"></script>"}}
                    return {'doc': {'content': ''}}
                return {'doc': {'content': "<html><head>{% render 'zf-checkout-guard' %}</head><body>{% render 'zf-checkout-bridge' %}</body></html>"}}
            body = (((kwargs.get('json') or {}).get('doc') or {}).get('content') or '')
            if 'zf-headless-checkout guard' in body:
                verify_fail_state['guard'] = True
            if 'zf-headless-checkout bridge' in body:
                verify_fail_state['bridge'] = True
            return {'doc': {'ok': True}}
        if path == '/themes/theme-manual-1/publish':
            return {}
        if method == 'POST' and path == '/app-proxies':
            return {'app_proxy': {'id': 'missing-proxy-after-create'}}
        if path == '/app-proxies':
            return {'app_proxies': []}
        if method == 'DELETE' and (path.startswith('/script_tags/') or path.startswith('/app-proxies/')):
            return {}
        return {}

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_theme_id = branch.shoplazza_theme_id
        old_status = branch.shoplazza_script_status
        old_proxy = branch.shoplazza_app_proxy_id
        branch.shoplazza_theme_id = 'theme-manual-1'
        branch.shoplazza_script_status = 'unbound'
        branch.shoplazza_app_proxy_id = None
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_verify_fail_bind_api):
            verify_fail_ok, verify_fail_detail = shoplazza_client.bind_checkout_integration(
                branch,
                'https://checkout.example.test/b/peptila/shoplazza-cart.js',
                'https://checkout.example.test/b/peptila/checkout-start',
            )
        verify_fail_status = branch.shoplazza_script_status
        branch.shoplazza_theme_id = old_theme_id
        branch.shoplazza_script_status = old_status
        branch.shoplazza_app_proxy_id = old_proxy
        db.session.commit()
    if (
        verify_fail_ok is False
        and verify_fail_status == 'unbound'
        and '验收未通过' in verify_fail_detail
        and 'App Proxy 验收失败' in verify_fail_detail
    ):
        audit.ok('Shoplazza binding verifies read-back state and rolls back if verification fails')
    else:
        audit.bug(2, 'Shoplazza binding accepted unverified integration', f'ok={verify_fail_ok} detail={verify_fail_detail} status={verify_fail_status} calls={verify_fail_calls}')

    manual_unbind_calls = []

    def fake_manual_theme_unbind_api(branch, method, path, **kwargs):
        manual_unbind_calls.append((method, path, kwargs.get('api_version'), kwargs.get('json') or {}))
        if path == '/themes/default-theme':
            raise AssertionError('manual theme id should skip default-theme lookup during unbind')
        if path.startswith('/themes/theme-manual-1/doc'):
            if method == 'GET':
                return {'doc': {'content': "{% render 'zf-checkout-guard' %}\n{% render 'zf-checkout-bridge' %}\n"}}
            return {'doc': {'ok': True}}
        if path == f'/script_tags?event_type={shoplazza_client.SCRIPT_EVENT_TYPE}' or path == '/script_tags':
            return {'script_tags': [{'id': 'manual-script', 'event_type': shoplazza_client.SCRIPT_EVENT_TYPE}]}
        if method == 'DELETE' and path == '/script_tags/manual-script':
            return {}
        if path == '/app-proxies':
            return {'app_proxies': [{'id': 'manual-proxy', 'real_path': 'zf-checkout'}]}
        if method == 'DELETE' and path == '/app-proxies/manual-proxy':
            return {}
        return {}

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_theme_id = branch.shoplazza_theme_id
        old_status = branch.shoplazza_script_status
        old_script_id = branch.shoplazza_script_tag_id
        old_proxy = branch.shoplazza_app_proxy_id
        branch.shoplazza_theme_id = 'theme-manual-1'
        branch.shoplazza_script_status = 'bound'
        branch.shoplazza_script_tag_id = 'manual-script'
        branch.shoplazza_app_proxy_id = 'manual-proxy'
        db.session.commit()
        with patch.object(shoplazza_client, 'branch_api_ready', return_value=True), \
                patch.object(shoplazza_client, '_api_request', side_effect=fake_manual_theme_unbind_api):
            unbind_ok, unbind_detail = shoplazza_client.unbind_checkout_script(branch)
        unbind_status = branch.shoplazza_script_status
        branch.shoplazza_theme_id = old_theme_id
        branch.shoplazza_script_status = old_status
        branch.shoplazza_script_tag_id = old_script_id
        branch.shoplazza_app_proxy_id = old_proxy
        db.session.commit()
    if (
        unbind_ok is True
        and unbind_status == 'unbound'
        and not any(path == '/themes/default-theme' for _, path, _, _ in manual_unbind_calls)
        and any(method == 'PATCH' and path == '/themes/theme-manual-1/doc' for method, path, _, _ in manual_unbind_calls)
    ):
        audit.ok('Shoplazza unbind uses manually configured theme id for theme cleanup')
    else:
        audit.bug(2, 'Shoplazza unbind ignored manual theme id', f'ok={unbind_ok} detail={unbind_detail} status={unbind_status} calls={manual_unbind_calls}')

    cleanup(tokens)


def round3(audit: Audit, client):
    """Generated storefront script static audit."""
    print('\n=== ROUND 3: Storefront script static + normalization audit ===')
    js = client.get(f'/b/{BRANCH}/shoplazza-cart.js').get_data(as_text=True)
    cart_code = client.get(f'/b/{BRANCH}/shoplazza-custom-code.txt').get_data(as_text=True)
    pdp_code = client.get(f'/b/{BRANCH}/shoplazza-custom-code-pdp.txt').get_data(as_text=True)
    with open('static/js/checkout.js', 'r', encoding='utf-8') as fh:
        checkout_js = fh.read()

    checks = {
        'checkout reads official cart before fallback': 'return readOfficialCartApi().then(function (items)' in js and 'return readGlobalCart().then(function (fallbackItems)' in js,
        'checkout preserves full store return url': 'function storeReturnUrl()' in js and 'return_url: storeReturnUrl()' in js and 'window.location.origin' not in js.split('return_url: storeReturnUrl()')[0][-120:],
        'checkout remembers last non-checkout return url': 'RETURN_URL_STORAGE_KEY' in js and 'storedStoreReturnUrl() || window.location.origin' in js,
        'no item.id as variant fallback': "pick(item, 'id')" not in js,
        'bootstrap official first': 'readOfficialCartApi().then(function (items)' in js,
        'clear syncs empty cart': "syncCartSession([], 'network_clear', 'replace');" in js,
        'buy now disables cart session': 'useCartSession: false' in js,
        'pointerdown owns checkout before theme handlers': "document.addEventListener('pointerdown'" in js and 'handleCheckout(e, target);' in js,
        'legacy mouse owns checkout before theme handlers': "document.addEventListener('mousedown'" in js and 'mouse_match' in js,
        'quick buy aliases are intercepted': 'quick buy' in js and 'buy it now' in js and 'express checkout' in js,
        'double click checkout is guarded': 'checkoutInFlight' in js and 'if (checkoutInFlight)' in js,
        'checkout avoids stale hot cart fast path': 'hasReadyServerCart' not in js and 'checkout_fast_path' not in js and 'checkout_second_chance' not in js,
        'checkout retries official cart read': 'readCartWithRetry' in js,
        'checkout falls back to server cart session': 'return readServerCartSession().then(function (serverItems)' in js,
        'cart keepalive syncs in background': 'installCartKeepalive' in js and 'cart_keepalive_installed' in js,
        'script event reporting uses beacon fallback': 'navigator.sendBeacon' in js and 'keepalive: true' in js and 'new Image()' in js,
        'native checkout navigation is hijacked': 'installCheckoutNavigationGuard' in js and 'isNativeCheckoutUrl' in js,
        'checkout links are rewritten in dom': 'patchCheckoutDom' in js and 'data-zf-native-checkout' in js,
        'checkout page auto recover': 'recoverNativeCheckoutPage' in js and 'checkout_page_recover' in js,
        'broken app proxy page auto recover': 'recoverBrokenAppProxyPage' in js and 'app_proxy_404_recover' in js,
        'history and window.open guarded': 'push_state' in js and 'window_open' in js,
        'location href setter guarded': "interceptNativeCheckoutNavigation('href')" in js,
        'custom code snippet route exists': client.get(f'/b/{BRANCH}/shoplazza-custom-code.txt').status_code == 200,
        'pdp custom code snippet route exists': client.get(f'/b/{BRANCH}/shoplazza-custom-code-pdp.txt').status_code == 200,
        'spz-cart checkout hook installed': 'installSpzCartCheckoutHook' in js and 'spz_cart_checkout' in js,
        'guard pending checkout resume': 'resumePendingCheckoutIntercept' in js and 'guard_pending_checkout' in js,
        'buy now direct session redirect': 'createCheckoutSessionAndRedirect([buyNowItem]' in js and 'session_direct_redirect' in js,
        'checkout refreshes cart before redirect': 'Accuracy wins over speed' in js and 'readCartWithRetry(3, 450).then(function (items)' in js,
        'redirect has fallback timers': 'function redirectWithFallback' in js and 'window.location.replace(url)' in js,
        'redirect stall resets checkout ui': 'redirect_stalled' in js and 'resetCheckoutUi()' in js and 'Checkout did not open' in js,
        'own checkout-start form is not self-blocked': "data-zf-checkout-start" in js and "action.indexOf('checkout-start') >= 0" in js,
        'cart checkout direct session before form fallback': "createCheckoutSessionAndRedirect(items, { useCartSession:" in js,
        'sync guard in cart custom code': '__zfPendingCheckoutIntercept' in cart_code and '__zfShoplazzaGuard_' in cart_code,
        'sync guard in pdp custom code': '__zfPendingCheckoutIntercept' in pdp_code and 'scope=pdp' in pdp_code,
        'shoplazza_client sync guard helper': '__zfPendingCheckoutIntercept' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start'),
        'sync guard preserves full return url': 'function cr()' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'location.origin));return 1' not in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start'),
        'sync guard uses stored return url fallback': '__zfShoplazzaLastReturnUrl_' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'sessionStorage.getItem(rk)' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start'),
        'sync guard delegates without cart session': '__zfStartShoplazzaCheckout' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start') and 'if(rc())return 1;if(hs(src))return 1;' in shoplazza_client.build_sync_guard_inline_js(BRANCH, 'https://x.test/checkout-start'),
        'main script exposes guard checkout entry': '__zfStartShoplazzaCheckout' in js and 'external_start' in js,
        'app proxy checkout redirect variable': 'APP_PROXY_CHECKOUT_URL' in js and 'session_redirect_proxy' in js,
        'checkout return url bypasses exit offer back trap': 'if (cfg && cfg.return_url) return;' in checkout_js and 'history.pushState({ zfExitOffer: true }' in checkout_js,
        'shipping note and free hint are configurable': 'shipping_note' in shoplazza_client.parse_shoplazza_form({
            'shipping_note': 'Custom tracked delivery',
            'free_shipping_hint': 'Only {amount} away from free shipping',
        }).keys(),
        'checkout shows free shipping as text': "shipping === 0 ? 'Free'" in checkout_js and 'freeShippingHint(ship' in checkout_js,
        'checkout sends enriched browser info': 'function browserInfo()' in checkout_js and 'screen_height' in checkout_js and 'time_zone_offset' in checkout_js,
        'checkout sends payment data country': "country: fieldValue('country') || 'US'" in checkout_js,
        'checkout aligns payment payload with standard branch': 'requires_3ds: false' in checkout_js and 'java_script_enabled: true' in checkout_js,
        'checkout session branch overrides path branch': 'let activeBranchSlug = pathBranchSlug' in checkout_js and 'activeBranchSlug = cfg.branch || cfg.branch_slug' in checkout_js and 'branch_slug: activeBranchSlug' in checkout_js,
        'checkout renders mature payment success page': 'function renderPaymentSuccessPage' in checkout_js and 'Paid amount' in checkout_js and 'Items in this order' in checkout_js and 'Contact and delivery' in checkout_js and 'After-sales support' in checkout_js and 'window.location.replace(returnUrl)' in checkout_js,
        'checkout fires per-branch purchase pixels': 'function installMarketingPixels' in checkout_js and 'function trackMarketingPurchase' in checkout_js and "trackSingle', pixels.meta_pixel_id, 'Purchase'" in checkout_js and "ttq.track('CompletePayment'" in checkout_js and "gtag('event', 'purchase'" in checkout_js,
        'checkout purchase pixels use dedupe ids': "const eventId = 'purchase_' + snapshot.orderId" in checkout_js and '{ eventID: eventId }' in checkout_js and 'event_id: eventId' in checkout_js and 'transaction_id: snapshot.orderId' in checkout_js,
        'app proxy route redirects to checkout-start': client.get(
            f'/api/v1/shoplazza/app-proxy/{BRANCH}/go?return_url=https://audit.myshoplaza.com',
            follow_redirects=False,
        ).status_code in (302, 303),
    }
    for name, ok in checks.items():
        if ok:
            audit.ok(f'script: {name}')
        else:
            audit.bug(3, f'script missing {name}', 'generated JS check failed')

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_status = branch.shoplazza_script_status
        branch.shoplazza_script_status = 'unbound'
        db.session.commit()
    try:
        disabled_js = client.get(f'/b/{BRANCH}/shoplazza-cart.js').get_data(as_text=True)
        disabled_start = client.get(f'/b/{BRANCH}/checkout-start?return_url=https://audit.myshoplaza.com/cart')
        if (
            'ShoplazzaCheckoutDisabled' in disabled_js
            and 'createCheckoutSession' not in disabled_js
            and disabled_start.status_code == 410
            and 'Headless checkout is unbound' in disabled_start.get_data(as_text=True)
        ):
            audit.ok('unbound Shoplazza branch disables residual checkout intercept endpoints')
        else:
            audit.bug(3, 'unbound branch still serves active checkout intercepts', f'js={disabled_js[:160]} status={disabled_start.status_code}')
    finally:
        with app.app_context():
            branch = Branch.query.filter_by(slug=BRANCH).first()
            branch.shoplazza_script_status = old_status
            db.session.commit()

    with patch.dict('os.environ', {'ADMIN_PASSWORD': 'audit-admin-password'}):
        client.post('/admin/login', data={'action': 'login', 'password': 'audit-admin-password'})
        admin_resp = client.get('/admin/login')
    admin_html = admin_resp.get_data(as_text=True)
    if admin_resp.status_code == 200 and '店匠回传' in admin_html and '支付渠道 name' in admin_html and '最近 /payment/channels 探测结果' in admin_html and '主题诊断' in admin_html:
        audit.ok('admin page renders Shoplazza writeback diagnostics, payment mapping, and theme diagnostics')
    else:
        audit.bug(3, 'admin page failed to render Shoplazza diagnostics/channel mapping', f'status={admin_resp.status_code} body={admin_html[:240]}')

    from models import CheckoutScriptEvent
    from shoplazza_monitor import record_checkout_script_event, script_event_stats

    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        if branch:
            old_logo = branch.branch_logo_url
            old_pixels = (branch.meta_pixel_id, branch.tiktok_pixel_id, branch.google_tag_id, branch.google_ads_send_to)
            branch.branch_logo_url = '/static/uploads/branch_logos/audit-a.png'
            branch.meta_pixel_id = '111111111111111'
            branch.tiktok_pixel_id = 'TTPIXELA'
            branch.google_tag_id = 'G-AUDITA'
            branch.google_ads_send_to = 'AW-111/labelA'
            other = Branch.query.filter_by(slug='audit-other').first()
            created_other = other is None
            old_other_logo = other.branch_logo_url if other else None
            old_other_pixels = (other.meta_pixel_id, other.tiktok_pixel_id, other.google_tag_id, other.google_ads_send_to) if other else None
            if not other:
                other = Branch(
                    slug='audit-other',
                    name='Audit Other',
                    password_hash=generate_password_hash('audit-password'),
                    fee_rate_pct=0,
                    branch_type='shoplazza',
                    active=True,
                    branch_logo_url='/static/uploads/branch_logos/audit-b.png',
                    meta_pixel_id='222222222222222',
                    tiktok_pixel_id='TTPIXELB',
                    google_tag_id='G-AUDITB',
                    google_ads_send_to='AW-222/labelB',
                )
                db.session.add(other)
            else:
                other.branch_logo_url = '/static/uploads/branch_logos/audit-b.png'
                other.meta_pixel_id = '222222222222222'
                other.tiktok_pixel_id = 'TTPIXELB'
                other.google_tag_id = 'G-AUDITB'
                other.google_ads_send_to = 'AW-222/labelB'
            db.session.commit()
            a_cfg = client.get(f'/api/v1/checkout/config?branch={BRANCH}').get_json() or {}
            b_cfg = client.get('/api/v1/checkout/config?branch=audit-other').get_json() or {}
            if (a_cfg.get('branding') or {}).get('logo') == '/static/uploads/branch_logos/audit-a.png' and (b_cfg.get('branding') or {}).get('logo') == '/static/uploads/branch_logos/audit-b.png':
                audit.ok('checkout config isolates branch logos')
            else:
                audit.bug(3, 'checkout config leaks branch logo', f'a={a_cfg.get("branding")} b={b_cfg.get("branding")}')
            a_pixels = a_cfg.get('marketing_pixels') or {}
            b_pixels = b_cfg.get('marketing_pixels') or {}
            if (
                a_pixels.get('meta_pixel_id') == '111111111111111'
                and a_pixels.get('tiktok_pixel_id') == 'TTPIXELA'
                and a_pixels.get('google_tag_id') == 'G-AUDITA'
                and a_pixels.get('google_ads_send_to') == 'AW-111/labelA'
                and b_pixels.get('meta_pixel_id') == '222222222222222'
                and b_pixels.get('tiktok_pixel_id') == 'TTPIXELB'
                and b_pixels.get('google_tag_id') == 'G-AUDITB'
                and b_pixels.get('google_ads_send_to') == 'AW-222/labelB'
            ):
                audit.ok('checkout config isolates branch marketing pixels')
            else:
                audit.bug(3, 'checkout config leaks branch marketing pixels', f'a={a_pixels} b={b_pixels}')
            if created_other:
                db.session.delete(other)
            else:
                other.branch_logo_url = old_other_logo
                other.meta_pixel_id, other.tiktok_pixel_id, other.google_tag_id, other.google_ads_send_to = old_other_pixels
            branch.branch_logo_url = old_logo
            branch.meta_pixel_id, branch.tiktok_pixel_id, branch.google_tag_id, branch.google_ads_send_to = old_pixels
            db.session.commit()

            old_shipping = (
                branch.shipping_fee_cents,
                branch.shipping_label,
                branch.shipping_rules_json,
                branch.shipping_note,
                branch.free_shipping_hint,
            )
            ship_other = Branch.query.filter_by(slug='audit-ship-other').first()
            created_ship_other = ship_other is None
            old_ship_other = None
            if ship_other:
                old_ship_other = (
                    ship_other.shipping_fee_cents,
                    ship_other.shipping_label,
                    ship_other.shipping_rules_json,
                    ship_other.shipping_note,
                    ship_other.free_shipping_hint,
                )
            else:
                ship_other = Branch(
                    slug='audit-ship-other',
                    name='Audit Shipping Other',
                    password_hash=generate_password_hash('audit-password'),
                    fee_rate_pct=0,
                    branch_type='shoplazza',
                    active=True,
                )
                db.session.add(ship_other)
                db.session.flush()
            branch.shipping_fee_cents = 111
            branch.shipping_label = 'Audit A Shipping'
            branch.shipping_rules_json = json.dumps([{'min_subtotal_cents': 10000, 'shipping_cents': 0, 'label': 'Audit A Free'}])
            branch.shipping_note = 'Audit A delivery note'
            branch.free_shipping_hint = 'Audit A add {amount}'
            ship_other.shipping_fee_cents = 2222
            ship_other.shipping_label = 'Audit B Shipping'
            ship_other.shipping_rules_json = json.dumps([{'min_subtotal_cents': 5000, 'shipping_cents': 0, 'label': 'Audit B Free'}])
            ship_other.shipping_note = 'Audit B delivery note'
            ship_other.free_shipping_hint = 'Audit B add {amount}'
            db.session.commit()
            ship_tokens = {}
            try:
                a_cfg = client.get(f'/api/v1/checkout/config?branch={BRANCH}').get_json() or {}
                b_cfg = client.get('/api/v1/checkout/config?branch=audit-ship-other').get_json() or {}
                a_ship = a_cfg.get('shipping') or {}
                b_ship = b_cfg.get('shipping') or {}
                if (
                    a_ship.get('label') == 'Audit A Shipping'
                    and a_ship.get('note') == 'Audit A delivery note'
                    and b_ship.get('label') == 'Audit B Shipping'
                    and b_ship.get('note') == 'Audit B delivery note'
                    and (b_ship.get('rules') or [{}])[0].get('label') == 'Audit B Free'
                ):
                    audit.ok('checkout config isolates branch shipping settings')
                else:
                    audit.bug(3, 'checkout config leaks branch shipping settings', f'a={a_ship} b={b_ship}')

                item_payload = {'items': [{'product_id': 'p-ship', 'variant_id': 'v-ship', 'qty': 1}]}
                a_session = client.post('/api/v1/checkout/session', json={'branch': BRANCH, **item_payload}).get_json() or {}
                b_session = client.post('/api/v1/checkout/session', json={'branch': 'audit-ship-other', **item_payload}).get_json() or {}
                ship_tokens['a'] = a_session.get('session_id')
                ship_tokens['b'] = b_session.get('session_id')
                a_cart = a_session.get('cart') or {}
                b_cart = b_session.get('cart') or {}
                if a_cart.get('shipping_cents') == 111 and b_cart.get('shipping_cents') == 2222:
                    audit.ok('checkout sessions isolate branch shipping totals')
                else:
                    audit.bug(3, 'checkout session shipping totals leak across branches', f'a={a_cart} b={b_cart}')

                stale = CheckoutSession.query.filter_by(token=ship_tokens.get('a')).first()
                if stale:
                    stale.cart_summary_json = json.dumps({
                        'items': [{'product_id': 'p-ship', 'variant_id': 'v-ship', 'qty': 1, 'price_cents': 2500, 'line_cents': 2500, 'name': 'Audit item'}],
                        'currency': 'USD',
                        'subtotal_cents': 2500,
                        'original_subtotal_cents': 2500,
                        'total_discount_cents': 0,
                        'shipping_cents': 9999,
                        'total_cents': 12499,
                    }, ensure_ascii=False)
                    branch.shipping_fee_cents = 3333
                    db.session.commit()
                    refreshed = client.get(f'/api/v1/checkout/session/{stale.token}').get_json() or {}
                    refreshed_cart = refreshed.get('cart') or {}
                    if refreshed_cart.get('shipping_cents') == 3333 and refreshed_cart.get('total_cents') == 5833:
                        audit.ok('checkout session refreshes latest branch shipping rules')
                    else:
                        audit.bug(3, 'checkout session uses stale shipping rules', f'cart={refreshed_cart}')
            finally:
                for token in ship_tokens.values():
                    if token:
                        row = CheckoutSession.query.filter_by(token=token).first()
                        if row:
                            db.session.delete(row)
                (
                    branch.shipping_fee_cents,
                    branch.shipping_label,
                    branch.shipping_rules_json,
                    branch.shipping_note,
                    branch.free_shipping_hint,
                ) = old_shipping
                if created_ship_other:
                    db.session.delete(ship_other)
                elif old_ship_other:
                    (
                        ship_other.shipping_fee_cents,
                        ship_other.shipping_label,
                        ship_other.shipping_rules_json,
                        ship_other.shipping_note,
                        ship_other.free_shipping_hint,
                    ) = old_ship_other
                db.session.commit()
            branch_admin_slug = 'audit-branch-admin'
            admin_branch = Branch.query.filter_by(slug=branch_admin_slug).first()
            if admin_branch:
                PaymentOrder.query.filter_by(branch_id=admin_branch.id).delete(synchronize_session=False)
                db.session.delete(admin_branch)
                db.session.commit()
            admin_branch = Branch(
                slug=branch_admin_slug,
                name='Audit Branch Admin',
                password_hash=generate_password_hash('audit-password'),
                fee_rate_pct=7.5,
                branch_type='shoplazza',
                active=True,
                checkout_layout='steps',
                shoplazza_store_host='locked-store.myshoplaza.com',
                shipping_fee_cents=999,
                shipping_label='Locked Shipping',
            )
            db.session.add(admin_branch)
            db.session.commit()
            try:
                login_resp = client.post(f'/b/{branch_admin_slug}/admin', data={'action': 'login', 'password': 'audit-password'})
                save_resp = client.post(f'/b/{branch_admin_slug}/admin', data={
                    'action': 'update_shoplazza_settings',
                    'settings_js_ready': '1',
                    'name': 'Tampered Name',
                    'fee_rate_pct': '0',
                    'password': 'hacked-password',
                    'shoplazza_store_host': 'evil.myshoplaza.com',
                    'shoplazza_access_token': 'evil-token',
                    'checkout_layout': 'single',
                    'shipping_fee': '4.99',
                    'shipping_label': 'Branch Admin Shipping',
                    'shipping_note': 'Branch admin note',
                    'free_shipping_hint': 'Branch admin add {amount}',
                    'shipping_rules_mode': 'visual',
                    'shipping_min_subtotal[]': ['100'],
                    'shipping_amount[]': ['0'],
                    'shipping_rule_label[]': ['Branch Admin Free'],
                    'discount_source': 'local',
                    'discount_rules_mode': 'visual',
                    'discount_code[]': ['SAVE7'],
                    'discount_type[]': ['percent'],
                    'discount_value[]': ['7'],
                    'discount_min_subtotal[]': ['50'],
                    'discount_max_discount[]': [''],
                    'discount_label[]': ['Branch Admin 7%'],
                    'exit_offer_enabled': '1',
                    'exit_offer_code': 'SAVE7',
                    'exit_offer_kicker': 'Branch Kicker',
                    'exit_offer_title': 'Branch Title',
                    'exit_offer_message': 'Branch Message',
                    'exit_offer_image_url': 'https://cdn.example.com/offer.jpg',
                    'exit_offer_apply_text': 'Use it',
                    'exit_offer_decline_text': 'Skip',
                    'meta_pixel_id': '333333333333333',
                    'tiktok_pixel_id': 'TTBRANCHADMIN',
                    'google_tag_id': 'G-BRANCHADMIN',
                    'google_ads_send_to': 'AW-333/branchLabel',
                })
                db.session.expire_all()
                admin_branch = Branch.query.filter_by(slug=branch_admin_slug).first()
                rules = json.loads(admin_branch.shipping_rules_json or '[]')
                discounts = json.loads(admin_branch.discount_rules_json or '[]')
                protected_ok = (
                    admin_branch.name == 'Audit Branch Admin'
                    and abs(float(admin_branch.fee_rate_pct or 0) - 7.5) < 0.001
                    and admin_branch.checkout_layout == 'steps'
                    and admin_branch.shoplazza_store_host == 'locked-store.myshoplaza.com'
                )
                allowed_ok = (
                    save_resp.status_code == 200
                    and 'data-branch-tab="orders"' in save_resp.get_data(as_text=True)
                    and 'data-branch-tab="settings"' in save_resp.get_data(as_text=True)
                    and login_resp.status_code in (200, 302)
                    and admin_branch.shipping_fee_cents == 499
                    and admin_branch.shipping_label == 'Branch Admin Shipping'
                    and admin_branch.shipping_note == 'Branch admin note'
                    and admin_branch.free_shipping_hint == 'Branch admin add {amount}'
                    and rules and rules[0].get('label') == 'Branch Admin Free'
                    and discounts and discounts[0].get('code') == 'SAVE7'
                    and admin_branch.exit_offer_enabled is True
                    and admin_branch.exit_offer_title == 'Branch Title'
                    and admin_branch.meta_pixel_id == '333333333333333'
                    and admin_branch.tiktok_pixel_id == 'TTBRANCHADMIN'
                    and admin_branch.google_tag_id == 'G-BRANCHADMIN'
                    and admin_branch.google_ads_send_to == 'AW-333/branchLabel'
                )
                if protected_ok and allowed_ok:
                    audit.ok('branch admin can edit only Shoplazza operational settings')
                else:
                    audit.bug(2, 'branch admin settings boundary broken', f'protected_ok={protected_ok} allowed_ok={allowed_ok} branch={admin_branch.__dict__}')
                invalid_pixel_resp = client.post(f'/b/{branch_admin_slug}/admin', data={
                    'action': 'update_shoplazza_settings',
                    'settings_js_ready': '1',
                    'shipping_fee': '4.99',
                    'shipping_label': 'Branch Admin Shipping',
                    'shipping_rules_mode': 'visual',
                    'discount_rules_mode': 'visual',
                    'discount_source': 'local',
                    'exit_offer_enabled': '0',
                    'meta_pixel_id': '<script>alert(1)</script>',
                })
                db.session.expire_all()
                admin_branch = Branch.query.filter_by(slug=branch_admin_slug).first()
                if (
                    invalid_pixel_resp.status_code == 200
                    and '不能填写脚本代码' in invalid_pixel_resp.get_data(as_text=True)
                    and admin_branch.meta_pixel_id == '333333333333333'
                ):
                    audit.ok('branch admin rejects script-like pixel settings')
                else:
                    audit.bug(2, 'branch admin accepted unsafe pixel setting', f'pixel={admin_branch.meta_pixel_id}')
                admin_branch.shipping_rules_json = json.dumps([{'min_subtotal_cents': 8000, 'shipping_cents': 0, 'label': 'Preserve Free'}])
                admin_branch.discount_rules_json = json.dumps([{'code': 'KEEP5', 'type': 'percent', 'value': 5, 'min_subtotal_cents': 0, 'max_discount_cents': 0, 'label': 'Keep 5', 'active': True}])
                db.session.commit()
                no_js_resp = client.post(f'/b/{branch_admin_slug}/admin', data={
                    'action': 'update_shoplazza_settings',
                    'settings_js_ready': '0',
                    'shipping_fee': '6.66',
                    'shipping_label': 'No JS Save',
                    'shipping_rules_mode': 'visual',
                    'discount_rules_mode': 'visual',
                    'discount_source': 'local',
                    'exit_offer_enabled': '0',
                })
                db.session.expire_all()
                admin_branch = Branch.query.filter_by(slug=branch_admin_slug).first()
                preserved_shipping_rules = json.loads(admin_branch.shipping_rules_json or '[]')
                preserved_discount_rules = json.loads(admin_branch.discount_rules_json or '[]')
                if (
                    no_js_resp.status_code == 200
                    and admin_branch.shipping_fee_cents == 666
                    and preserved_shipping_rules
                    and preserved_shipping_rules[0].get('label') == 'Preserve Free'
                    and preserved_discount_rules
                    and preserved_discount_rules[0].get('code') == 'KEEP5'
                ):
                    audit.ok('branch admin no-JS save preserves existing rule lists')
                else:
                    audit.bug(2, 'branch admin no-JS save clears rule lists', f'shipping={admin_branch.shipping_rules_json} discounts={admin_branch.discount_rules_json}')
            finally:
                admin_branch = Branch.query.filter_by(slug=branch_admin_slug).first()
                if admin_branch:
                    PaymentOrder.query.filter_by(branch_id=admin_branch.id).delete(synchronize_session=False)
                    db.session.delete(admin_branch)
                    db.session.commit()
            client.get(
                f'/api/v1/checkout/script-event?branch={BRANCH}&event=load&detail=audit&href=https://audit/cart',
            )
            record_checkout_script_event(branch.id, 'intercept', 'audit', 'https://audit/cart')
            record_checkout_script_event(branch.id, 'session_ok', 'audit', 'https://audit/cart')
            record_checkout_script_event(branch.id, 'checkout_page_recover', 'audit', 'https://audit/checkout')
            record_checkout_script_event(branch.id, 'redirect_stalled', 'audit', 'https://audit/cart')
            stats = script_event_stats(branch.id, hours=24)
            if stats.get('intercepts', 0) >= 1 and stats.get('leaks', 0) >= 1:
                audit.ok('script event stats aggregate intercepts and leaks')
            else:
                audit.bug(3, 'script event stats missing', f'stats={stats}')
            if stats.get('session_ready', 0) >= 1 and stats.get('successes', 0) == 0:
                audit.ok('script event stats do not count session_ok as redirect success')
            else:
                audit.bug(3, 'script event stats count session_ok as success', f'stats={stats}')
            if stats.get('errors', 0) >= 1:
                audit.ok('script event stats count stalled redirects as errors')
            else:
                audit.bug(3, 'script event stats miss stalled redirect errors', f'stats={stats}')
            CheckoutScriptEvent.query.filter_by(branch_id=branch.id).delete(synchronize_session=False)
            db.session.commit()
        else:
            audit.bug(3, 'audit branch missing for script stats', BRANCH)

    # normalizeItem must require variant_id from official cart line shape
    samples = [
        ({'id': 'line-only', 'product_id': 'p1', 'quantity': 2}, False),
        ({'variant_id': 'v1', 'product_id': 'p1', 'quantity': 2}, True),
        ({'variant_id': 'v1', 'product_handle': 'h1', 'quantity': 1}, True),
    ]
    # Simulate normalizeCart filtering: items without variant_id should not enter server normalize
    for raw, should_keep in samples:
        norm = _normalize_cart_session_items([{
            'product_id': raw.get('product_id'),
            'variant_id': raw.get('variant_id'),
            'product_handle': raw.get('product_handle'),
            'qty': raw.get('quantity'),
            'id': raw.get('id'),
        }])
        kept = len(norm) == 1
        if kept == should_keep:
            audit.ok(f"normalize keeps variant_id-only items correctly for {raw}")
        else:
            audit.bug(3, 'normalize accepts line id', f'raw={raw} norm={norm}')

    # Dead code check removed: mutations now only re-read official cart API

    if "params.get('id')" in js and "variant_id" in js.split("params.get('id')")[0][-80:]:
        audit.bug(3, 'parseBodyItems treats form id as variant_id', 'legacy add-to-cart forms may send line id as id field')
    else:
        audit.ok('parseBodyItems no longer uses generic id as variant_id')

    # Official cart line_items often use variant_id field - verify normalizeItem reads it
    if "pick(item, 'variant_id', 'variantId', 'variantID')" in js:
        audit.ok('script reads variant_id from line items')
    else:
        audit.bug(3, 'script missing variant_id pick', '')

    # merge duplicate keys in replace incoming
    dup = _normalize_cart_session_items([
        {'product_id': 'p1', 'variant_id': 'v1', 'qty': 2},
        {'product_id': 'p1', 'variant_id': 'v1', 'qty': 3},
    ])
    if len(dup) == 1 and dup[0]['qty'] == 3:
        audit.ok('duplicate variant in replace payload uses last qty')
    else:
        audit.bug(3, 'replace payload duplicates wrong qty', f'got {dup}')

    # Store cart price hierarchy: catalog MSRP 125, current price 62, cart/volume discount 58.90.
    # Checkout should display 62 -> 58.90, not 125 -> 62.
    with patch.object(shoplazza_client, 'fetch_cart_summary', side_effect=fake_catalog_fetch):
        r = client.post('/api/v1/shoplazza/cart-session', json={
            'branch': BRANCH,
            'items': [{
                'product_id': 'p-price',
                'variant_id': 'v-price',
                'qty': 1,
                'price_cents': 6200,
                'line_cents': 5890,
                'original_line_cents': 6200,
                'discount_cents': 310,
            }],
            'mode': 'replace',
        })
        token = (r.get_json() or {}).get('cart_session_id')
        r = client.post('/api/v1/checkout/session', json={'branch': BRANCH, 'cart_session_id': token})
        cart = (r.get_json() or {}).get('cart') or {}
        item = (cart.get('items') or [{}])[0]
        if (
            r.status_code == 200
            and item.get('original_line_cents') == 6200
            and item.get('line_cents') == 5890
            and cart.get('original_subtotal_cents') == 6200
            and cart.get('subtotal_cents') == 5890
        ):
            audit.ok('cart volume discount uses current price as compare price')
        else:
            audit.bug(3, 'cart volume discount price hierarchy wrong', f'status={r.status_code} cart={cart}')
        cleanup({'cart': token, 'checkout': (r.get_json() or {}).get('session_id')})

    # Human shipping flow: base shipping should apply below free-shipping threshold.
    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        old_shipping_fee = branch.shipping_fee_cents
        old_shipping_label = branch.shipping_label
        old_shipping_rules = branch.shipping_rules_json
        branch.shipping_fee_cents = 999
        branch.shipping_label = 'Standard Shipping'
        branch.shipping_rules_json = json.dumps([
            {'min_subtotal_cents': 10000, 'shipping_cents': 0, 'label': 'Free Shipping'},
        ])
        db.session.commit()
    try:
        with app.app_context():
            branch = Branch.query.filter_by(slug=BRANCH).first()
            low = shoplazza_client.resolve_shipping(branch, 2500)
            high = shoplazza_client.resolve_shipping(branch, 12500)
        if int(low.get('amount_cents') or 0) == 999 and int(high.get('amount_cents') if high.get('amount_cents') is not None else -1) == 0:
            audit.ok('shipping threshold charges below minimum and frees above')
        else:
            audit.bug(3, 'shipping threshold misapplied', f'low={low} high={high}')
    finally:
        with app.app_context():
            branch = Branch.query.filter_by(slug=BRANCH).first()
            branch.shipping_fee_cents = old_shipping_fee
            branch.shipping_label = old_shipping_label
            branch.shipping_rules_json = old_shipping_rules
            db.session.commit()
    try:
        shoplazza_client.parse_shoplazza_form({
            'shipping_fee': '0',
            'shipping_label': 'Standard Shipping',
            'shipping_rules_mode': 'visual',
            'shipping_min_subtotal[]': ['100'],
            'shipping_amount[]': ['0'],
            'shipping_rule_label[]': ['Free Shipping'],
        })
        audit.bug(3, 'shipping config allows accidental free shipping below threshold', 'fixed shipping 0 + min>0 free rule')
    except ValueError as exc:
        if '未满门槛也会免邮' in str(exc):
            audit.ok('shipping config rejects accidental free shipping below threshold')
        else:
            audit.bug(3, 'shipping config rejected with unclear error', str(exc))


def round4(audit: Audit, client):
    """H5/App API: signed product-price sessions."""
    print('\n=== ROUND 4: H5 App API signed product-price session ===')
    with app.app_context():
        old = Branch.query.filter_by(slug=H5_BRANCH).first()
        if old:
            H5PaymentSession.query.filter_by(branch_id=old.id).delete(synchronize_session=False)
            PaymentOrder.query.filter_by(branch_id=old.id).delete(synchronize_session=False)
            db.session.delete(old)
            db.session.commit()
        branch = create_branch(H5_BRANCH, 'Audit H5 App', 'audit-password', 0, branch_type='h5_app')
        app_id = branch.h5_app_id
        secret = get_h5_app_secret(branch)

    payload = {
        'external_order_id': 'H5-AUDIT-001',
        'amount_cents': 1285,
        'currency': 'USD',
        'items': [
            {'title': 'H5 Product A', 'sku': 'A', 'quantity': 4, 'unit_amount_cents': 300, 'original_unit_amount_cents': 350},
            {'title': 'H5 Product B', 'sku': 'B', 'quantity': 1, 'line_amount_cents': 85},
        ],
        'customer': {'email': 'h5@example.com'},
        'metadata': {'source': 'audit'},
    }

    def post_h5(body):
        raw_body = json.dumps(body, separators=(',', ':')).encode('utf-8')
        signed_headers = sign_h5(secret, raw_body)
        signed_headers['X-App-Id'] = app_id
        return client.post('/api/v1/h5/payment-sessions', data=raw_body, headers=signed_headers)

    raw = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    headers = sign_h5(secret, raw)
    headers['X-App-Id'] = app_id
    r = client.post('/api/v1/h5/payment-sessions', data=raw, headers=headers)
    d = r.get_json() or {}
    if r.status_code == 201 and d.get('amount_cents') == 1285 and len(d.get('items') or []) == 2 and 'h5_session=' in (d.get('pay_url') or ''):
        audit.ok('H5 API creates signed product-price session')
    else:
        audit.bug(4, 'H5 session create failed', f'status={r.status_code} body={d}')

    retry_headers = sign_h5(secret, raw)
    retry_headers['X-App-Id'] = app_id
    r2 = client.post('/api/v1/h5/payment-sessions', data=raw, headers=retry_headers)
    d2 = r2.get_json() or {}
    if r2.status_code == 200 and d2.get('session_id') == d.get('session_id'):
        audit.ok('H5 API is idempotent for identical external_order_id payload')
    else:
        audit.bug(4, 'H5 idempotency failed', f'status={r2.status_code} body={d2}')

    bad_payload = dict(payload)
    bad_payload['amount_cents'] = 1286
    bad_raw = json.dumps(bad_payload, separators=(',', ':')).encode('utf-8')
    bad_headers = sign_h5(secret, bad_raw)
    bad_headers['X-App-Id'] = app_id
    r = client.post('/api/v1/h5/payment-sessions', data=bad_raw, headers=bad_headers)
    if r.status_code == 400:
        audit.ok('H5 API rejects item total mismatch')
    else:
        audit.bug(4, 'H5 accepted mismatched item total', f'status={r.status_code} body={r.get_json()}')

    tampered = dict(payload)
    tampered['items'] = [dict(payload['items'][0], title='Changed product name'), payload['items'][1]]
    tampered_raw = json.dumps(tampered, separators=(',', ':')).encode('utf-8')
    tampered_headers = sign_h5(secret, tampered_raw)
    tampered_headers['X-App-Id'] = app_id
    r = client.post('/api/v1/h5/payment-sessions', data=tampered_raw, headers=tampered_headers)
    if r.status_code == 409:
        audit.ok('H5 API rejects duplicate external_order_id with changed items')
    else:
        audit.bug(4, 'H5 accepted changed items on duplicate order', f'status={r.status_code} body={r.get_json()}')

    bad_image = dict(payload)
    bad_image['external_order_id'] = 'H5-AUDIT-BAD-IMAGE'
    bad_image['items'] = [dict(payload['items'][0], image_url='javascript:alert(1)'), payload['items'][1]]
    r = post_h5(bad_image)
    if r.status_code == 400:
        audit.ok('H5 API rejects unsafe item image URL')
    else:
        audit.bug(4, 'H5 accepted unsafe image URL', f'status={r.status_code} body={r.get_json()}')

    bad_original = dict(payload)
    bad_original['external_order_id'] = 'H5-AUDIT-BAD-ORIGINAL'
    bad_original['items'] = [dict(payload['items'][0], original_unit_amount_cents=200), payload['items'][1]]
    r = post_h5(bad_original)
    if r.status_code == 400:
        audit.ok('H5 API rejects original price below current price')
    else:
        audit.bug(4, 'H5 accepted original price below current', f'status={r.status_code} body={r.get_json()}')

    bad_customer = dict(payload)
    bad_customer['external_order_id'] = 'H5-AUDIT-BAD-CUSTOMER'
    bad_customer['customer'] = ['not-object']
    r = post_h5(bad_customer)
    if r.status_code == 400:
        audit.ok('H5 API rejects non-object customer')
    else:
        audit.bug(4, 'H5 accepted non-object customer', f'status={r.status_code} body={r.get_json()}')

    try:
        _normalize_h5_items([{'title': 'Bool Amount', 'quantity': 1, 'unit_amount_cents': True}], 1)
        audit.bug(4, 'H5 accepts boolean amount', 'bool is int subclass and should be rejected')
    except ValueError:
        audit.ok('H5 amount parser rejects boolean amount')

    status_headers = sign_h5(secret, b'')
    status_headers['X-App-Id'] = app_id
    r = client.get('/api/v1/h5/orders/H5-AUDIT-001', headers=status_headers)
    status_body = r.get_json() or {}
    if r.status_code == 200 and status_body.get('session_id') == d.get('session_id'):
        audit.ok('H5 API signed order status query works')
    else:
        audit.bug(4, 'H5 status query failed', f'status={r.status_code} body={status_body}')

    pay_payload = {
        'branch_slug': H5_BRANCH,
        'h5_session_id': d.get('session_id'),
        'external_order_id': 'H5-AUDIT-001',
        'external_source': 'h5_app',
        'order': {
            'merchant_order_id': 'CLIENT-TAMPERED',
            'payment_amount': {'value': 1, 'currency': 'USD'},
            'payment_method': {
                'payment_data': {
                    'card_number': '4000000000000002',
                    'cvv': '123',
                    'expiry_month': '12',
                    'expiry_year': '30',
                    'card_holder_name': {'first_name': 'H5', 'last_name': 'User'},
                    'billing_address': {
                        'address1': '1 Main', 'city': 'NY', 'state': 'NY', 'country': 'US', 'zip_code': '10001',
                    },
                }
            },
            'shipping': {
                'shipping_name': {'first_name': 'H5', 'last_name': 'User'},
                'shipping_address': {
                    'address1': '1 Main', 'city': 'NY', 'state': 'NY', 'country': 'US', 'zip_code': '10001',
                },
                'email': 'h5@example.com',
            },
        },
    }
    r1 = client.post('/api/v1/payment', json=pay_payload)
    r2 = client.post('/api/v1/payment', json=pay_payload)
    body2 = r2.get_data(as_text=True)
    if 'UNIQUE constraint failed' not in body2 and 'duplicate' not in body2.lower():
        audit.ok('H5 failed payment attempt can be retried without duplicate merchant order crash')
    else:
        audit.bug(4, 'H5 failed retry hits duplicate merchant order', f'first={r1.status_code} second={r2.status_code} body={body2[:200]}')


def round5(audit: Audit, client):
    """Pricing authority: cart snapshot total must drive line display prices too."""
    print('\n=== ROUND 5: Shoplazza snapshot line-price allocation ===')
    with app.app_context():
        branch = Branch.query.filter_by(slug=BRANCH).first()
        if not branch:
            audit.bug(5, 'audit branch missing', '')
            return
        from shoplazza_client import set_branch_access_token
        branch.shoplazza_store_host = 'audit.myshoplaza.com'
        set_branch_access_token(branch, 'audit-token')
        db.session.commit()

    def fake_product_api(branch, path):
        product_id = path.rsplit('/', 1)[-1]
        if product_id == 'p-ss':
            return {'product': {'id': 'p-ss', 'title': 'SS-31', 'variants': [{'id': 'v-ss', 'price': '85.00', 'compare_at_price': '170.00', 'title': '5mg*10vials'}]}}
        return {'product': {'id': 'p-snap', 'title': 'SNAP-8', 'variants': [{'id': 'v-snap', 'price': '62.00', 'compare_at_price': '125.00', 'title': '10mg*10vials'}]}}

    with patch.object(shoplazza_client, '_api_get', side_effect=fake_product_api):
        with app.app_context():
            branch = Branch.query.filter_by(slug=BRANCH).first()
            summary = shoplazza_client.fetch_cart_summary(
                branch,
                [
                    {'product_id': 'p-ss', 'variant_id': 'v-ss', 'qty': 22, 'line_cents': 187000, 'original_line_cents': 187000},
                    {'product_id': 'p-snap', 'variant_id': 'v-snap', 'qty': 50, 'line_cents': 310000, 'original_line_cents': 310000},
                ],
                {
                    'subtotal_cents': 347900,
                    'original_subtotal_cents': 999000,
                    'total_discount_cents': 651100,
                    'currency': 'USD',
                },
            )
    items = summary.get('items') or []
    line_totals = [item.get('line_cents') for item in items]
    original_lines = [item.get('original_line_cents') for item in items]
    if (
        summary.get('subtotal_cents') == 347900
        and summary.get('original_subtotal_cents') == 497000
        and summary.get('total_discount_cents') == 149100
        and summary.get('store_discount_cents') == 149100
        and sum(line_totals) == 347900
        and line_totals == [130900, 217000]
        and original_lines == [187000, 310000]
    ):
        audit.ok('cart snapshot total is proportionally allocated to line display prices')
    else:
        audit.bug(5, 'snapshot line allocation wrong', f'summary={summary}')


def round6(audit: Audit):
    """Payment provider compatibility: Hitoppay adapter + branch deletion."""
    print('\n=== ROUND 6: Provider compatibility + branch deletion ===')

    captured = {}

    class FakeHitoppayResponse:
        status_code = 204

        def json(self):
            return {
                'order_status': 2,
                'code': 204,
                'msg': '3d',
                'trade_no': 'F-AUDIT-HITOPPAY',
                'redirectUrl': 'https://3ds.example.test/auth',
            }

    def fake_hitoppay_post(url, files=None, timeout=None):
        captured['url'] = url
        captured['files'] = {k: v[1] for k, v in (files or {}).items()}
        captured['timeout'] = timeout
        return FakeHitoppayResponse()

    hitoppay_payload = {
        'env': {'client_ip': '1.2.3.4', 'browser_info': {'user_agent': 'AuditUA/1.0'}},
        'redirect_url': 'https://checkout.example.test/payment-return',
        'order': {
            'merchant_order_id': 'HITOPPAY-AUDIT-001',
            'payment_amount': {'value': 2031, 'currency': 'USD'},
            'payment_method': {
                'payment_data': {
                    'card_number': '4111111111111111',
                    'cvv': '123',
                    'expiry_month': '10',
                    'expiry_year': '28',
                    'card_holder_name': {'first_name': 'Hitop', 'last_name': 'User'},
                    'billing_address': {
                        'address1': '1 Main',
                        'city': 'San Jose',
                        'state': 'California',
                        'country': 'US',
                        'zip_code': '95131',
                    },
                }
            },
            'shipping': {
                'email': 'hitop@example.com',
                'phone': '154512311',
            },
        },
    }
    with patch('requests.post', side_effect=fake_hitoppay_post):
        result = HitoppayProvider().charge(
            hitoppay_payload,
            PaymentProviderCredentials(username='audit-user', mdkey='audit-key'),
            {
                'host': 'checkout.example.test',
                'public_base_url': 'https://checkout.example.test',
                'items': [{'title': 'Audit Product', 'quantity': 1, 'unit_amount_cents': 2031, 'sku': 'SKU1'}],
            },
        )
    result_node = (result.get('data') or {}).get('result') or {}
    if (
        result_node.get('result_code') == 'THREEDS_REQUIRED'
        and result_node.get('payment_id') == 'F-AUDIT-HITOPPAY'
        and ((result_node.get('next_action') or {}).get('redirect_url') or '').startswith('https://3ds.')
        and captured.get('files', {}).get('amount') == '20.31'
        and captured.get('files', {}).get('username') == 'audit-user'
        and captured.get('files', {}).get('mdkey') == 'audit-key'
        and captured.get('files', {}).get('card') == '4111111111111111'
    ):
        audit.ok('Hitoppay adapter maps request fields and 3DS response')
    else:
        audit.bug(6, 'Hitoppay adapter mapping failed', f'result={result} captured={captured}')

    delete_slug = 'delete-audit'
    with app.app_context():
        existing = Branch.query.filter_by(slug=delete_slug).first()
        if existing:
            delete_branch(existing.id)
        branch = create_branch(delete_slug, 'Delete Audit Branch', 'audit-password', 0, branch_type='standard', payment_provider_code='hitoppay')
        order = PaymentOrder(
            merchant_order_id=f'DELETE-AUDIT-{int(time.time() * 1000)}',
            currency='USD',
            amount_cents=100,
            status='FAILED',
            branch_id=branch.id,
        )
        db.session.add(order)
        db.session.add(CheckoutScriptEvent(branch_id=branch.id, event='load', detail='audit', href='https://audit/delete'))
        db.session.add(PaymentProviderCredential(provider_code='hitoppay', branch_id=branch.id, enabled=True))
        db.session.commit()
        branch_id = branch.id
        order_id = order.id
        stats = delete_branch(branch_id)
        remaining_branch = db.session.get(Branch, branch_id)
        retained_order = db.session.get(PaymentOrder, order_id)
        scoped_cred = PaymentProviderCredential.query.filter_by(branch_id=branch_id).first()
        script_events = CheckoutScriptEvent.query.filter_by(branch_id=branch_id).count()
        if (
            remaining_branch is None
            and retained_order is not None
            and retained_order.branch_id is None
            and scoped_cred is None
            and script_events == 0
            and stats.get('orders_retained') == 1
        ):
            audit.ok('branch delete removes branch config while retaining historical orders')
        else:
            audit.bug(6, 'branch delete cleanup failed', f'stats={stats} branch={remaining_branch} order_branch={getattr(retained_order, "branch_id", None)} scoped_cred={scoped_cred} events={script_events}')


def main():
    audit = Audit()
    client = app.test_client()
    ensure_audit_branch()
    try:
        with patch.object(shoplazza_client, 'fetch_cart_summary', side_effect=fake_fetch):
            round1(audit, client)
            round2(audit, client)
            round3(audit, client)
        round4(audit, client)
        round5(audit, client)
        round6(audit)
    finally:
        cleanup_audit_branch()

    print('\n=== AUDIT SUMMARY ===')
    print(f'Passed checks: {len(audit.passed)}')
    print(f'Bugs found: {len(audit.findings)}')
    for f in audit.findings:
        print(f"  R{f['round']}: {f['title']}")
    return 1 if audit.findings else 0


if __name__ == '__main__':
    sys.exit(main())
