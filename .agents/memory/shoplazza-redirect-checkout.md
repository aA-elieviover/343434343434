---
name: Shoplazza redirect checkout (method ②)
description: Why the 店匠→our-cashier redirect flow trusts the URL amount, and what the real fix is.
---

# 店匠 (Shoplazza) redirect cashier — amount integrity tradeoff

Method ② = store places a manual-payment order on 店匠, the thank-you page custom
code redirects the buyer to `/b/<slug>/?amount=&currency=&order=&return_url=`,
buyer pays on our branch cashier, backend charges via diandianpay + branch fee,
and stores `external_order_id` for reconciliation.

**Rule:** the `amount`/`currency` in that URL are client-controlled and NOT
authoritative. Do not treat a paid amount as trustworthy for fulfilment on its own.

**Why:** 店匠's checkout is closed and their private-app permission list has no
"payment" scope — only data scopes (orders/products/customers/custom-code).
So there is no server-to-server card path and no way to sign the params from
店匠's side (custom code is browser JS, can't hold a secret). A buyer can tamper
the URL amount before submitting (or call the API directly).

**Interim control (v1):** branch admin shows both 店铺订单号 (`external_order_id`)
and the paid base amount, so the merchant manually verifies paid amount == 店匠
order total before shipping.

**Real fix (needs 店匠 API token):** on payment, backend fetches the real order
total from 店匠's order-read API by `external_order_id` and uses THAT as the
authoritative charge amount, ignoring the URL value. Blocked on the merchant
providing a 店匠 private-app access token.

**Also pending:** auto write-back of paid status to the 店匠 order (needs same
token + order-update API). Currently order number is stored for manual reconcile only.

`external_order_id` is stored raw (allowlist `^[A-Za-z0-9._-]{1,128}$`), escaped
only at render time (Jinja autoescape), so reconciliation IDs aren't mangled.

## 店匠 Open API — verified capabilities (probed against a real store)

API base `https://<store>.myshoplaza.com/openapi/2022-01`, auth header
`Access-Token: <token>` (NOT `Authorization: Bearer`). Version `2022-01` works.

**Exists:** `/shop`, `/products`(+`/count`), `/orders`(+`/count`), `/price_rules`,
`/discount_codes`.

**Does NOT exist (404 on every version 2020-07 … 2024-07):** `/draft_orders`,
`/shipping_zones`, `/checkouts`, `/carts`, `/countries`, `/transactions` (top-level).

**Write/order endpoints that DO exist (probed):**
- `POST /orders` — creates an order, but **422 lists `StrTaxTotal`, `Discount`,
  `CurrencyCode`, `ShippingAddress`, `LineItems`, `ShippingLine` as REQUIRED
  inputs**. i.e. 店匠 does NOT compute tax/shipping — the caller must supply them.
  Hard proof there is no server-side pricing engine over the API.
- `PUT /orders/{id}` — exists (fake id → "Unable to find resource", a 404-resource
  not a 404-route).
- `POST /orders/{id}/transactions` — exists (422 needs `order_id`/`payment_channel`/
  `kind`). This is the mechanism to mark an existing 店匠 order paid.

Adding more app scopes does NOT make the 404 endpoints appear — 404 = route absent,
not permission denied (permission denial would be 401/403).

## VERIFIED exact `POST /orders` schema (from official OpenAPI spec)

Authoritative spec: single file `spz-open-api.json` in `github.com/Shoplazza/shoplazza-openapi`
(raw: `raw.githubusercontent.com/Shoplazza/shoplazza-openapi/main/spz-open-api.json`,
~1.5MB). Parse it for any field question instead of guessing 422s.

Body is **flat (NOT wrapped in `{"order": ...}`)**. Required top-level fields:
`tax_total`(str), `discount`(str), `currency_code`(str), `shipping_address`(obj),
`line_items`(array), `shipping_line`(obj).
- `line_items[]` requires ONLY `variant_id`, `product_id`, `quantity`. **There is NO
  `price` field — 店匠 prices each line from the variant itself.** This is automatic
  anti-tamper: the buyer/client cannot set line prices; we only read variant price for display.
- `shipping_line` requires `name` + `shipping_price` (free-form string price → our fixed shipping fits).
- `shipping_address` requires `last_name,email,country,country_code,province,province_code,city,address`.
- `payment_line` is optional (string e.g. "COD"); the rich object form with
  `transaction_no`/`merchant_id` is the RESPONSE shape, not the request.
- Mark paid: `POST /orders/{id}/payment/success` (body: optional billing_address) —
  cleaner than the transactions endpoint.

Product create needs `has_only_default_variant:true` + an `image`/`images` src, else 422.
Products: `/products/{product_id}` supports get/put/delete BUT DELETE returns 400 even
after unpublish (couldn't delete via API; unpublish via PUT `published:false` to hide).

## REAL BLOCKER (May 29 2026): "ChannelList not exist" on order create

Every `POST /orders` (even minimal, even with `payment_line:"COD"`) returns
422 `{"errors":["Build order information error;ChannelList  not exist"]}` on a
brand-new store. Root cause (confirmed via 店匠 docs/community): the store has **no
payment channel installed/active** (Settings → Payments empty). 店匠 refuses to build
ANY order until ≥1 payment method exists in the store. `/payments_apps` is 403 for a
normal private-app token (partner-only).
**Resolution requires the store owner** to enable a payment method in 店匠 admin
(a manual/offline/bank-transfer/COD method is enough) — only then can API orders be
created and marked paid. The headless push-paid-order plan is otherwise correct: with
fixed shipping + no tax + no discount we DON'T need 店匠 to compute anything, and
variant-priced line_items give anti-tamper for free.

**Consequence — the "headless checkout" idea is dead:** there is no Draft Order
API and no endpoint that calculates shipping/tax for an address. So you cannot
make 店匠's engine compute shipping/tax/discounts from your own checkout page;
you'd have to reimplement all of it (fragile, drifts from 店匠's rules). Don't
re-propose headless checkout for a full e-commerce store on this API.

**Two viable paths only:** (A) become a 店匠 Payment Partner (separate approval,
not the regular private-app token) → card on 店匠's native checkout, 店匠 computes
everything; (B) let 店匠's own checkout build the order, then redirect to our
cashier; use the token to read the real order total (anti-tamper) and create/mark
the order paid via `/orders`. B ships today with a normal private-app token.
