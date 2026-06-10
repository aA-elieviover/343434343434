---
name: H5 direct-charge & 3DS notify coupling
description: How H5/App server-to-server charging reuses the page-flow engine and where the 3DS async gap lives.
---

# H5/App charging modes
There are TWO ways an H5/App branch can charge a card, both ending in the SAME engine `_run_payment(data)`:
- Hosted page: create session -> pay_url -> customer types card -> POST /api/v1/payment.
- Direct (server-to-server): POST /api/v1/h5/charge (HMAC signed, same auth as create-session) sends card data inline; it builds an internal payment dict and calls `_run_payment` directly.

**Why:** keep one charge/record/3DS/notify code path; the direct endpoint is just a different front door that constructs the same request shape.

# 3DS completion is async — session paid + partner notify must run on reconcile too
Immediate gateway SUCCEEDED marks the H5 session paid and fires the signed partner notify. But when the gateway returns PENDING/3DS, success only arrives LATER via `reconcile_payment_callback` (browser return or webhook). That reconcile path must ALSO mark the H5 session paid and fire notify, or the session stays `open` and the partner is never told.

**How to apply:** both the immediate-success block in `_run_payment` and the SUCCEEDED branch of `reconcile_payment_callback` call the shared helper `_mark_h5_paid_and_notify(order_record, branch=None)`, which is idempotent (no-op if session already `paid`) so notify fires exactly once. Any new payment-completion path (new webhook, manual admin mark-paid) must call this helper too.

# Idempotency / double-charge guard
`_run_payment` H5 branch re-fetches the session `.with_for_update()` (row lock, effective on Neon Postgres) before checking/assigning `payment_order_id`, so concurrent same-session charges serialize. The session has a unique (branch_id, external_order_id). Endpoint-level pre-checks are best-effort; the FOR UPDATE inside `_run_payment` is the authoritative guard.

# Notify is a durable outbox — enqueue inside the locked tx, DELIVER after commit
`_mark_h5_paid_and_notify` runs while the payment row lock is held, so it must ONLY enqueue (persist a pending H5Notification row); it must NOT make the outbound HTTP call there. Actual delivery is triggered by `_dispatch_notifications_safe(...)` placed AFTER each `db.session.commit()` (immediate-success path in `_run_payment`, SUCCEEDED branch of `reconcile_payment_callback`), plus opportunistic calls on the GET poll endpoints and the maintenance endpoint as backstops.
**Why:** (1) holding a payment row lock across an 8s external POST causes long locks / connection starvation under multi-worker gunicorn; (2) "persist-then-deliver" means a crash mid-send never loses the notification — the pending row survives and retries. Keep inline/poll dispatch `limit` small (2) so a slow partner endpoint can't add 8s×N to a user-facing response.

# Enqueue dedupe must use SAVEPOINT, never bare rollback
`_enqueue_h5_notification` wraps its insert in `with db.session.begin_nested():` and catches IntegrityError (unique h5_session_id). A bare `db.session.rollback()` here would wipe the outer transaction's already-staged paid/SUCCEEDED mutations during a concurrent-enqueue race. The savepoint rolls back only the failed insert.

# SSRF guard on partner notify_url
`_notify_url_blocked(url)` resolves the host and blocks private/loopback/link-local/reserved/multicast/unspecified IPs (checked at delivery time in `_attempt_notification`, permanent `failed`). It returns False on resolution errors (treat as retryable, avoid false-positives). Env `H5_NOTIFY_ALLOW_PRIVATE=true` disables it — required for local tests whose catcher is on 127.0.0.1.

# Rate limit + replay
`_enforce_h5_rate_and_replay` (end of `_verify_h5_api_request`) → 429 over `_H5_RATE_LIMIT_PER_MIN` (env `H5_API_RATE_LIMIT_PER_MIN`, default 120/min/app_id, 60s window), 409 on nonce replay (unique H5ApiNonce app_id+nonce, 5min window). Fail-open on infra errors. New DB tables (H5Notification, H5ApiNonce) auto-create via db.create_all() — no manual migration.

# Test recipe (worked)
Copy a script to project root as `_test_h5_api.py`, run `PYTHONPATH=. .pythonlibs/bin/python`, use a loopback HTTP catcher for notify with `H5_NOTIFY_ALLOW_PRIVATE=true` + `ZF_ENABLE_TEST_SUCCESS_CARD=true`/`ZF_TEST_SUCCESS_CARD=4000000000000002` (simulates SUCCEEDED without hitting the gateway). Purge temp data by slug LIKE 'zz-test-%' in FK order: H5Notification → H5PaymentSession → PaymentOrder → H5ApiNonce → Branch. Delete the script after.
