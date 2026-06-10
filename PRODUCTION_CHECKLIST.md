# Production Checklist

This checkout service must run with production infrastructure before handling large traffic.

## Temporary Deployment

The existing `.replit` autoscale deployment is suitable for short-lived preview/testing traffic.

```bash
python production_check.py --profile temporary
gunicorn --bind=0.0.0.0:5000 --reuse-port --workers=2 app:app
```

Temporary deployment can tolerate warnings, but it is not the target for hundreds or thousands of concurrent buyers. Move to the production profile before real traffic.

## Required

- Use PostgreSQL or MySQL. Do not use SQLite for real traffic or multi-worker deployment.
- Set `DATABASE_URL`, `ADMIN_PASSWORD`, `SECRET_KEY`, and `MAINTENANCE_TOKEN`.
- Run behind a real WSGI server with multiple workers, such as Gunicorn on Linux.
- Put Nginx, Cloudflare, or another load balancer/CDN in front of the app.
- Enable HTTPS only for public traffic.
- Run `python maintenance_cleanup.py` every 5-15 minutes from cron or a scheduler.
- Monitor `/healthz` for process liveness and `/readyz` for database readiness.
- Configure the payment gateway server callback/webhook URL to `https://your-domain/api/v1/payment/webhook`.
- If the gateway supports callback secrets, set `DIANDIANPAY_WEBHOOK_TOKEN` and send it as `X-Webhook-Token` or `?token=...`.

## Linux Example

```bash
export DATABASE_URL='postgresql://user:password@host:5432/dbname'
export ADMIN_PASSWORD='replace-me'
export SECRET_KEY='replace-me'
export MAINTENANCE_TOKEN='replace-me'

python production_check.py --profile production --run-cleanup
gunicorn app:app --bind 0.0.0.0:5000 --workers 4 --threads 4 --timeout 60 --access-logfile -
```

## Windows Local Smoke Test

```powershell
python production_check.py --profile temporary
python maintenance_cleanup.py
python load_test_checkout.py --base-url http://localhost:5000 --branch-slug your-branch --users 100 --workers 20
```

## Full Checkout Load Test

Only run this with a real Shoplazza product variant and a test store.

```powershell
python load_test_checkout.py --base-url http://localhost:5000 --branch-slug your-branch --users 100 --workers 20 --include-checkout --variant-id real_variant_id --product-id real_product_id --product-handle real-product-handle
```

## Scaling Rules

- Start with 4 workers x 4 threads per app instance, then tune by CPU, DB latency, and Shoplazza API latency.
- Add more app instances behind a load balancer when CPU is consistently high or p95 latency grows.
- Watch PostgreSQL connection limits before increasing workers.
- Cache static files through CDN. Do not serve all static traffic from the Flask process at scale.
- Keep Shoplazza API calls on the server path only where price/order correctness requires it.

## Release Gate

Before each production release:

```powershell
python -m compileall app.py models.py branches.py shoplazza_client.py production_check.py maintenance_cleanup.py load_test_checkout.py
python production_check.py --profile production
```

Then run the existing customer audit scripts against a staging database and a test Shoplazza branch.
