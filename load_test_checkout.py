"""Lightweight checkout load test.

This script intentionally avoids real payment submission. It exercises the
cart-session and checkout-session path that must stay stable under concurrency.
"""
from __future__ import annotations

import argparse
import json
import statistics
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

import requests


@dataclass
class Result:
    ok: bool
    status_code: int
    elapsed_ms: float
    error: str = ""


def post_json(session: requests.Session, url: str, payload: dict, timeout: float) -> Result:
    start = time.perf_counter()
    try:
        response = session.post(url, json=payload, timeout=timeout)
        elapsed_ms = (time.perf_counter() - start) * 1000
        return Result(response.ok, response.status_code, elapsed_ms, "" if response.ok else response.text[:200])
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000
        return Result(False, 0, elapsed_ms, type(exc).__name__)


def run_customer(
    base_url: str,
    branch_slug: str,
    worker_id: int,
    timeout: float,
    variant_id: str,
    product_id: str,
    product_handle: str,
    include_checkout: bool,
) -> list[Result]:
    token = f"lt-{worker_id}-{uuid.uuid4().hex}"
    item = {
        "variant_id": variant_id,
        "product_id": product_id,
        "product_handle": product_handle,
        "qty": 1,
    }
    session = requests.Session()
    sync_payload = {
        "branch_slug": branch_slug,
        "cart_token": token,
        "items": [item],
        "mode": "replace",
        "source": "load_test",
    }
    checkout_payload = {
        "branch_slug": branch_slug,
        "cart_token": token,
        "items": [item],
        "source": "load_test",
    }
    return [
        post_json(session, f"{base_url}/api/v1/shoplazza/cart-session", sync_payload, timeout),
        *(
            [post_json(session, f"{base_url}/api/v1/checkout/session", checkout_payload, timeout)]
            if include_checkout
            else []
        ),
    ]


def percentile(values: list[float], pct: int) -> float:
    if not values:
        return 0
    ordered = sorted(values)
    index = min(len(ordered) - 1, round((pct / 100) * (len(ordered) - 1)))
    return ordered[index]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://localhost:5000")
    parser.add_argument("--branch-slug", required=True)
    parser.add_argument("--users", type=int, default=100)
    parser.add_argument("--workers", type=int, default=20)
    parser.add_argument("--timeout", type=float, default=10)
    parser.add_argument("--variant-id", default="load-test-variant")
    parser.add_argument("--product-id", default="load-test-product")
    parser.add_argument("--product-handle", default="load-test-product")
    parser.add_argument("--include-checkout", action="store_true", help="Also create checkout sessions; requires real Shoplazza product data.")
    args = parser.parse_args()

    started = time.perf_counter()
    results: list[Result] = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [
            pool.submit(
                run_customer,
                args.base_url.rstrip("/"),
                args.branch_slug,
                i,
                args.timeout,
                args.variant_id,
                args.product_id,
                args.product_handle,
                args.include_checkout,
            )
            for i in range(args.users)
        ]
        for future in as_completed(futures):
            results.extend(future.result())

    elapsed = time.perf_counter() - started
    latencies = [item.elapsed_ms for item in results]
    failures = [item for item in results if not item.ok]
    by_status: dict[int, int] = {}
    for item in results:
        by_status[item.status_code] = by_status.get(item.status_code, 0) + 1

    summary = {
        "requests": len(results),
        "users": args.users,
        "workers": args.workers,
        "elapsed_seconds": round(elapsed, 2),
        "requests_per_second": round(len(results) / elapsed, 2) if elapsed else 0,
        "ok": len(failures) == 0,
        "failure_count": len(failures),
        "status_codes": by_status,
        "latency_ms": {
            "avg": round(statistics.mean(latencies), 2) if latencies else 0,
            "p50": round(percentile(latencies, 50), 2),
            "p95": round(percentile(latencies, 95), 2),
            "p99": round(percentile(latencies, 99), 2),
        },
        "sample_errors": [failure.error for failure in failures[:5]],
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
