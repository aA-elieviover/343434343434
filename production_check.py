"""Production readiness checks for the checkout service."""
from __future__ import annotations

import argparse
import os

from app import app, DATABASE_URL, cleanup_stale_sessions
from models import db


REQUIRED_ENV = ("ADMIN_PASSWORD",)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--profile",
        choices=("temporary", "production"),
        default="production",
        help="temporary allows short-lived/demo deployment warnings; production fails unsafe settings.",
    )
    parser.add_argument("--run-cleanup", action="store_true", help="Run cleanup_stale_sessions as part of the check.")
    args = parser.parse_args()

    errors: list[str] = []
    warnings: list[str] = []
    is_production_profile = args.profile == "production"

    if DATABASE_URL.startswith("sqlite:///"):
        message = "DATABASE_URL is SQLite. Use PostgreSQL/MySQL for production concurrency."
        if is_production_profile:
            errors.append(message)
        else:
            warnings.append(message + " Temporary deployment only; do not use for high traffic.")
    if app.debug:
        message = "Flask debug mode is enabled."
        if is_production_profile:
            errors.append(message)
        else:
            warnings.append(message + " Acceptable only for local preview, not public temporary deployment.")
    if not os.environ.get("SECRET_KEY"):
        message = "SECRET_KEY is not set; app may use bootstrap/default secret."
        if is_production_profile:
            errors.append(message)
        else:
            warnings.append(message)
    if not os.environ.get("MAINTENANCE_TOKEN"):
        message = "MAINTENANCE_TOKEN is not set; cleanup endpoint requires admin session instead of cron token."
        if is_production_profile:
            errors.append(message)
        else:
            warnings.append(message)
    for key in REQUIRED_ENV:
        if not os.environ.get(key):
            errors.append(f"{key} is not set.")

    with app.app_context():
        try:
            from sqlalchemy import text

            db.session.execute(text("SELECT 1"))
        except Exception as exc:
            errors.append(f"database readiness query failed: {type(exc).__name__}")

        if args.run_cleanup:
            try:
                stats = cleanup_stale_sessions()
            except Exception as exc:
                errors.append(f"cleanup_stale_sessions failed: {type(exc).__name__}")
            else:
                print({"cleanup": stats})

    print({"profile": args.profile, "database_url_type": "sqlite" if DATABASE_URL.startswith("sqlite:///") else "server", "errors": errors, "warnings": warnings})
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
