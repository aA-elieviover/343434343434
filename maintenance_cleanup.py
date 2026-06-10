"""Run session cleanup once.

Use this from cron / scheduler:
    python maintenance_cleanup.py
"""
from __future__ import annotations

from app import app, cleanup_stale_sessions


def main() -> int:
    with app.app_context():
        print(cleanup_stale_sessions())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
