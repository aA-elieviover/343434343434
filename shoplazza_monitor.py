"""店匠前台 script-event 聚合与漏跳监控。"""
from datetime import datetime, timedelta

from sqlalchemy import func

from models import db, CheckoutScriptEvent

INTERCEPT_EVENTS = frozenset({
    'intercept',
    'pointer_match',
    'mouse_match',
    'click_match',
    'touch_match',
    'key_match',
    'spz_cart_checkout',
    'native_nav_block',
    'guard_pending_checkout',
    'checkout_second_chance',
})

CHECKOUT_ATTEMPT_EVENTS = frozenset({
    'intercept',
    'spz_cart_checkout',
    'native_nav_block',
    'guard_pending_checkout',
})

SUCCESS_EVENTS = frozenset({
    'session_redirect',
    'session_redirect_proxy',
    'start_redirect',
    'session_direct_redirect',
    'app_proxy_404_redirect',
})

SESSION_READY_EVENTS = frozenset({
    'session_ok',
})

LEAK_EVENTS = frozenset({
    'checkout_page_recover',
    'app_proxy_404_recover',
})

ERROR_EVENTS = frozenset({
    'cart_error',
    'cart_session_error',
    'session_direct_error',
    'redirect_stalled',
    'app_proxy_404_recover',
})

REDIRECT_ERROR_EVENTS = frozenset({
    'cart_error',
    'session_direct_error',
    'redirect_stalled',
    'app_proxy_404_recover',
})

SYNC_ERROR_EVENTS = frozenset({
    'cart_session_error',
})

EVENT_RETENTION_DAYS = 14


def record_checkout_script_event(branch_id: int, event: str, detail: str = '', href: str = '') -> None:
    """写入一条前台诊断事件并清理过期数据。"""
    if not branch_id or not event:
        return
    db.session.add(CheckoutScriptEvent(
        branch_id=branch_id,
        event=(event or '')[:40],
        detail=(detail or '')[:300],
        href=(href or '')[:500],
    ))
    cutoff = datetime.utcnow() - timedelta(days=EVENT_RETENTION_DAYS)
    CheckoutScriptEvent.query.filter(CheckoutScriptEvent.created_at < cutoff).delete(synchronize_session=False)
    db.session.commit()


def _sum_counts(counts: dict, keys: frozenset) -> int:
    return sum(int(counts.get(key, 0) or 0) for key in keys)


def script_event_stats(branch_id: int, hours: int = 24) -> dict:
    """按分部聚合最近 N 小时跳转监控指标。"""
    hours = max(1, min(int(hours or 24), 168))
    since = datetime.utcnow() - timedelta(hours=hours)
    rows = (
        db.session.query(CheckoutScriptEvent.event, func.count(CheckoutScriptEvent.id))
        .filter(
            CheckoutScriptEvent.branch_id == branch_id,
            CheckoutScriptEvent.created_at >= since,
        )
        .group_by(CheckoutScriptEvent.event)
        .all()
    )
    counts = {event: int(total) for event, total in rows}
    intercept_signals = _sum_counts(counts, INTERCEPT_EVENTS)
    successes = _sum_counts(counts, SUCCESS_EVENTS)
    session_ready = _sum_counts(counts, SESSION_READY_EVENTS)
    leaks = _sum_counts(counts, LEAK_EVENTS)
    errors = _sum_counts(counts, ERROR_EVENTS)
    redirect_errors = _sum_counts(counts, REDIRECT_ERROR_EVENTS)
    sync_errors = _sum_counts(counts, SYNC_ERROR_EVENTS)
    checkout_attempts = max(_sum_counts(counts, CHECKOUT_ATTEMPT_EVENTS), successes, redirect_errors, leaks)
    loads = int(counts.get('load', 0) or 0)
    total_events = sum(counts.values())
    leak_rate_pct = round(100.0 * leaks / checkout_attempts, 1) if checkout_attempts else 0.0
    success_rate_pct = round(100.0 * successes / checkout_attempts, 1) if checkout_attempts else 0.0
    health = 'good'
    if redirect_errors >= 3 or leak_rate_pct >= 8 or sync_errors >= 20:
        health = 'warn'
    if redirect_errors >= 10 or leak_rate_pct >= 20 or (checkout_attempts >= 10 and success_rate_pct < 70):
        health = 'bad'
    top_events = sorted(counts.items(), key=lambda item: item[1], reverse=True)[:8]
    error_events = sorted(
        ((event, counts.get(event, 0)) for event in ERROR_EVENTS if counts.get(event, 0)),
        key=lambda item: item[1],
        reverse=True,
    )
    return {
        'hours': hours,
        'loads': loads,
        'intercepts': checkout_attempts,
        'intercept_signals': intercept_signals,
        'successes': successes,
        'session_ready': session_ready,
        'leaks': leaks,
        'errors': errors,
        'redirect_errors': redirect_errors,
        'sync_errors': sync_errors,
        'total_events': total_events,
        'leak_rate_pct': leak_rate_pct,
        'success_rate_pct': success_rate_pct,
        'health': health,
        'top_events': top_events,
        'error_events': error_events,
        'counts': counts,
    }


def script_stats_for_branches(branches, hours: int = 24) -> dict:
    """{branch_id: stats_dict}，仅 shoplazza 分部。"""
    out = {}
    for branch in branches:
        if getattr(branch, 'branch_type', '') != 'shoplazza':
            continue
        out[branch.id] = script_event_stats(branch.id, hours=hours)
    return out
