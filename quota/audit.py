"""Unified audit view + the WAN-dashboard-access gate (pure helpers).

Two stores used to tell disjoint stories: sign-ins lived only in the DB
``events`` table (Account tab counters), while the Firewall log tab showed
an in-memory ring that is empty after every restart. This module is the
single place that

* classifies an event message into an audit category
  (``login`` / ``firewall`` / ``settings`` / ``other``),
* merges DB event rows with the firewall ring into one newest-first list
  (the same event usually exists in both — ``FirewallManager._event``
  pushes the ring AND persists — so near-identical entries within a
  couple of seconds collapse into one), and
* decides the WAN-enable gate + the persistent WAN-over-HTTP warning, so
  the API, the dashboard payload and the tests all share one definition.

Retention is unchanged: audit rows are the existing ``events`` rows, pruned
by the existing hourly ``prune_events`` gate. Nothing here writes.
"""
from __future__ import annotations

from typing import Any, Iterable

CATEGORIES = ("login", "firewall", "settings", "other")

_LOGIN_PREFIXES = (
    "Failed login",
    "Successful login",
    "Successful passkey sign-in",
    "Login lockout",
)
_SETTINGS_PREFIXES = (
    "Dashboard internet access",
    "HTTPS enforced",
    "HTTPS removed",
    "Security alert acknowledged",
    "Login protection settings",
)


def classify(message: str) -> str:
    """Audit category for one event message (prefix-based; messages are
    written by this codebase, so the prefixes are a stable contract)."""
    msg = message or ""
    if msg.startswith(_LOGIN_PREFIXES):
        return "login"
    if msg.startswith(("FW:", "WAF ")):
        return "firewall"
    if msg.startswith(_SETTINGS_PREFIXES):
        return "settings"
    return "other"


def _entry(ts: Any, level: Any, message: Any, source: str) -> dict[str, Any] | None:
    try:
        ts_f = float(ts)
    except (TypeError, ValueError):
        return None
    msg = str(message or "").strip()
    if not msg:
        return None
    return {"ts": ts_f, "level": str(level or "info"), "message": msg,
            "category": classify(msg), "source": source}


def merge_audit(db_events: Iterable[dict[str, Any]],
                ring_entries: Iterable[dict[str, Any]] = (),
                limit: int = 200,
                category: str | None = None) -> list[dict[str, Any]]:
    """One newest-first audit list from DB rows + the firewall ring.

    Dedupe: an entry with the same message+level within 2 s of an entry
    already kept is the same event seen in both stores (the ring stamp and
    the DB stamp differ by milliseconds) and is dropped. Genuinely repeated
    events (two failed logins seconds apart) have different timestamps
    beyond the window — or identical text inside it, in which case showing
    one line for a sub-2-second burst is the honest summary anyway; the
    counters still count every row.
    """
    merged: list[dict[str, Any]] = []
    for row in db_events or ():
        e = _entry(row.get("ts"), row.get("level"), row.get("message"), "db")
        if e:
            merged.append(e)
    for row in ring_entries or ():
        e = _entry(row.get("ts"), row.get("level"), row.get("message"), "ring")
        if e:
            merged.append(e)
    merged.sort(key=lambda e: e["ts"], reverse=True)
    out: list[dict[str, Any]] = []
    for e in merged:
        if category and category != "all" and e["category"] != category:
            continue
        dup = any(k["message"] == e["message"] and k["level"] == e["level"]
                  and abs(k["ts"] - e["ts"]) <= 2.0 for k in out[-8:])
        if dup:
            continue
        out.append(e)
        if len(out) >= max(1, int(limit)):
            break
    return out


def wan_http_warning(wan_confirmed: bool, https_on: bool) -> bool:
    """Persistent-warning state: the dashboard is reachable from the
    internet (the ``wan_confirmed`` switch) while HTTPS is off, so the
    admin password and session travel unencrypted. LAN-only (switch off)
    and WAN+HTTPS are both silent. This only ever WARNS — an existing
    box in this state keeps working exactly as before."""
    return bool(wan_confirmed) and not https_on


def wan_enable_gate(was_on: bool, now_on: bool, https_on: bool,
                    confirm: bool, http_override: bool) -> str | None:
    """Refusal code for a ``wan_confirmed`` transition, or None to allow.

    Only the OFF -> ON transition is gated: turning access off, re-applying
    an already-on config (editing other rules on a box that already has
    internet access on) and every other setting pass untouched, so an
    existing admin can never be locked out by this gate. Turning it on
    always needs an explicit confirmation; with HTTPS off it additionally
    needs the explicit plain-HTTP override (the "I understand" checkbox).
    """
    if was_on or not now_on:
        return None
    if not confirm:
        return "wan_confirm_required"
    if not https_on and not http_override:
        return "wan_http_override_required"
    return None
