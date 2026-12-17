"""Interim domain-rules fix: IP literals rejected as domains, imported
lists grouped instead of exploding into individual rows, and server-side
search/pagination for the rules list.

Existing rows are never deleted, disabled, or re-rendered differently by
any of this — the render test at the bottom pins that.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

_cached_loop = None


def _get_loop():
    global _cached_loop
    if _cached_loop is None or _cached_loop.is_closed():
        _cached_loop = asyncio.new_event_loop()
        asyncio.set_event_loop(_cached_loop)
    return _cached_loop


def _run(coro):
    return _get_loop().run_until_complete(coro)


from quota import db as _db  # noqa: E402
from quota import dns_rules as dr  # noqa: E402

TZ = ZoneInfo("Africa/Cairo")


# ---------------------------------------------------------------------------
# IP literals are not domains
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value", [
    "1.2.3.4", "2001:db8::1", "[2001:db8::1]", "*.1.2.3.4",
    "999.1.1.1", "010.0.0.1", "1.2.3", "::1",
])
def test_normalize_pattern_rejects_ip_literals(value):
    with pytest.raises(ValueError, match="IP address, not a domain"):
        dr.normalize_pattern(value)


@pytest.mark.parametrize("value,expected", [
    ("ads.example.com", "ads.example.com"),
    ("*.example.com", "example.com"),
    ("EXAMPLE.com.", "example.com"),
    ("123.456.com", "123.456.com"),          # numeric labels, real TLD
    ("a-1.example-site.co.uk", "a-1.example-site.co.uk"),
])
def test_normalize_pattern_still_accepts_domains_and_wildcards(value, expected):
    assert dr.normalize_pattern(value) == expected


def test_partition_domains_reports_rejected_ips_by_name():
    accepted, rejected = dr.partition_domains(dr.compile_source_text(
        "0.0.0.0 ads.example.com\n"
        "0.0.0.0 1.2.3.4\n"
        "0.0.0.0 2001:db8::1\n"
        "127.0.0.1 tracker.example.net\n", "hosts"))
    assert accepted == ["ads.example.com", "tracker.example.net"]
    assert rejected == [
        {"value": "1.2.3.4", "reason": "ip"},
        {"value": "2001:db8::1", "reason": "ip"},
    ]


def test_partition_domains_adblock_ips_and_ports():
    accepted, rejected = dr.partition_domains(dr.compile_source_text(
        "||ads.example.com^\n"
        "||1.2.3.4^\n"
        "||[2001:db8::1]^\n"
        "||example.com:8080^\n", "adblock"))
    assert accepted == ["ads.example.com", "example.com"]
    assert [r["value"] for r in rejected] == ["1.2.3.4", "[2001:db8::1]"]
    assert all(r["reason"] == "ip" for r in rejected)


# ---------------------------------------------------------------------------
# DB layer: grouping, search, pagination
# ---------------------------------------------------------------------------

async def _seed(database):
    await database.connect()
    await database.create_domain_rule("global", "block", "mine.example.com")
    await database.create_domain_rules_bulk(
        "global", "block",
        [f"ad{i}.example.net" for i in range(120)], source="import:aaa")
    # Rows imported before per-import ids: bare 'import', two scopes/actions.
    await database.create_domain_rules_bulk(
        "global", "block", ["old1.example.org", "old2.example.org"],
        source="import")
    await database.create_domain_rules_bulk(
        "global", "allow", ["old-allow.example.org"], source="import")
    await database.create_domain_rules_bulk(
        "global", "block", ["preset.example.com"],
        source="preset:ads-tracking:global:0")


def test_import_groups_counts_and_legacy_grouping(tmp_path: Path):
    async def _body():
        database = _db.Database(tmp_path / "q.db")
        await _seed(database)
        groups = await database.list_import_groups()
        by_key = {(g["source"], g["action"]): g for g in groups}
        assert by_key[("import:aaa", "block")]["count"] == 120
        assert by_key[("import:aaa", "block")]["enabled_count"] == 120
        assert by_key[("import", "block")]["count"] == 2
        assert by_key[("import", "allow")]["count"] == 1
        assert all(not g["source"].startswith("preset:") for g in groups)
        await database.close()
    _run(_body())


def test_search_hides_bulk_rows_by_default_and_pages(tmp_path: Path):
    async def _body():
        database = _db.Database(tmp_path / "q.db")
        await _seed(database)
        # Default individual list: only the manual rule.
        rules, total = await database.search_domain_rules()
        assert [r.domain for r in rules] == ["mine.example.com"]
        assert total == 1
        # Drill into one import group, paged.
        page1, total = await database.search_domain_rules(
            source="import:aaa", limit=50, offset=0)
        page3, _ = await database.search_domain_rules(
            source="import:aaa", limit=50, offset=100)
        assert total == 120 and len(page1) == 50 and len(page3) == 20
        assert not {r.id for r in page1} & {r.id for r in page3}
        # Legacy drill-down is scoped like the group, not source-only.
        _, total = await database.search_domain_rules(
            source="import", scope="global", action="block")
        assert total == 2
        # Search across imported rows when asked.
        hits, total = await database.search_domain_rules(
            q="AD11", include_imports=True)
        assert total == 11  # ad11, ad110..ad119
        assert all("ad11" in r.domain for r in hits)
        # LIKE wildcards in the query are literal, not patterns.
        _, total = await database.search_domain_rules(
            q="%", include_imports=True, include_presets=True)
        assert total == 0
        await database.close()
    _run(_body())


def test_group_toggle_and_delete_are_scoped(tmp_path: Path):
    async def _body():
        database = _db.Database(tmp_path / "q.db")
        await _seed(database)
        n = await database.set_domain_rules_enabled_by_group(
            "import", "global", None, "block", False)
        assert n == 2
        groups = {(g["source"], g["action"]): g
                  for g in await database.list_import_groups()}
        assert groups[("import", "block")]["enabled_count"] == 0
        assert groups[("import", "allow")]["enabled_count"] == 1
        assert groups[("import:aaa", "block")]["enabled_count"] == 120
        # Rows are still stored, just disabled.
        assert len(await database.list_domain_rules()) == 125
        removed = await database.delete_domain_rules_by_group(
            "import:aaa", "global", None, "block")
        assert removed == 120
        remaining = {r.domain for r in await database.list_domain_rules()}
        assert remaining == {
            "mine.example.com", "old1.example.org", "old2.example.org",
            "old-allow.example.org", "preset.example.com"}
        await database.close()
    _run(_body())


def test_existing_rows_render_unchanged(tmp_path: Path):
    """Grouping/search must not change enforcement for rows already stored
    — including a pre-existing IP-shaped row, which keeps rendering
    exactly as before until the user removes it."""
    async def _body():
        database = _db.Database(tmp_path / "q.db")
        await _seed(database)
        await database.create_domain_rule(
            "global", "block", "1.2.3.4", source="import")
        before = dr.render_rules(
            await database.list_domain_rules(), [], {})
        # Read paths only: list, search, groups.
        await database.search_domain_rules(q="example", include_imports=True)
        await database.list_import_groups()
        after = dr.render_rules(await database.list_domain_rules(), [], {})
        assert after == before
        assert "address=/1.2.3.4/0.0.0.0" in after
        assert "address=/ad0.example.net/0.0.0.0" in after
        await database.close()
    _run(_body())


# ---------------------------------------------------------------------------
# API layer
# ---------------------------------------------------------------------------

@pytest.fixture
def client(tmp_path):
    from fastapi.testclient import TestClient

    from api.app import create_app
    from quota.engine import SnapshotHolder
    from quota.service import QuotaService

    database = _db.Database(tmp_path / "api.db")
    service = QuotaService(
        database, timezone="Africa/Cairo",
        clock=lambda: datetime(2026, 8, 15, 12, 0, tzinfo=TZ))
    _run(database.connect())
    app = create_app(database, service, SnapshotHolder())
    with TestClient(app) as c:
        assert c.post("/api/login", json={"password": "admin"}).status_code == 200
        yield c, database
    _run(database.close())


def test_api_manual_add_rejects_ips_accepts_wildcard(client):
    c, _ = client
    for domain in ("1.2.3.4", "2001:db8::1"):
        r = c.post("/api/dns/rules", json={
            "scope": "global", "action": "block", "domain": domain})
        assert r.status_code == 400, r.text
        assert "IP address, not a domain" in r.json()["detail"]
    r = c.post("/api/dns/rules", json={
        "scope": "global", "action": "block", "domain": "*.example.com"})
    assert r.status_code == 201, r.text
    assert r.json()["domain"] == "example.com"


def test_api_import_report_grouping_and_search(client):
    c, _ = client
    text = "\n".join(
        ["0.0.0.0 ads.example.com", "0.0.0.0 1.2.3.4",
         "0.0.0.0 2001:db8::1"]
        + [f"0.0.0.0 tracker{i}.example.net" for i in range(60)])
    r = c.post("/api/dns/import", json={
        "text": text, "format": "hosts", "scope": "global",
        "action": "block"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["accepted"] == 61 and body["created"] == 61
    assert body["rejected"] == 2 and body["rejected_ip"] == 2
    assert {e["value"] for e in body["rejected_examples"]} == {
        "1.2.3.4", "2001:db8::1"}
    assert body["source"].startswith("import:")

    # Default list hides the import rows; the group summarizes them.
    r = c.get("/api/dns/rules")
    assert r.status_code == 200
    assert r.json()["rules"] == [] and r.json()["total"] == 0
    groups = r.json()["groups"]
    assert len(groups) == 1
    assert groups[0]["count"] == 61 and groups[0]["enabled_count"] == 61

    # Search reaches imported rows, paged on the server.
    r = c.get("/api/dns/rules", params={"q": "tracker", "limit": 50})
    assert r.json()["total"] == 60 and len(r.json()["rules"]) == 50
    r = c.get("/api/dns/rules", params={"q": "tracker", "limit": 50,
                                        "offset": 50})
    assert len(r.json()["rules"]) == 10
    # Limit is clamped, not an error and not fetch-all.
    r = c.get("/api/dns/rules", params={"q": "tracker", "limit": 100000})
    assert r.json()["limit"] == 200

    # Group toggle + delete through the API.
    g = groups[0]
    payload = {"source": g["source"], "scope": g["scope"],
               "scope_id": g["scope_id"], "action": g["action"]}
    r = c.patch("/api/dns/rules/group", json={**payload, "enabled": False})
    assert r.status_code == 200 and r.json()["count"] == 61
    r = c.get("/api/dns/rules")
    assert r.json()["groups"][0]["enabled_count"] == 0
    r = c.post("/api/dns/rules/group/delete", json=payload)
    assert r.status_code == 200 and r.json()["deleted"] == 61
    assert c.get("/api/dns/rules").json()["groups"] == []


def test_api_group_endpoints_refuse_non_import_sources(client):
    c, _ = client
    for source in ("manual", "preset:ads-tracking:global:0"):
        payload = {"source": source, "scope": "global", "scope_id": None,
                   "action": "block"}
        r = c.patch("/api/dns/rules/group",
                    json={**payload, "enabled": False})
        assert r.status_code == 400, r.text
        r = c.post("/api/dns/rules/group/delete", json=payload)
        assert r.status_code == 400, r.text
