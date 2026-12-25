"""WAN-dashboard-access gate + unified audit log (P0-5).

Covers: the OFF->ON confirmation gate (plain HTTP needs the explicit
override; already-on and turning-off are never gated, so an existing
admin cannot be locked out), the persistent WAN+HTTP warning state,
passkey activation conditions, the merged audit view (order, dedupe,
filter), firewall-ring seeding after a restart, and that an existing
``wan_confirmed=true`` survives untouched.
"""
import asyncio
import json
import time

import pytest
from starlette.testclient import TestClient

from api.app import create_app, _ensure_admin_password
from core.config import Config, WebConfig
from quota import audit
from quota.db import Database
from quota.engine import SnapshotHolder
from quota.firewall import FirewallManager
from quota.service import QuotaService

_cached_loop = None


def _get_loop():
    global _cached_loop
    if _cached_loop is None or _cached_loop.is_closed():
        _cached_loop = asyncio.new_event_loop()
        asyncio.set_event_loop(_cached_loop)
    return _cached_loop


def _run(coro):
    return _get_loop().run_until_complete(coro)


class StubFirewall:
    """Minimal firewall double: config store + safe_apply recorder."""

    def __init__(self, wan_confirmed=False):
        self._config = {"enabled": True, "wan_confirmed": wan_confirmed,
                        "services": [], "port_forwards": [], "rules": [],
                        "dmz": "", "allow_cidrs": [], "deny_cidrs": [],
                        "geo_block": False}
        self.topology = "lan"
        self.available = True
        self.quarantine_info = None
        self.load_warnings = []
        self.applied = []

    async def load_config(self):
        return dict(self._config)

    async def load_geo(self):
        return {}

    def status(self):
        return {"mode": "lan", "bans": [], "counters": []}

    def recent_log(self, limit=100):
        return []

    def list_bans(self):
        return []

    async def safe_apply(self, data, reason="dashboard"):
        self.applied.append(dict(data))
        self._config = dict(data)
        return {"ok": True}


@pytest.fixture
def make_client(tmp_path):
    database = Database(tmp_path / "gate.db")
    service = QuotaService(database, timezone="Africa/Cairo")
    holder = SnapshotHolder()

    async def _init():
        await database.connect()
        await _ensure_admin_password(database)
        await service.ensure_period()

    _run(_init())

    def _make(firewall=None, https=False):
        web = WebConfig(tls_certfile="cert.pem", tls_keyfile="key.pem") \
            if https else WebConfig()
        app = create_app(database, service, holder, firewall=firewall,
                         web_config=web)
        # HTTPS posture forces Secure cookies: speak https to the client
        # or the session cookie is dropped and every call 401s.
        c = TestClient(app, base_url="https://testserver" if https
                       else "http://testserver")
        assert c.post("/api/login", json={"password": "admin"}).status_code == 200
        return c

    yield _make, database
    _run(database.close())


# -- gate decision (pure) -----------------------------------------------------

def test_gate_matrix():
    g = audit.wan_enable_gate
    # OFF -> ON always needs confirmation
    assert g(False, True, True, False, False) == "wan_confirm_required"
    assert g(False, True, False, False, True) == "wan_confirm_required"
    # plain HTTP additionally needs the explicit override
    assert g(False, True, False, True, False) == "wan_http_override_required"
    assert g(False, True, False, True, True) is None
    # HTTPS on: confirmation alone is enough
    assert g(False, True, True, True, False) is None
    # never gated: already on (existing box), turning off, staying off
    assert g(True, True, False, False, False) is None
    assert g(True, False, False, False, False) is None
    assert g(False, False, False, False, False) is None


def test_wan_http_warning_matrix():
    w = audit.wan_http_warning
    assert w(True, False) is True    # WAN-on + HTTP warns
    assert w(True, True) is False    # WAN-on + HTTPS silent
    assert w(False, False) is False  # LAN-only silent
    assert w(False, True) is False


# -- gate at the API ----------------------------------------------------------

def test_api_refuses_wan_on_without_confirm(make_client):
    make, _ = make_client
    fw = StubFirewall(wan_confirmed=False)
    c = make(firewall=fw)
    r = c.post("/api/firewall", json={"wan_confirmed": True})
    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "wan_confirm_required"
    assert fw.applied == []  # nothing was applied
    assert fw._config["wan_confirmed"] is False


def test_api_refuses_plain_http_wan_without_override(make_client):
    make, _ = make_client
    fw = StubFirewall(wan_confirmed=False)
    c = make(firewall=fw, https=False)
    r = c.post("/api/firewall",
               json={"wan_confirmed": True, "wan_confirm": True})
    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "wan_http_override_required"
    assert fw.applied == []


def test_api_override_path_applies_and_audits(make_client):
    make, database = make_client
    fw = StubFirewall(wan_confirmed=False)
    c = make(firewall=fw, https=False)
    r = c.post("/api/firewall", json={"wan_confirmed": True,
                                      "wan_confirm": True,
                                      "wan_http_override": True})
    assert r.status_code == 200
    assert fw._config["wan_confirmed"] is True
    # transient gate answers are never stored in the config
    assert "wan_confirm" not in fw.applied[-1]
    assert "wan_http_override" not in fw.applied[-1]
    events = _run(database.list_events(20))
    assert any(e["message"].startswith("Dashboard internet access turned on")
               and "plain HTTP override" in e["message"] for e in events)


def test_api_https_wan_needs_confirm_only(make_client):
    make, _ = make_client
    fw = StubFirewall(wan_confirmed=False)
    c = make(firewall=fw, https=True)
    r = c.post("/api/firewall",
               json={"wan_confirmed": True, "wan_confirm": True})
    assert r.status_code == 200
    assert fw._config["wan_confirmed"] is True


def test_existing_wan_on_box_is_never_gated_or_flipped(make_client):
    """An existing box with internet access already ON (plain HTTP) keeps
    working: re-applying other settings and turning it off need no
    confirmation, and reading state never flips the stored value."""
    make, _ = make_client
    fw = StubFirewall(wan_confirmed=True)
    c = make(firewall=fw, https=False)
    # dashboard warns but does not change anything
    sec = c.get("/api/dashboard").json()["security"]
    assert sec["wan_confirmed"] is True and sec["wan_http"] is True
    assert fw._config["wan_confirmed"] is True
    # re-apply with it still on: no confirmation needed
    r = c.post("/api/firewall", json={"wan_confirmed": True,
                                      "geo_block": True})
    assert r.status_code == 200
    # turning off: no confirmation needed
    r = c.post("/api/firewall", json={"wan_confirmed": False})
    assert r.status_code == 200
    assert fw._config["wan_confirmed"] is False


def test_dashboard_warning_states(make_client):
    make, _ = make_client
    # WAN-on + HTTPS: silent
    c = make(firewall=StubFirewall(wan_confirmed=True), https=True)
    sec = c.get("/api/dashboard").json()["security"]
    assert sec["wan_http"] is False and sec["https_on"] is True
    # LAN-only + HTTP: silent
    c = make(firewall=StubFirewall(wan_confirmed=False), https=False)
    sec = c.get("/api/dashboard").json()["security"]
    assert sec["wan_http"] is False and sec["wan_confirmed"] is False


def test_firewall_posture_tells_one_story(make_client):
    make, _ = make_client
    c = make(firewall=StubFirewall(wan_confirmed=True), https=False)
    posture = c.get("/api/firewall").json()["posture"]
    assert posture == {"wan_confirmed": True, "https_on": False,
                       "wan_http": True, "totp_enabled": False,
                       "passkeys": 0}


# -- passkey activation condition ----------------------------------------------

def test_passkey_activation_requires_https_and_hostname():
    from quota.passkeys import PasskeyError, relying_party
    # HTTPS + hostname: active
    assert relying_party("box.example.com:8080", "https")[0] == "box.example.com"
    # localhost over HTTP: secure context, active
    assert relying_party("localhost:8080", "http")[0] == "localhost"
    # plain HTTP on a hostname: refused
    with pytest.raises(PasskeyError):
        relying_party("box.example.com:8080", "http")
    # IP literal: refused even over HTTPS (can never be an RP id)
    with pytest.raises(PasskeyError):
        relying_party("192.168.2.1:8080", "https")


# -- unified audit --------------------------------------------------------------

def test_audit_merge_order_dedupe_and_filter():
    now = time.time()
    db = [
        {"ts": now - 10, "level": "warn",
         "message": "Failed login attempt from 203.0.113.9"},
        {"ts": now - 30, "level": "info",
         "message": "FW: rules applied (dashboard, lan mode)"},
        {"ts": now - 20, "level": "info",
         "message": "Successful login from 192.168.2.50"},
        {"ts": now - 40, "level": "warn",
         "message": "Dashboard internet access turned on"},
    ]
    # the same FW event in the ring, stamped a fraction later
    ring = [{"ts": now - 29.8, "level": "info",
             "message": "FW: rules applied (dashboard, lan mode)"},
            {"ts": now - 5, "level": "warn",
             "message": "FW: banned 203.0.113.9 (login brute-force)"}]
    merged = audit.merge_audit(db, ring)
    assert [e["message"] for e in merged] == [
        "FW: banned 203.0.113.9 (login brute-force)",
        "Failed login attempt from 203.0.113.9",
        "Successful login from 192.168.2.50",
        "FW: rules applied (dashboard, lan mode)",  # once, not twice
        "Dashboard internet access turned on",
    ]
    assert [e["category"] for e in merged] == [
        "firewall", "login", "login", "firewall", "settings"]
    logins = audit.merge_audit(db, ring, category="login")
    assert len(logins) == 2
    assert all(e["category"] == "login" for e in logins)


def test_audit_endpoint_merges_sources(make_client):
    make, database = make_client
    fw = StubFirewall(wan_confirmed=False)
    c = make(firewall=fw, https=False)
    # a failed sign-in + a settings change land in one list
    assert c.post("/api/login", json={"password": "nope"}).status_code == 401
    assert c.post("/api/firewall", json={"wan_confirmed": True,
                                         "wan_confirm": True,
                                         "wan_http_override": True}
                  ).status_code == 200
    entries = c.get("/api/audit").json()["entries"]
    messages = [e["message"] for e in entries]
    assert any(m.startswith("Successful login") for m in messages)
    assert any(m.startswith("Failed login") for m in messages)
    assert any(m.startswith("Dashboard internet access") for m in messages)
    ts = [e["ts"] for e in entries]
    assert ts == sorted(ts, reverse=True)
    only_login = c.get("/api/audit?category=login").json()["entries"]
    assert only_login and all(e["category"] == "login" for e in only_login)
    assert c.get("/api/audit?category=bogus").status_code == 400


def test_login_success_and_lockout_audited_once(make_client):
    make, database = make_client
    c = make()
    assert c.post("/api/login/settings",
                  json={"lockout_attempts": 2,
                        "lockout_seconds": 60}).status_code == 200
    for _ in range(3):
        assert c.post("/api/login",
                      json={"password": "nope"}).status_code == 401
    # throttled now; further retries must not add lockout rows
    assert c.post("/api/login", json={"password": "nope"}).status_code == 429
    events = _run(database.list_events(50))
    lockouts = [e for e in events
                if e["message"].startswith("Login lockout")]
    assert len(lockouts) == 1
    assert any(e["message"].startswith("Successful login") for e in events)
    assert any(e["message"].startswith("Login protection settings changed")
               for e in events)


# -- ring seeding after restart -------------------------------------------------

def test_ring_seeding_after_restart(tmp_path):
    database = Database(tmp_path / "seed.db")

    async def _seed():
        await database.connect()
        await database.add_event("FW: rules applied (dashboard, lan mode)",
                                 "info")
        await database.add_event("Failed login attempt from 203.0.113.9",
                                 "warn")
        await database.add_event("FW: banned 203.0.113.9 (manual)", "warn")

    _run(_seed())
    # a fresh manager = a restarted process: ring starts empty
    fw = FirewallManager(Config(), database)
    assert fw.recent_log() == []
    added = _run(fw.seed_log_from_db())
    assert added == 2  # firewall rows only; the sign-in stays in audit
    log = fw.recent_log()
    assert [e["message"] for e in log] == [
        "FW: banned 203.0.113.9 (manual)",
        "FW: rules applied (dashboard, lan mode)",
    ]
    # seeding again adds nothing
    assert _run(fw.seed_log_from_db()) == 0
    assert len(fw.recent_log()) == 2
    _run(database.close())


def test_stored_wan_confirmed_true_loads_untouched(tmp_path):
    """Upgrade path: a stored config with wan_confirmed=true loads as-is —
    no migration flips it, whatever the YAML seed says."""
    database = Database(tmp_path / "stored.db")
    stored = {"enabled": True, "wan_confirmed": True, "services": [],
              "port_forwards": [], "rules": [], "dmz": "",
              "allow_cidrs": [], "deny_cidrs": [], "geo_block": False}

    async def _store():
        await database.connect()
        await database.set_setting("firewall_config", json.dumps(stored))

    _run(_store())
    cfg = Config()
    assert cfg.firewall.wan_confirmed is False  # safe default stays
    fw = FirewallManager(cfg, database)
    loaded = _run(fw.load_config())
    assert loaded["wan_confirmed"] is True
    _run(database.close())


# -- UI strings exist in both languages ------------------------------------------

def test_new_ui_strings_in_en_and_ar():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent / "web" / "js" / "i18n"
    en = (root / "en.js").read_text(encoding="utf-8")
    ar = (root / "ar.js").read_text(encoding="utf-8")
    for key in ("fw.wanconf.on", "fw.wanconf.on.http", "fw.wan.banner",
                "fw.wan.dlg.title", "fw.wan.dlg.https.off",
                "fw.wan.dlg.2fa.off", "fw.wan.dlg.pk",
                "fw.wan.dlg.understand", "fw.wan.dlg.go",
                "fw.wan.err.confirm", "fw.wan.err.override",
                "feed.wanhttp", "feed.wanhttp.sub",
                "audit.title", "audit.all", "audit.login",
                "audit.firewall", "audit.settings", "audit.none"):
        assert f'"{key}"' in en, key
        assert f'"{key}"' in ar, key
