"""The guided setup wizard's API: state, checks, and the DHCP probe route."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient

from api.app import create_app
from quota import db as _db
from quota import setup_wizard as sw
from quota.engine import EngineSnapshot, SnapshotHolder
from quota.service import QuotaService

TZ = ZoneInfo("Africa/Cairo")

_loop = None


def _get_loop():
    global _loop
    if _loop is None or _loop.is_closed():
        _loop = asyncio.new_event_loop()
        asyncio.set_event_loop(_loop)
    return _loop


@pytest.fixture
def client(tmp_path, monkeypatch):
    # A LAN box: eth1 is the client card, 192.168.2.0/24 the client subnet.
    monkeypatch.setattr(sw, "DEFAULT_LEASE_FILE", str(tmp_path / "dnsmasq.leases"))
    database = _db.Database(tmp_path / "api.db")
    service = QuotaService(database, timezone="Africa/Cairo",
                           clock=lambda: datetime(2026, 8, 15, 12, 0, tzinfo=TZ))
    holder = SnapshotHolder()

    async def _init():
        await database.connect()
        await database.set_setting("free_when_exhausted", "0")

    _get_loop().run_until_complete(_init())
    holder.swap(EngineSnapshot(wan_status={"lan_binding": {"state": "healthy",
                                                           "dhcp_v4": "eth1"}}))
    app = create_app(database, service, holder,
                     lan_interface_getter=lambda: "eth1",
                     dhcp_defaults={"gateway_ip": "192.168.2.1",
                                    "subnet": "255.255.255.0",
                                    "pool_start": "192.168.2.10",
                                    "pool_end": "192.168.2.200"},
                     dhcp_lease_file=lambda: str(tmp_path / "configured.leases"))
    with TestClient(app) as c:
        assert c.post("/api/login", json={"password": "admin"}).status_code == 200
        yield c, database, tmp_path
    _get_loop().run_until_complete(database.close())


def test_wizard_reports_every_step(client):
    c, _database, _tmp = client
    body = c.get("/api/wizard").json()
    assert body["steps"] == list(sw.STEPS)
    assert body["state"] == {"step": 0, "completed": False, "dismissed_at": "",
                             "started_at": "", "last_step": ""}
    checks = body["checks"]
    assert checks["iface"] == "eth1"
    assert checks["network"] == "192.168.2.0/24"
    # The binding is healthy in the snapshot, so step 3 passes...
    assert checks["serving"]["ok"] is True
    # ...but nothing has been leased yet, so step 4 does not.
    assert checks["first_device"]["ok"] is False
    assert checks["first_device"]["code"] == "no-lease"


def test_wizard_state_persists_and_resumes(client):
    c, database, _tmp = client
    r = c.post("/api/wizard/state", json={"step": 2})
    assert r.status_code == 200
    assert r.json()["state"]["step"] == 2
    assert r.json()["state"]["started_at"]

    body = c.get("/api/wizard").json()
    assert body["state"]["step"] == 2          # a half-finished run resumes

    r = c.post("/api/wizard/state", json={"completed": True})
    assert r.json()["state"]["completed"] is True
    assert c.get("/api/wizard").json()["state"]["completed"] is True


def test_wizard_dismissal_is_recorded_and_cleared(client):
    c, _database, _tmp = client
    assert c.post("/api/wizard/state", json={"dismissed": True}).json()["state"][
        "dismissed_at"]
    assert c.post("/api/wizard/state", json={"completed": True}).json()["state"][
        "dismissed_at"] == ""


def test_wizard_state_survives_a_corrupt_setting(client):
    c, database, _tmp = client
    _get_loop().run_until_complete(
        database.set_setting(sw.SETTING_KEY, "{not json"))
    body = c.get("/api/wizard").json()
    assert body["state"]["step"] == 0


def test_first_device_appears_once_a_lease_exists(client):
    c, _database, tmp = client
    # The wizard reads the lease file config.yaml points at, like the engine.
    (tmp / "configured.leases").write_text(
        "1798765432 aa:bb:cc:dd:ee:ff 192.168.2.50 phone 01:aa:bb:cc:dd:ee:ff\n")
    checks = c.get("/api/wizard").json()["checks"]
    assert checks["lease_count"] == 1
    assert checks["first_device"]["ok"] is True
    assert checks["first_device"]["data"]["ip"] == "192.168.2.50"


def test_probe_route_returns_the_verdict(client, monkeypatch):
    c, _database, _tmp = client
    seen = {}

    def fake_probe(iface, gateway_ip="", **kwargs):
        seen["iface"] = iface
        seen["gateway_ip"] = gateway_ip
        return sw.Check(False, "router-still-serving",
                        "another DHCP server is still answering (192.168.1.1)",
                        {"foreign": ["192.168.1.1"]})

    monkeypatch.setattr(sw, "probe_dhcp", fake_probe)
    body = c.post("/api/wizard/probe").json()
    assert seen == {"iface": "eth1", "gateway_ip": "192.168.2.1"}
    assert body["probe"]["ok"] is False
    assert body["probe"]["code"] == "router-still-serving"
    assert body["probe"]["data"]["foreign"] == ["192.168.1.1"]
    assert "checks" in body


def test_wizard_requires_a_session(tmp_path):
    database = _db.Database(tmp_path / "anon.db")
    service = QuotaService(database, timezone="Africa/Cairo")
    holder = SnapshotHolder()

    async def _init():
        await database.connect()

    _get_loop().run_until_complete(_init())
    app = create_app(database, service, holder)
    with TestClient(app) as c:
        assert c.get("/api/wizard").status_code == 401
        assert c.post("/api/wizard/probe").status_code == 401
        assert c.post("/api/wizard/state", json={"step": 1}).status_code == 401
    _get_loop().run_until_complete(database.close())
