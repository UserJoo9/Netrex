"""Quota unit (GB vs GiB) tests — issue #155.

Netrex historically divided bytes by 1024**3 (GiB) while labelling the
result "GB"; most ISPs count decimal GB (1000**3), a ~7.4% gap. The unit
is now a setting defaulting to the historical behaviour.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient

from api.app import create_app
from core.config import BundleConfig, load_config
from quota import db as _db
from quota.engine import SnapshotHolder
from quota.service import (GB, GB_DECIMAL, GIB, QuotaService, normalize_unit,
                           unit_bytes)

TZ = ZoneInfo("Africa/Cairo")


def test_unit_bytes_and_normalize():
    assert unit_bytes("gib") == 1024 ** 3 == GIB == GB
    assert unit_bytes("gb") == 1000 ** 3 == GB_DECIMAL
    assert normalize_unit("GB") == "gb"
    assert normalize_unit(" gib ") == "gib"
    # Unknown/empty falls back to the historical default, never raises.
    assert normalize_unit("") == "gib"
    assert normalize_unit(None) == "gib"
    assert normalize_unit("tb") == "gib"
    assert unit_bytes("nonsense") == GIB


def test_config_default_is_gib_and_old_yaml_loads(tmp_path):
    assert BundleConfig().unit == "gib"
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text("bundle:\n  total_gb: 400\n", encoding="utf-8")
    assert load_config(cfg_file).bundle.unit == "gib"
    cfg_file.write_text("bundle:\n  total_gb: 400\n  unit: gb\n",
                        encoding="utf-8")
    assert load_config(cfg_file).bundle.unit == "gb"


def test_service_default_and_switch(tmp_path):
    database = _db.Database(tmp_path / "u.db")
    svc = QuotaService(database)
    assert svc.unit == "gib" and svc.gb_bytes == GIB
    assert svc.set_unit("gb") == "gb" and svc.gb_bytes == GB_DECIMAL
    assert svc.set_unit("bogus") == "gib" and svc.gb_bytes == GIB
    svc2 = QuotaService(database, unit="gb")
    assert svc2.gb_bytes == GB_DECIMAL


@pytest.fixture
def client(tmp_path):
    database = _db.Database(tmp_path / "api.db")
    service = QuotaService(database, timezone="Africa/Cairo",
                           clock=lambda: datetime(2026, 8, 15, 12, 0,
                                                  tzinfo=TZ))
    holder = SnapshotHolder()

    async def _init():
        await database.connect()
        await database.set_setting("free_when_exhausted", "0")
        await database.set_bundle(_db.Bundle(
            total_gb=400, reset_day=14, period_start="2026-08-01"))
        u = await database.create_user("alice", quota_mode="fixed",
                                       fixed_gb=10)
        dev = await database.upsert_device("aa:bb:cc:dd:ee:01", user_id=u.id)
        # 10.5 decimal GB used: over a 10 GB allowance, under 10 GiB.
        await database.add_usage(dev.id, "2026-08-15", 0,
                                 int(10.5 * GB_DECIMAL))
        await service.recompute_allowances()

    asyncio.new_event_loop().run_until_complete(_init())
    app = create_app(database, service, holder)
    with TestClient(app) as c:
        assert c.post("/api/login", json={"password": "admin"}).status_code == 200
        yield c, service


def test_api_unit_switch_changes_enforcement(client):
    c, service = client
    snap = c.get("/api/dashboard").json()
    assert snap["bundle"]["unit"] == "gib"
    alice = next(u for u in snap["users"] if u["name"] == "alice")
    assert alice["blocked"] is False  # 10.5 GB < 10 GiB allowance

    r = c.post("/api/bundle", json={"unit": "gb"})
    assert r.status_code == 200, r.text
    assert r.json()["unit"] == "gb"
    assert service.unit == "gb"

    snap = c.get("/api/dashboard").json()
    assert snap["bundle"]["unit"] == "gb"
    alice = next(u for u in snap["users"] if u["name"] == "alice")
    assert alice["used_gb"] == pytest.approx(10.5, abs=0.01)
    assert alice["blocked"] is True  # now over the 10 GB allowance

    # Invalid unit is rejected and changes nothing.
    r = c.post("/api/bundle", json={"unit": "tb"})
    assert r.status_code == 400
    assert service.unit == "gb"

    # Switching back restores the historical reading.
    assert c.post("/api/bundle", json={"unit": "gib"}).status_code == 200
    snap = c.get("/api/dashboard").json()
    alice = next(u for u in snap["users"] if u["name"] == "alice")
    assert alice["blocked"] is False
