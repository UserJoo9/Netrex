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


def test_api_unit_switch_converts_stored_quotas(client):
    """Switching the unit relabels the numbers; it must not change what anyone
    is allowed. alice keeps exactly 10 GiB, so 10.5 decimal GB of usage stays
    under her allowance after the switch and reads correctly in the new unit."""
    c, service = client
    snap = c.get("/api/dashboard").json()
    assert snap["bundle"]["unit"] == "gib"
    alice = next(u for u in snap["users"] if u["name"] == "alice")
    assert alice["blocked"] is False
    assert alice["allowance_gb"] == pytest.approx(10, abs=0.001)

    r = c.post("/api/bundle", json={"unit": "gb"})
    assert r.status_code == 200, r.text
    assert r.json()["unit"] == "gb"
    assert service.unit == "gb"

    snap = c.get("/api/dashboard").json()
    assert snap["bundle"]["unit"] == "gb"
    alice = next(u for u in snap["users"] if u["name"] == "alice")
    # usage now reads in decimal GB, and the allowance was converted with it
    assert alice["used_gb"] == pytest.approx(10.5, abs=0.01)
    assert alice["allowance_gb"] == pytest.approx(10 * GIB / GB_DECIMAL,
                                                  abs=0.01)
    assert alice["blocked"] is False  # same bytes, same verdict
    bundle = snap["bundle"]
    assert bundle["total_gb"] == pytest.approx(400 * GIB / GB_DECIMAL, abs=0.01)

    # Invalid unit is rejected and changes nothing.
    r = c.post("/api/bundle", json={"unit": "tb"})
    assert r.status_code == 400
    assert service.unit == "gb"

    # Switching back lands on exactly the same numbers again.
    assert c.post("/api/bundle", json={"unit": "gib"}).status_code == 200
    snap = c.get("/api/dashboard").json()
    alice = next(u for u in snap["users"] if u["name"] == "alice")
    assert alice["allowance_gb"] == pytest.approx(10, abs=0.001)
    assert alice["blocked"] is False


def test_scale_quota_numbers_converts_every_store(tmp_path):
    """The conversion has to reach every place a quota number is stored, or a
    switch leaves part of the box reading in the old unit."""
    database = _db.Database(tmp_path / "scale.db")

    async def _run():
        await database.connect()
        await database.set_bundle(_db.Bundle(total_gb=400, reset_day=14,
                                             period_start="2026-08-01"))
        u = await database.create_user("bob", quota_mode="fixed", fixed_gb=10)
        dev = await database.upsert_device("aa:bb:cc:dd:ee:02", user_id=u.id)
        await database.conn.execute(
            "UPDATE devices SET daily_share_gb=2 WHERE id=?", (dev.id,))
        await database.conn.execute(
            "UPDATE users SET topup_gb=5 WHERE id=?", (u.id,))
        await database.conn.execute(
            "INSERT INTO bundle_recharges (gb, used_gb, created_at, expires_at)"
            " VALUES (20, 5, 0, 1)")
        await database.create_guest_voucher("V1", 3, expires_at=None)
        # a day's frozen cap: the quota columns convert, measured usage does not
        await database.conn.execute(
            "INSERT INTO daily_caps (user_id, date, cap_gb, allow_gb, daily_gb)"
            " VALUES (?, '2026-08-15', 8, 8, 3)", (u.id,))
        await database.conn.commit()
        factor = GIB / GB_DECIMAL
        touched = await database.scale_quota_numbers(factor)
        bundle = await database.get_bundle()
        row = await database._fetch_one(
            "SELECT fixed_gb, topup_gb FROM users WHERE id=?", (u.id,))
        share = await database._fetch_one(
            "SELECT daily_share_gb FROM devices WHERE id=?", (dev.id,))
        pack = await database._fetch_one(
            "SELECT gb, used_gb FROM bundle_recharges")
        voucher = await database._fetch_one(
            "SELECT quota_gb FROM guest_vouchers WHERE code='V1'")
        assert touched["users_fixed"] >= 1 and touched["bundle_total"] == 1
        assert bundle.total_gb == pytest.approx(400 * factor, abs=0.01)
        assert row[0] == pytest.approx(10 * factor, abs=0.001)
        assert row[1] == pytest.approx(5 * factor, abs=0.001)
        assert share[0] == pytest.approx(2 * factor, abs=0.001)
        assert pack[0] == pytest.approx(20 * factor, abs=0.001)
        assert pack[1] == pytest.approx(5 * factor, abs=0.001)
        assert voucher[0] == pytest.approx(3 * factor, abs=0.001)
        caps = await database._fetch_one(
            "SELECT cap_gb, allow_gb, daily_gb FROM daily_caps")
        assert caps[0] == pytest.approx(8 * factor, abs=0.001)
        assert caps[1] == pytest.approx(8 * factor, abs=0.001)
        assert caps[2] == pytest.approx(3, abs=0.001)  # usage stays in the old reading
        # factor 1 is a no-op, so a same-unit "switch" never rewrites rows
        assert await database.scale_quota_numbers(1.0) == {}

    asyncio.new_event_loop().run_until_complete(_run())
