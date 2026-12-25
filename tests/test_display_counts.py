"""Display definitions (counters / phantom gateway / shaping display).

One server counts object, gateway separated from person/device counts,
person+device shaping limits with advisory warnings. Display only: no
enforcement, quota maths or stored value is touched by these helpers.
"""

from __future__ import annotations

import asyncio
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient

from api.app import create_app
from quota import db as _db
from quota.display import build_counts, shaping_display
from quota.engine import GATEWAY_MAC, SnapshotHolder
from quota.service import QuotaService

ROOT = Path(__file__).resolve().parent.parent
TZ = ZoneInfo("Africa/Cairo")


def _user(uid, **kw):
    base = {"id": uid, "name": f"P{uid}", "protected": False, "guest": False,
            "blocked": False, "block_state": "ok", "allowance_gb": 0.0,
            "limit_down_mbps": 0.0, "limit_up_mbps": 0.0, "devices": []}
    base.update(kw)
    return base


def _dev(did, user_id, **kw):
    base = {"id": did, "user_id": user_id, "mac": f"aa:bb:cc:dd:ee:{did:02x}",
            "name": "", "gateway": False, "connected": False,
            "blocked": False, "limit_down_mbps": 0.0, "limit_up_mbps": 0.0}
    base.update(kw)
    return base


def test_counts_definitions_exclude_gateway():
    users = [
        _user(1, allowance_gb=30.0),                      # online
        _user(2, allowance_gb=20.0, blocked=True,
              block_state="admin_off"),                   # blocked person
        _user(3, guest=True, blocked=True,
              block_state="guest_pending"),               # pending guest
        _user(4, protected=True, allowance_gb=1.0,
              blocked=True),                              # gateway box
    ]
    devices = [
        _dev(1, 1, connected=True),
        _dev(2, 2, connected=True, blocked=True),
        _dev(3, 3, blocked=True),
        _dev(4, 4, mac=GATEWAY_MAC, gateway=True, connected=True),
    ]
    c = build_counts(users, devices, device_records=5, person_records=4,
                     package_gb=100.0)
    assert c["persons"] == 3
    assert c["persons_online"] == 1          # blocked/guest-pending excluded
    assert c["persons_blocked"] == 1         # guest pending is not "blocked"
    assert c["persons_guests"] == 1
    assert c["persons_guest_pending"] == 1
    assert c["devices"] == 3                 # gateway device excluded
    assert c["devices_connected"] == 2       # gateway "always connected" out
    assert c["devices_blocked"] == 2
    assert c["device_records"] == 5          # records keep gateway+blacklist
    assert c["person_records"] == 4
    assert c["gateway_persons"] == 1 and c["gateway_devices"] == 1
    # Allocated to people is separate from the gateway reserve; they add up.
    assert c["allocated_gb"] == 50.0
    assert c["gateway_reserve_gb"] == 1.0
    assert c["allocated_total_gb"] == 51.0
    assert c["package_gb"] == 100.0
    assert c["unallocated_gb"] == 49.0


def test_counts_oversubscribed_package_goes_negative():
    c = build_counts([_user(1, allowance_gb=80.0),
                      _user(2, protected=True, allowance_gb=30.0)],
                     [], device_records=1, person_records=2,
                     package_gb=100.0)
    assert c["allocated_gb"] == 80.0 and c["unallocated_gb"] == -10.0


def _shaping_users():
    return [
        _user(1, name="Ann", limit_down_mbps=10.0,
              devices=[_dev(1, 1, name="Phone", limit_down_mbps=5.0)]),
        _user(2, name="Bob", limit_down_mbps=10.0, devices=[]),
        _user(3, protected=True, name="Gateway", limit_down_mbps=99.0,
              devices=[_dev(9, 3, mac=GATEWAY_MAC, gateway=True,
                            limit_down_mbps=99.0)]),
    ]


def test_shaping_list_includes_person_and_device_with_source():
    out = shaping_display(_shaping_users(),
                          {"enabled": True, "total_down_mbps": 100.0,
                           "total_up_mbps": 50.0})
    levels = [(lim["level"], lim["name"]) for lim in out["limits"]]
    assert levels == [("person", "Ann"), ("device", "Phone"),
                      ("person", "Bob")]   # gateway entity excluded
    assert out["warnings"] == []


def test_shaping_warnings_each_condition():
    users = _shaping_users()
    codes = lambda cfg: [w["code"] for w in shaping_display(users, cfg)["warnings"]]  # noqa: E731
    # shaping off with limits set
    assert codes({"enabled": False, "total_down_mbps": 100.0,
                  "total_up_mbps": 50.0}) == ["shaping_off_with_limits"]
    # enabled with a zero line total (one direction is enough)
    assert "line_total_zero" in codes(
        {"enabled": True, "total_down_mbps": 0.0, "total_up_mbps": 50.0})
    assert "line_total_zero" not in codes(
        {"enabled": True, "total_down_mbps": 100.0, "total_up_mbps": 50.0})
    # a limit at/above the line total
    assert "limit_at_or_above_line" in codes(
        {"enabled": True, "total_down_mbps": 10.0, "total_up_mbps": 50.0})
    assert "limit_at_or_above_line" not in codes(
        {"enabled": True, "total_down_mbps": 100.0, "total_up_mbps": 50.0})
    # person limits summing above the line (device limits do not count)
    assert "person_limits_sum_above_line" in codes(
        {"enabled": True, "total_down_mbps": 15.0, "total_up_mbps": 50.0})
    assert "person_limits_sum_above_line" not in codes(
        {"enabled": True, "total_down_mbps": 25.0, "total_up_mbps": 50.0})
    # no limits at all: nothing fires, even with shaping off / zero totals
    assert shaping_display([_user(1)], {"enabled": False,
                                        "total_down_mbps": 0.0,
                                        "total_up_mbps": 0.0})["warnings"] == []


# -- API snapshot: every surface reads the same counts -----------------------

@pytest.fixture
def client(tmp_path):
    loop = asyncio.new_event_loop()
    database = _db.Database(tmp_path / "display.db")
    service = QuotaService(
        database, timezone="Africa/Cairo",
        clock=lambda: datetime(2026, 8, 15, 12, 0, tzinfo=TZ))

    async def _init():
        await database.connect()
        await database.set_setting("free_when_exhausted", "0")

    loop.run_until_complete(_init())
    app = create_app(database, service, SnapshotHolder())
    with TestClient(app) as c:
        yield c, database, service, loop
    loop.run_until_complete(database.close())
    loop.close()


def test_dashboard_counts_agree_and_gateway_separated(client):
    c, database, service, loop = client
    assert c.post("/api/login", json={"password": "admin"}).status_code == 200

    async def _setup():
        ann = await database.create_user(
            name="Ann", quota_mode=_db.QUOTA_FIXED, fixed_gb=30.0,
            limit_down_mbps=10.0)
        phone = await database.upsert_device(
            "aa:bb:cc:dd:ee:01", name="", user_id=ann.id,
            limit_down_mbps=5.0)
        await database.upsert_lease(phone.mac, "192.0.2.10", 24)
        bob = await database.create_user(
            name="", quota_mode=_db.QUOTA_FIXED, fixed_gb=20.0,
            limit_down_mbps=10.0)
        await database.upsert_device("aa:bb:cc:dd:ee:02", name="",
                                     user_id=bob.id)
        await database.set_static_lease("aa:bb:cc:dd:ee:02", "192.0.2.11",
                                        hostname="bob-laptop")
        bundle = await database.get_bundle()
        bundle.total_gb = 100.0
        await database.set_bundle(bundle)
        await service.recompute_allowances()
        await service.set_shaping(enabled=True, total_down_mbps=15.0,
                                  total_up_mbps=50.0)
        return ann, bob

    ann, bob = loop.run_until_complete(_setup())
    data = c.get("/api/dashboard").json()
    counts = data["counts"]
    # Same snapshot, named definitions: 2 people, 2 devices; the gateway
    # box is a record + a separated entity, not a third person/device.
    assert counts["persons"] == 2 and counts["devices"] == 2
    assert counts["devices_connected"] == 2
    assert counts["persons_online"] == 2
    assert counts["device_records"] == 3 and counts["person_records"] == 3
    assert counts["gateway_persons"] == 1 and counts["gateway_devices"] == 1
    assert counts["allocated_gb"] == 50.0
    assert counts["gateway_reserve_gb"] == 1.0
    assert counts["package_gb"] == 100.0
    assert counts["unallocated_gb"] == 49.0
    # Gateway stays in the dashboard/topology payload (editable, accounted).
    assert any(u["protected"] for u in data["users"])
    assert any(d["gateway"] for d in data["devices"])
    assert data["gateway"]["blocked_desired"] is False
    # Unnamed device carries its announced hostname for the display label.
    bob_dev = next(d for d in data["devices"]
                   if d["mac"] == "aa:bb:cc:dd:ee:02")
    assert bob_dev["name"] == "" and bob_dev["hostname"] == "bob-laptop"
    # Shaping display: person limits visible with source, sum warning fires.
    limits = data["shaping_display"]["limits"]
    assert sorted((lim["level"], lim["down_mbps"]) for lim in limits) == [
        ("device", 5.0), ("person", 10.0), ("person", 10.0)]
    assert "person_limits_sum_above_line" in [
        w["code"] for w in data["shaping_display"]["warnings"]]

    # VPN routing list: no gateway rows, no raw "User #id" names.
    routing = c.get("/api/vpn/routing").json()
    assert [u["id"] for u in routing["users"]] == [ann.id, bob.id] or \
        sorted(u["id"] for u in routing["users"]) == sorted([ann.id, bob.id])
    assert all(not u["name"].startswith("User #")
               for u in routing["users"])
    unnamed = next(u for u in routing["users"] if u["id"] == bob.id)
    assert unnamed["name"] == ""
    assert unnamed["device_macs"] == ["aa:bb:cc:dd:ee:02"]
    assert all(d["mac"] != GATEWAY_MAC for d in routing["devices"])

    # Live analytics: gateway record excluded from the list, records labelled.
    live = c.get("/api/history/live").json()
    assert live["device_records"] == 3
    assert live["devices_shown"] == 2
    assert all(d["mac"] != GATEWAY_MAC for d in live["devices"])


def test_display_js_labels_and_exempt_logic():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available")
    r = subprocess.run(
        [node, "--test", str(ROOT / "web/js/core/display.test.mjs")],
        capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr


def test_new_display_strings_exist_in_both_languages():
    keys = ["pp.tag.exempt", "pp.unknown_device", "pp.unknown_person",
            "pp.gateway.section", "pp.gateway.not_counted",
            "q.allocated", "q.allocated.gateway", "q.allocated.over",
            "q.allocated.left", "n.cap.person", "n.cap.device",
            "n.shape.warn.off", "n.shape.warn.zero", "n.shape.warn.above",
            "n.shape.warn.sum", "ins.records", "ins.records.note"]
    for lang in ("en", "ar"):
        txt = (ROOT / f"web/js/i18n/{lang}.js").read_text(encoding="utf-8")
        for key in keys:
            assert f'"{key}"' in txt, (lang, key)
