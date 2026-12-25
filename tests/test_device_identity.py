"""Device identity: learned names, merge suggestions/merge, archiving,
mDNS parsing, and the quota-display fixes (fixed-0 / disabled selectable)."""

from __future__ import annotations

import asyncio
import datetime
import struct
import time

import pytest
from fastapi.testclient import TestClient

from api.app import create_app
from quota import db as _db
from quota import identity as ident
from quota.engine import SnapshotHolder
from quota.service import QuotaService

MAC_A = "aa:bb:cc:dd:ee:01"
MAC_B = "aa:bb:cc:dd:ee:02"
MAC_C = "aa:bb:cc:dd:ee:03"


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


async def _setup(tmp_path):
    database = _db.Database(tmp_path / "identity.db")
    await database.connect()
    service = QuotaService(database, timezone="Africa/Cairo")
    return database, service


# -- name normalization / suggestions (pure) ---------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("Mac-Mini.local", "mac-mini"),
    ("mac mini", "mac-mini"),
    ("MAC_MINI", "mac-mini"),
    ("Living Room TV._airplay._tcp.local", "living-room-tv"),
    ("android", ""),          # generic: no identity signal
    ("iPhone", ""),
    ("*", ""),
    ("", ""),
    ("ab", ""),               # too short to trust
])
def test_normalize_name(raw, expected):
    assert ident.normalize_name(raw) == expected


def test_suggestions_match_hostname_and_pick_recent_survivor(tmp_path):
    async def go():
        database, service = await _setup(tmp_path)
        old = await database.upsert_device(MAC_A, name="", quota_mode=_db.QUOTA_DISABLED, fixed_gb=0.0)
        new = await database.upsert_device(MAC_B, name="", quota_mode=_db.QUOTA_DISABLED, fixed_gb=0.0)
        other = await database.upsert_device(MAC_C, name="", quota_mode=_db.QUOTA_DISABLED, fixed_gb=0.0)
        await database.touch_device_seen(MAC_A, hostname="Studio-Mac.local", now=1000.0)
        await database.touch_device_seen(MAC_B, hostname="studio mac", now=2000.0)
        await database.touch_device_seen(MAC_C, hostname="android", now=3000.0)
        sugg = await service.merge_suggestions()
        assert len(sugg) == 1
        assert sugg[0]["survivor_id"] == new.id
        assert sugg[0]["duplicate_id"] == old.id
        assert sugg[0]["matched_name"] == "studio-mac"
        assert other.id not in (sugg[0]["survivor_id"], sugg[0]["duplicate_id"])
    _run(go())


def test_touch_seen_never_erases_learned_name(tmp_path):
    async def go():
        database, _service = await _setup(tmp_path)
        dev = await database.upsert_device(MAC_A, name="x")
        await database.touch_device_seen(MAC_A, hostname="Studio-Mac", now=100.0)
        await database.touch_device_seen(MAC_A, hostname="", now=200.0)
        await database.touch_device_seen(MAC_A, hostname="*", now=300.0)
        row = await database.get_device(device_id=dev.id)
        assert row.hostname == "Studio-Mac"
        assert row.last_seen == 300.0
    _run(go())


# -- merge --------------------------------------------------------------------

def test_merge_preserves_usage_and_aliases_mac(tmp_path):
    async def go():
        database, service = await _setup(tmp_path)
        survivor = await database.upsert_device(MAC_A, name="Studio Mac")
        dup = await database.upsert_device(MAC_B, name="")
        today = datetime.date.today().isoformat()
        yesterday = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()
        await database.add_usage(survivor.id, today, 100, 200)
        await database.add_usage(dup.id, today, 10, 20)
        await database.add_usage(dup.id, yesterday, 1, 2)
        dup_user = dup.user_id
        result = await service.merge_devices(survivor.id, dup.id)
        assert result["merged_mac"] == MAC_B
        assert await database.get_device(device_id=dup.id) is None
        usage = await database.get_period_usage()
        assert usage[survivor.id] == {"up": 111, "down": 222}
        # duplicate's empty person shell removed, survivor's person intact
        assert result["removed_user_id"] == dup_user
        assert await database.get_user(dup_user) is None
        # alias resolves and touches the survivor, never re-registers
        resolved = await database.resolve_alias(MAC_B)
        assert resolved is not None and resolved.id == survivor.id
        await database.touch_device_seen(MAC_B, hostname="Studio-Mac", now=5000.0)
        row = await database.get_device(device_id=survivor.id)
        assert row.last_seen == 5000.0 and row.hostname == "Studio-Mac"
        # enforcement snapshot mirrors the survivor under the alias MAC
        await database.upsert_lease(MAC_B, "192.168.2.50", 24)
        snap = await service.snapshot_state()
        assert snap[MAC_B]["ip"] == "192.168.2.50"
        assert snap[MAC_B]["blocked"] == snap[MAC_A]["blocked"]
        assert snap[MAC_B]["allowance_gb"] == snap[MAC_A]["allowance_gb"]
    _run(go())


def test_merge_rejects_self_and_gateway(tmp_path):
    async def go():
        database, service = await _setup(tmp_path)
        dev = await database.upsert_device(MAC_A, name="x")
        with pytest.raises(ValueError):
            await service.merge_devices(dev.id, dev.id)
        gateway = next(d for d in await database.list_devices()
                       if d.mac == "00:00:00:00:00:00")
        with pytest.raises(ValueError):
            await service.merge_devices(dev.id, gateway.id)
    _run(go())


# -- archiving ------------------------------------------------------------------

def test_archive_stale_and_return_unarchives(tmp_path):
    async def go():
        database, service = await _setup(tmp_path)
        stale = await database.upsert_device(MAC_A, name="old")
        fresh = await database.upsert_device(MAC_B, name="new")
        now = time.time()
        await database.touch_device_seen(MAC_A, now=now - 40 * 86400)
        await database.touch_device_seen(MAC_B, now=now - 1 * 86400)
        assert await database.archive_stale_devices(30, now=now) == 1
        assert (await database.get_device(device_id=stale.id)).archived
        assert not (await database.get_device(device_id=fresh.id)).archived
        # a leased device is never archived, however old its stamp
        await database.upsert_lease(MAC_A, "192.168.2.60", 24)
        await database.update_device(stale.id, archived=0)
        assert await database.archive_stale_devices(30, now=now) == 0
        # returning (lease touch) un-archives
        await database.update_device(stale.id, archived=1)
        await database.touch_device_seen(MAC_A, now=now)
        assert not (await database.get_device(device_id=stale.id)).archived
        # settings round-trip + validation
        assert (await service.identity_settings())["archive_offline_days"] == 30
        await service.set_identity_settings({"archive_offline_days": 0})
        assert await service.archive_stale_devices() == 0
        with pytest.raises(ValueError):
            await service.set_identity_settings({"archive_offline_days": -1})
    _run(go())


# -- mDNS wire parsing ------------------------------------------------------------

def _name_wire(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        encoded = label.encode()
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def test_mdns_parse_ptr_srv_a_chain():
    instance = "Studio Mac._airplay._tcp.local"
    host = "studio-mac.local"
    answers = b""
    answers += _name_wire("_airplay._tcp.local") + struct.pack(">HHIH", 12, 1, 120, len(_name_wire(instance))) + _name_wire(instance)
    srv_rdata = struct.pack(">HHH", 0, 0, 7000) + _name_wire(host)
    answers += _name_wire(instance) + struct.pack(">HHIH", 33, 1, 120, len(srv_rdata)) + srv_rdata
    answers += _name_wire(host) + struct.pack(">HHIH", 1, 1, 120, 4) + bytes([192, 168, 2, 70])
    packet = struct.pack(">HHHHHH", 0, 0x8400, 0, 3, 0, 0) + answers
    assert ident.parse_mdns_response(packet) == {"192.168.2.70": "Studio Mac"}
    assert ident.parse_mdns_response(b"junk") == {}
    query = ident.build_mdns_query()
    assert struct.unpack(">HHHHHH", query[:12])[2] == len(ident.MDNS_SERVICES)


# -- API + display fixes ----------------------------------------------------------

def test_identity_api_and_disabled_mode(tmp_path):
    async def init():
        database, service = await _setup(tmp_path)
        dev = await database.upsert_device(MAC_A, name="Studio Mac")
        dup = await database.upsert_device(MAC_B, name="")
        await database.touch_device_seen(MAC_A, hostname="Studio-Mac", now=2000.0)
        await database.touch_device_seen(MAC_B, hostname="studio mac", now=1000.0)
        return database, service, dev, dup

    database, service, dev, dup = _run(init())
    app = create_app(database, service, SnapshotHolder())
    with TestClient(app) as c:
        assert c.post("/api/login", json={"password": "admin"}).status_code == 200
        r = c.get("/api/identity/suggestions")
        assert r.status_code == 200
        sugg = r.json()["suggestions"]
        assert len(sugg) == 1 and sugg[0]["survivor_id"] == dev.id
        r = c.post(f"/api/devices/{dev.id}/merge", json={"duplicate_id": dup.id})
        assert r.status_code == 200 and r.json()["ok"]
        assert c.get("/api/identity/suggestions").json()["suggestions"] == []
        # archive toggle + settings
        assert c.post(f"/api/devices/{dev.id}/archive",
                      json={"archived": True}).status_code == 200
        dash = c.get("/api/dashboard").json()
        view = next(x for u in dash["users"] for x in u["devices"]
                    if x["id"] == dev.id)
        assert view["archived"] is True
        assert view["hostname"] == "Studio-Mac"
        assert c.post("/api/identity/settings",
                      json={"archive_offline_days": 45}).json() == {
                          "archive_offline_days": 45}
        assert c.post("/api/identity/settings",
                      json={"archive_offline_days": -5}).status_code in (400, 422)
        # disabled quota mode is settable through the user PATCH (drawer option)
        user_id = dev.user_id
        r = c.patch(f"/api/users/{user_id}", json={"quota_mode": "disabled"})
        assert r.status_code == 200
        dash = c.get("/api/dashboard").json()
        user = next(u for u in dash["users"] if u["id"] == user_id)
        assert user["quota_mode"] == "disabled"
        assert user["allowance_gb"] == 0
