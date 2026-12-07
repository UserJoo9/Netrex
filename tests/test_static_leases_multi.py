"""Several static IP reservations for the same device.

Reserving a second IP for a device used to silently REPLACE its first one
(``static_leases.mac`` was the PRIMARY KEY), and the dashboard flipped between
the device's two addresses: the reservation overwrote the stored lease while
dnsmasq's lease file still held the old one, and with two lease lines for one
MAC "first line wins" depended on the file's line order. These tests pin the
fixed behaviour: reservations add up, the old table migrates in place, dnsmasq
gets a well-defined config, and the device keeps one stable IP.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import aiosqlite
import pytest

from core import config as cfg_mod
from quota import db as _db
from quota.dns_rules import render_tags
from tests import test_api as _api
from tests.test_api import _login

client = _api.client  # the API tests' TestClient fixture

MAC = "aa:bb:cc:dd:ee:10"


@pytest.fixture()
def loop():
    lp = asyncio.new_event_loop()
    asyncio.set_event_loop(lp)
    yield lp
    lp.close()


async def _open(path) -> _db.Database:
    d = _db.Database(str(path))
    await d.connect()
    return d


# -- DB -------------------------------------------------------------------------

def test_second_reservation_is_added_not_replacing(tmp_path, loop):
    async def go():
        d = await _open(tmp_path / "q.db")
        try:
            await d.set_static_lease(MAC, "192.168.2.110", "phone")
            await d.set_static_lease(MAC, "192.168.2.102", "phone")
            rows = await d.list_static_leases_for_mac(MAC)
            assert [r["ip"] for r in rows] == ["192.168.2.110", "192.168.2.102"]
            # the first reservation stays the primary
            assert (await d.get_static_lease(MAC))["ip"] == "192.168.2.110"
            # re-saving an IP the MAC holds updates it, no duplicate row
            await d.set_static_lease(MAC, "192.168.2.102", "phone", ip6="fd00::102")
            rows = await d.list_static_leases_for_mac(MAC)
            assert len(rows) == 2 and rows[1]["ip6"] == "fd00::102"
            # delete one IP only, then all
            assert await d.delete_static_lease(MAC, "192.168.2.110") is True
            assert [r["ip"] for r in await d.list_static_leases_for_mac(MAC)] == ["192.168.2.102"]
            assert (await d.get_static_lease(MAC))["ip"] == "192.168.2.102"
            assert await d.delete_static_lease(MAC) is True
            assert await d.list_static_leases_for_mac(MAC) == []
        finally:
            await d.close()
    loop.run_until_complete(go())


def test_reservation_does_not_overwrite_the_live_lease(tmp_path, loop):
    """The flip: an online device keeps the IP it really holds until it renews."""
    async def go():
        d = await _open(tmp_path / "q.db")
        try:
            await d.upsert_lease(MAC, "192.168.2.102", 24)
            await d.set_static_lease(MAC, "192.168.2.110")
            assert await d.get_ip_for_mac(MAC) == "192.168.2.102"
            # a device with no binding yet shows its reservation right away
            other = "aa:bb:cc:dd:ee:11"
            await d.set_static_lease(other, "192.168.2.111")
            assert await d.get_ip_for_mac(other) == "192.168.2.111"
        finally:
            await d.close()
    loop.run_until_complete(go())


def test_old_single_ip_table_is_migrated_in_place(tmp_path, loop):
    """An existing install (mac PRIMARY KEY) keeps every reservation and can
    then hold several per MAC. Running connect() again is a no-op."""
    path = tmp_path / "old.db"

    async def build_old():
        conn = await aiosqlite.connect(str(path))
        await conn.execute("""CREATE TABLE static_leases (
            mac TEXT PRIMARY KEY, ip TEXT NOT NULL UNIQUE,
            hostname TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL)""")
        await conn.execute(
            "INSERT INTO static_leases VALUES (?, ?, ?, ?)",
            (MAC, "192.168.2.110", "phone", 1.0))
        await conn.execute(
            "INSERT INTO static_leases VALUES (?, ?, ?, ?)",
            ("aa:bb:cc:dd:ee:20", "192.168.2.120", "tv", 2.0))
        await conn.commit()
        await conn.close()

    async def go():
        await build_old()
        for _ in range(2):  # second connect: already migrated, nothing changes
            d = await _open(path)
            try:
                rows = await d.list_static_leases()
                assert {(r["mac"], r["ip"], r["hostname"]) for r in rows} >= {
                    (MAC, "192.168.2.110", "phone"),
                    ("aa:bb:cc:dd:ee:20", "192.168.2.120", "tv")}
                assert all(r["ip6"] == "" for r in rows)
                await d.set_static_lease(MAC, "192.168.2.102")
                ips = [r["ip"] for r in await d.list_static_leases_for_mac(MAC)]
                assert ips == ["192.168.2.110", "192.168.2.102"]
                residue = await d._fetch_one(
                    "SELECT name FROM sqlite_master WHERE name='static_leases_old'")
                assert residue is None
            finally:
                await d.close()
    loop.run_until_complete(go())


def test_static_leases_by_mac_puts_primary_first():
    rows = [
        {"id": 5, "mac": MAC.upper(), "ip": "192.168.2.102"},
        {"id": 2, "mac": MAC, "ip": "192.168.2.110"},
        {"id": 3, "mac": "aa:bb:cc:dd:ee:20", "ip": "192.168.2.120"},
    ]
    grouped = _db.static_leases_by_mac(rows)
    assert [r["ip"] for r in grouped[MAC]] == ["192.168.2.110", "192.168.2.102"]


# -- dnsmasq rendering ------------------------------------------------------------

def test_render_tags_several_reservations_per_device():
    """Primary IPv4 (+ every IPv6) on the MAC's own line; each extra IPv4 is
    held under a client-id nobody sends, so dnsmasq never gives it to another
    device and never sees two same-subnet addresses for one MAC (undefined)."""
    dev = SimpleNamespace(id=7, mac=MAC)
    out = render_tags([dev], {
        MAC: [("192.168.2.110", "fd00::110"), ("192.168.2.102", "fd00::102")],
        "aa:bb:cc:dd:ee:20": [("192.168.2.120", ""), ("192.168.2.121", "")],
    })
    lines = out.splitlines()
    assert f"dhcp-host={MAC},set:qmdev7,192.168.2.110,[fd00::110],[fd00::102]" in lines
    assert "dhcp-host=aa:bb:cc:dd:ee:20,192.168.2.120" in lines
    assert "dhcp-host=id:qmhold-192.168.2.102,192.168.2.102" in lines
    assert "dhcp-host=id:qmhold-192.168.2.121,192.168.2.121" in lines
    # exactly one IPv4 per MAC line
    assert sum(1 for l in lines if l.startswith(f"dhcp-host={MAC}")) == 1
    assert not any("192.168.2.102" in l for l in lines if l.startswith(f"dhcp-host={MAC}"))


def test_render_tags_single_forms_unchanged():
    dev = SimpleNamespace(id=7, mac=MAC)
    out = render_tags([dev], {MAC: ("192.168.2.110", "fd00::110")})
    assert f"dhcp-host={MAC},set:qmdev7,192.168.2.110,[fd00::110]\n" in out
    assert "qmhold" not in out
    out = render_tags([dev], {MAC: [("192.168.2.110", "")]})
    assert f"dhcp-host={MAC},set:qmdev7,192.168.2.110\n" in out


def test_render_tags_never_writes_an_unsafe_extra_ip():
    dev = SimpleNamespace(id=7, mac=MAC)
    out = render_tags([dev], {MAC: [("192.168.2.110", ""), ("1.2.3.4\nserver=evil", "")]})
    assert "evil" not in out


# -- stable dashboard IP ------------------------------------------------------------

def test_pick_lease_ip_is_deterministic():
    from run import Gateway
    pick = Gateway._pick_lease_ip
    a = [(100, "192.168.2.102"), (200, "192.168.2.110")]
    for cands in (a, list(reversed(a))):
        # reserved IP wins (primary first) whatever the line order
        assert pick(cands, ["192.168.2.110"]) == "192.168.2.110"
        assert pick(cands, ["192.168.2.102", "192.168.2.110"]) == "192.168.2.102"
        # no reservation: the lease that expires last
        assert pick(cands, []) == "192.168.2.110"
    assert pick([(0, "192.168.2.5"), (999, "192.168.2.6")], []) == "192.168.2.5"
    assert pick([(5, "192.168.2.9")], ["192.168.2.1"]) == "192.168.2.9"


def _cfg(tmp_path) -> cfg_mod.Config:
    cfg = cfg_mod.Config()
    cfg.db_path = str(tmp_path / "data" / "smoke.db")
    cfg.log_file = str(tmp_path / "logs" / "smoke.log")
    cfg.dhcp.enable = False
    cfg.engine.enabled = False
    cfg.history.enabled = False
    cfg.updates.enabled = False
    return cfg


def _stop_maintenance(gw, loop) -> None:
    task = getattr(gw, "_maintenance_task", None)
    if task is not None:
        task.cancel()
        try:
            loop.run_until_complete(task)
        except (asyncio.CancelledError, Exception):  # noqa: BLE001
            pass


def test_two_lease_lines_for_one_mac_do_not_flip(tmp_path, loop):
    """dnsmasq's file lists the device twice (old dynamic lease + reserved
    one) in a changing order: the stored IP must stay the reserved one."""
    from run import Gateway

    cfg = _cfg(tmp_path)
    lease_file = tmp_path / "dnsmasq.leases"
    cfg.dhcp.lease_file = str(lease_file)
    gw = Gateway(cfg)
    loop.run_until_complete(gw.startup())
    _stop_maintenance(gw, loop)
    try:
        loop.run_until_complete(gw.database.set_static_lease(MAC, "192.168.2.110"))
        old = f"1730009000 {MAC} 192.168.2.102 phone *\n"
        new = f"1730000000 {MAC} 192.168.2.110 phone *\n"
        for text in (old + new, new + old, old + new):
            lease_file.write_text(text, encoding="utf-8")
            loop.run_until_complete(gw._sync_dnsmasq_leases())
            assert loop.run_until_complete(
                gw.database.get_ip_for_mac(MAC)) == "192.168.2.110"
    finally:
        loop.run_until_complete(gw.shutdown())


def test_every_reserved_ip_is_counted_as_the_device(tmp_path, loop):
    """Traffic from the device's extra reserved IP is counted/cut as that
    device (it is in the engine's ip->mac map), not left uncounted."""
    from run import Gateway

    cfg = _cfg(tmp_path)
    gw = Gateway(cfg)
    loop.run_until_complete(gw.startup())
    _stop_maintenance(gw, loop)
    try:
        db = gw.database
        loop.run_until_complete(db.upsert_lease(MAC, "192.168.2.110", 24))
        loop.run_until_complete(gw._persist_lease(MAC, "192.168.2.110"))
        loop.run_until_complete(db.set_static_lease(MAC, "192.168.2.110"))
        loop.run_until_complete(db.set_static_lease(MAC, "192.168.2.102", ip6="fd00::102"))
        loop.run_until_complete(gw._maintenance_tick())
        m = gw._last_ip_to_mac
        assert m.get("192.168.2.110") == MAC
        assert m.get("192.168.2.102") == MAC
        assert m.get("fd00::102") == MAC
    finally:
        loop.run_until_complete(gw.shutdown())


# -- API ------------------------------------------------------------------------------

def test_api_reserves_two_ips_for_one_device(client):
    c, _, _ = client
    _login(c)
    r = c.post("/api/devices", json={"mac": MAC, "name": "Phone"})
    assert r.status_code == 201
    r1 = c.post("/api/network/static-leases", json={"mac": MAC, "ip": "192.168.2.110"})
    assert r1.status_code == 200 and r1.json()["primary"] is True
    r2 = c.post("/api/network/static-leases", json={"mac": MAC, "ip": "192.168.2.102"})
    assert r2.status_code == 200
    body = r2.json()
    assert body["primary"] is False
    assert body["reserved_ips"] == ["192.168.2.110", "192.168.2.102"]

    rows = [l for l in c.get("/api/network/static-leases").json() if l["mac"] == MAC]
    assert {(l["ip"], l["primary"]) for l in rows} == {
        ("192.168.2.110", True), ("192.168.2.102", False)}

    # an IP held by this device still can't go to another one
    r3 = c.post("/api/network/static-leases",
                json={"mac": "aa:bb:cc:dd:ee:99", "ip": "192.168.2.102"})
    assert r3.status_code == 400

    # remove only one IP
    rd = c.delete(f"/api/network/static-leases/{MAC}", params={"ip": "192.168.2.110"})
    assert rd.status_code == 200 and rd.json()["ip"] == "192.168.2.110"
    rows = [l for l in c.get("/api/network/static-leases").json() if l["mac"] == MAC]
    assert [(l["ip"], l["primary"]) for l in rows] == [("192.168.2.102", True)]
    assert c.delete(f"/api/network/static-leases/{MAC}",
                    params={"ip": "192.168.2.110"}).status_code == 404
    assert c.delete(f"/api/network/static-leases/{MAC}",
                    params={"ip": "nope"}).status_code == 422


def test_api_same_ipv6_on_two_rows_of_one_device_is_rejected(client):
    c, _, _ = client
    _login(c)
    assert c.post("/api/network/static-leases", json={
        "mac": MAC, "ip": "192.168.2.110", "ip6": "fd00::1"}).status_code == 200
    r = c.post("/api/network/static-leases", json={
        "mac": MAC, "ip": "192.168.2.102", "ip6": "fd00::1"})
    assert r.status_code == 400
    # re-saving the same row with its own IPv6 is fine
    assert c.post("/api/network/static-leases", json={
        "mac": MAC, "ip": "192.168.2.110", "ip6": "fd00::1"}).status_code == 200
