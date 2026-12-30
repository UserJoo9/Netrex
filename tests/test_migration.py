"""Server migration: crypto, discovery parsing, probes, bundle, standby gate,
and a full in-process pairing + take-over between two managers."""

from __future__ import annotations

import asyncio
import json
import socket
import sqlite3
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.exceptions import InvalidTag

from quota.migration import bundle as B
from quota.migration import crypto as C
from quota.migration import discovery as D
from quota.migration import hostnet as H
from quota.migration import manager as M
from quota.migration import probes as P
from quota.migration.identity import (ROLE_ACTIVE, ROLE_STANDBY, IdentityStore,
                                      db_has_data, installed_at_display, public_raw)


# -- helpers ------------------------------------------------------------------------
def make_db(path: Path, *, people: int = 2) -> None:
    con = sqlite3.connect(str(path))
    con.executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE devices (id INTEGER PRIMARY KEY, mac TEXT UNIQUE NOT NULL, name TEXT,
                              created_at REAL NOT NULL DEFAULT 0);
        CREATE TABLE static_leases (id INTEGER PRIMARY KEY, mac TEXT NOT NULL, ip TEXT NOT NULL UNIQUE,
                                    ip6 TEXT NOT NULL DEFAULT '', hostname TEXT NOT NULL DEFAULT '',
                                    created_at REAL NOT NULL DEFAULT 0);
        CREATE TABLE usage_daily (device_id INTEGER, date TEXT, up_bytes INTEGER, down_bytes INTEGER);
        CREATE TABLE events (id INTEGER PRIMARY KEY, ts REAL, level TEXT, message TEXT);
        CREATE TABLE dns_history (id INTEGER PRIMARY KEY, q TEXT);
        CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
    """)
    con.execute("INSERT INTO devices (mac, name) VALUES ('00:00:00:00:00:00', 'Gateway box')")
    for i in range(people):
        con.execute("INSERT INTO users (name) VALUES (?)", (f"user{i}",))
        con.execute("INSERT INTO devices (mac, name) VALUES (?, ?)", (f"aa:bb:cc:00:00:0{i}", f"dev{i}"))
    con.execute("INSERT INTO static_leases (mac, ip) VALUES ('aa:bb:cc:00:00:00', '192.168.2.50')")
    con.execute("INSERT INTO usage_daily VALUES (2, '2026-12-01', 10, 5000)")
    con.executemany("INSERT INTO settings VALUES (?, ?)", [
        ("admin_password", "hash"), ("session_token", "secret-token"), ("wan_if", "eth9"),
        ("totp_secret", "ABC")])
    con.commit()
    con.close()


def count(db: Path, table: str) -> int:
    con = sqlite3.connect(str(db))
    try:
        return con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        con.close()


# -- crypto ---------------------------------------------------------------------------
def _pair(mitm: bool = False):
    new_id, old_id = b"N" * 32, b"O" * 32
    en, eo = C.Ephemeral.new(), C.Ephemeral.new()
    em = C.Ephemeral.new()
    # the new box derives with what it RECEIVED as the old box's key (maybe the attacker's)
    seen_by_new = em.pub if mitm else eo.pub
    sn = C.derive(en, seen_by_new, new_id_pub=new_id, old_id_pub=old_id, new_eph_pub=en.pub,
                  old_eph_pub=seen_by_new, new_nonce=en.nonce, old_nonce=eo.nonce)
    so = C.derive(eo, en.pub, new_id_pub=new_id, old_id_pub=old_id, new_eph_pub=en.pub,
                  old_eph_pub=eo.pub, new_nonce=en.nonce, old_nonce=eo.nonce)
    return sn, so


def test_both_boxes_derive_the_same_code_and_key():
    sn, so = _pair()
    assert sn.code == so.code and len(sn.code) == 8 and sn.code.isdigit()
    assert sn.key == so.key and sn.session_id == so.session_id


def test_man_in_the_middle_gets_a_different_code():
    sn, so = _pair(mitm=True)
    assert sn.code != so.code and sn.key != so.key


def test_code_typing_is_forgiving_but_exact():
    assert C.codes_match("12345678", "1234-5678")
    assert C.codes_match("12345678", " 1234 5678 ")
    assert not C.codes_match("12345678", "1234-5679")
    assert C.format_code("12345678") == "1234-5678"


def test_commitment_binds_key_and_nonce():
    e = C.Ephemeral.new()
    c = C.commitment(e.pub, e.nonce)
    assert c == C.commitment(e.pub, e.nonce)
    assert c != C.commitment(C.Ephemeral.new().pub, e.nonce)


def test_sealer_refuses_replay_reorder_and_other_sessions():
    _, so = _pair()
    a = C.Sealer(so.key, so.session_id, b"O")
    b = C.Sealer(so.key, so.session_id, b"N")
    f1, f2 = a.seal(b"one"), a.seal(b"two")
    assert b.open(f1, b"O") == b"one"
    with pytest.raises(InvalidTag):
        b.open(f1, b"O")                      # replay
    c = C.Sealer(so.key, so.session_id, b"N")
    with pytest.raises(InvalidTag):
        c.open(f2, b"O")                      # out of order
    other = C.Sealer(so.key, b"x" * 16, b"N")
    with pytest.raises(InvalidTag):
        other.open(f1, b"O")                  # another session


# -- discovery -----------------------------------------------------------------------------
@pytest.fixture
def store(tmp_path):
    s = IdentityStore(tmp_path / "box", tmp_path / "box" / "quota.db")
    s.load()
    return s


def _hello(store, **over) -> bytes:
    svc = D.DiscoveryService(store, lambda: {"version": "0.6.1", "pair_port": 47821, "serving": True})
    msg = json.loads(svc._message("hello"))
    if over:
        msg.update(over)
    return json.dumps(msg).encode()


def test_discovery_accepts_signed_messages(store):
    m = D.parse_message(_hello(store))
    assert m and m["type"] == "hello" and m["key_fp"] == store.fingerprint()
    assert m["serving"] is True and m["pair_port"] == 47821


@pytest.mark.parametrize("raw", [b"", b"garbage", b"{}", b"x" * 2000,
                                 json.dumps({"proto": "other/1", "type": "hello"}).encode()])
def test_discovery_rejects_junk(raw):
    assert D.parse_message(raw) is None


def test_discovery_rejects_tampered_fields(store):
    assert D.parse_message(_hello(store, epoch=99)) is None          # signature no longer matches
    assert D.parse_message(_hello(store, role="active", serving=False)) is None


def test_discovery_never_uses_wan_or_tunnel_interfaces():
    out = json.dumps([
        {"ifname": "lo", "ifindex": 1, "flags": ["LOOPBACK"], "addr_info": []},
        {"ifname": "eth0", "ifindex": 2, "flags": [], "addr_info": [{"family": "inet", "local": "192.168.1.110", "prefixlen": 24}]},
        {"ifname": "ppp0", "ifindex": 3, "flags": [], "addr_info": [{"family": "inet", "local": "41.1.1.1", "prefixlen": 32}]},
        {"ifname": "tailscale0", "ifindex": 4, "flags": [], "addr_info": []},
        {"ifname": "quota-vpn", "ifindex": 5, "flags": [], "addr_info": []},
    ])
    names = [i.name for i in D.lan_interfaces(lambda argv: (0, out))]
    assert names == ["eth0"]


# -- probes --------------------------------------------------------------------------------
def _offer_frame(xid: int, server: str = "192.168.2.1", yiaddr: str = "192.168.2.150",
                 msg_type: int = 2) -> bytes:
    bootp = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 2, 1, 6, 0, xid, 0, 0x8000,
                        b"\0" * 4, socket.inet_aton(yiaddr), b"\0" * 4, b"\0" * 4,
                        b"\0" * 16, b"\0" * 64, b"\0" * 128)
    opts = P._MAGIC + bytes([53, 1, msg_type, 54, 4]) + socket.inet_aton(server) + b"\xff"
    payload = bootp + opts
    udp = struct.pack("!HHHH", 67, 68, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     socket.inet_aton(server), b"\xff" * 4)
    return b"\xff" * 6 + bytes.fromhex("aabbccddeeff") + struct.pack("!H", 0x0800) + ip + udp


def test_dhcp_offer_parsing():
    o = P.parse_offer(_offer_frame(0x1234), 0x1234)
    assert o and o.server_ip == "192.168.2.1" and o.offered_ip == "192.168.2.150"
    assert o.server_mac == "aa:bb:cc:dd:ee:ff"
    assert P.parse_offer(_offer_frame(0x1234), 0x9999) is None        # someone else's xid
    assert P.parse_offer(_offer_frame(0x1234, msg_type=5), 0x1234) is None   # ACK, not OFFER
    assert P.parse_offer(b"\x00" * 60, 0x1234) is None


def test_dhcp_discover_frame_is_well_formed():
    f = P.build_discover("aa:bb:cc:dd:ee:ff", 0x42)
    assert f[:6] == b"\xff" * 6 and f[12:14] == b"\x08\x00"
    ip = f[14:34]
    assert P._checksum(ip) == 0                                       # valid IPv4 header checksum
    assert struct.unpack("!HH", f[34:38]) == (68, 67)


# -- identity ------------------------------------------------------------------------------
def test_fresh_box_takes_the_callers_role(tmp_path):
    s = IdentityStore(tmp_path, tmp_path / "quota.db")
    ident = s.load(default_role=ROLE_STANDBY)
    assert s.created_now and ident.role == ROLE_STANDBY
    s2 = IdentityStore(tmp_path, tmp_path / "quota.db")
    assert s2.load(default_role=ROLE_ACTIVE).role == ROLE_STANDBY      # persisted, not re-decided
    assert s2.fingerprint() == s.fingerprint()


def test_upgrade_of_a_running_install_stays_active(tmp_path):
    make_db(tmp_path / "quota.db")
    assert db_has_data(tmp_path / "quota.db")
    s = IdentityStore(tmp_path, tmp_path / "quota.db")
    assert s.load(default_role=ROLE_STANDBY).role == ROLE_ACTIVE


def test_unbelievable_install_dates_are_hidden():
    assert installed_at_display("2019-01-01T00:00:00+00:00") == ""
    assert installed_at_display("2026-11-01T00:00:00+00:00").startswith("2026")


# -- bundle ----------------------------------------------------------------------------------
def test_bundle_round_trip_moves_everything_but_machine_state(tmp_path):
    src = tmp_path / "old.db"
    make_db(src, people=3)
    leases = tmp_path / "old.leases"
    leases.write_text("1796774843 aa:bb:cc:00:00:01 192.168.2.105 phone *\n")
    cfg_old = tmp_path / "old.yaml"
    cfg_old.write_text("db_path: /old/quota.db\ndhcp:\n  interface: eth0\n  uplink_ip: 192.168.1.110\n"
                       "  gateway_ip: 192.168.2.1\nbundle:\n  total_gb: 140\n")
    blob = B.build_bundle(B.BundleSource(db_path=str(src), config_path=str(cfg_old),
                                         lease_file=str(leases)))
    staged = B.stage_bundle(blob, tmp_path / "staging")
    assert staged.summary["users"] == 3 and staged.summary["devices"] == 4
    assert staged.warnings == []
    new_db = tmp_path / "new" / "quota.db"
    new_db.parent.mkdir()
    make_db(new_db, people=0)
    cfg_new = tmp_path / "new.yaml"
    cfg_new.write_text("db_path: /new/quota.db\ndhcp:\n  interface: enp3s0\n  uplink_ip: 192.168.1.120\n")
    new_leases = tmp_path / "new.leases"
    done = B.install_staged(staged, db_path=new_db, config_path=str(cfg_new), lease_file=str(new_leases))
    assert set(done) == {"db", "config", "leases"}
    assert count(new_db, "users") == 3 and count(new_db, "static_leases") == 1
    assert count(new_db, "usage_daily") == 1
    con = sqlite3.connect(str(new_db))
    keys = {k for (k,) in con.execute("SELECT key FROM settings")}
    con.close()
    assert "admin_password" in keys and "totp_secret" in keys
    assert "session_token" not in keys and "wan_if" not in keys          # per-machine
    merged = cfg_new.read_text()
    assert "enp3s0" in merged and "/new/quota.db" in merged and "192.168.1.120" in merged
    assert "eth0" not in merged and "192.168.1.110" not in merged
    assert "total_gb: 140" in merged and "gateway_ip: 192.168.2.1" in merged
    assert new_leases.read_text().startswith("1796774843")
    assert list((new_db.parent / "backups").glob("quota-before-takeover-*.db"))


def test_tampered_bundle_is_refused(tmp_path):
    src = tmp_path / "old.db"
    make_db(src)
    blob = bytearray(B.build_bundle(B.BundleSource(db_path=str(src))))
    blob[len(blob) // 2] ^= 0xFF
    with pytest.raises(B.BundleError):
        B.stage_bundle(bytes(blob), tmp_path / "staging")


def test_bad_identifiers_are_reported_not_silently_imported(tmp_path):
    src = tmp_path / "old.db"
    make_db(src)
    con = sqlite3.connect(str(src))
    con.execute("INSERT INTO devices (mac, name) VALUES ('not-a-mac', 'x')")
    con.commit()
    con.close()
    staged = B.stage_bundle(B.build_bundle(B.BundleSource(db_path=str(src))), tmp_path / "s")
    assert any("not-a-mac" in w for w in staged.warnings)


# -- host network ------------------------------------------------------------------------------
class FakeHost:
    def __init__(self, has_ip=True):
        self.calls: list[str] = []
        self.has_ip = has_ip

    def __call__(self, argv):
        cmd = " ".join(argv)
        self.calls.append(cmd)
        if argv[:2] == ["ip", "-o"]:
            return 0, (" inet 192.168.2.1/24 " if self.has_ip else "")
        if argv[:3] == ["ip", "addr", "del"]:
            self.has_ip = False
        if argv[:3] == ["ip", "addr", "add"]:
            self.has_ip = True
        return 0, ""


def _hostnet(tmp_path, fake):
    return H.HostNetwork(lan_iface="lan0", gateway_ip="192.168.2.1", topology="wan",
                         standby_fragment=str(tmp_path / "quota-standby.conf"),
                         dnsmasq_restart="restart-dnsmasq", dnsmasq_check="check-dnsmasq",
                         ppp_start="ppp-start", ppp_stop="ppp-stop", run=fake)


def test_release_turns_dhcp_off_before_dropping_the_address(tmp_path, monkeypatch):
    fake = FakeHost()
    hn = _hostnet(tmp_path, fake)
    hn.release()
    order = [c for c in fake.calls if c in ("restart-dnsmasq", "ppp-stop") or c.startswith("ip addr del")]
    assert order == ["restart-dnsmasq", "ppp-stop", "ip addr del 192.168.2.1/24 dev lan0"]
    assert "no-dhcp-interface=lan0" in (tmp_path / "quota-standby.conf").read_text()


def test_take_refuses_an_address_someone_still_answers_for(tmp_path, monkeypatch):
    fake = FakeHost(has_ip=False)
    hn = _hostnet(tmp_path, fake)
    monkeypatch.setattr(P, "arp_probe", lambda iface, ip, **k: "de:ad:be:ef:00:01")
    ok, steps = hn.take()
    assert not ok and "de:ad:be:ef:00:01" in steps[-1]
    assert not any(c.startswith("ip addr add") for c in fake.calls)


def test_take_adds_address_then_dhcp_then_pppoe(tmp_path, monkeypatch):
    fake = FakeHost(has_ip=False)
    hn = _hostnet(tmp_path, fake)
    hn.write_standby_fragment()
    monkeypatch.setattr(P, "arp_probe", lambda iface, ip, **k: "")
    monkeypatch.setattr(P, "gratuitous_arp", lambda iface, ip, **k: True)
    ok, _ = hn.take()
    assert ok and not (tmp_path / "quota-standby.conf").exists()
    order = [c for c in fake.calls if c.startswith("ip addr add") or c in ("restart-dnsmasq", "ppp-start")]
    assert order == ["ip addr add 192.168.2.1/24 dev lan0", "restart-dnsmasq", "ppp-start"]


# -- the run.py gate ------------------------------------------------------------------------------
def test_standby_gateway_applies_nothing():
    import run as runmod
    gw = runmod.Gateway.__new__(runmod.Gateway)
    gw.migration = SimpleNamespace(may_serve=lambda: False)
    assert gw._standby()
    # both return before touching any subsystem (the object has none)
    asyncio.run(gw.startup_subsystems())
    asyncio.run(gw._maintenance_tick())
    gw.migration = SimpleNamespace(may_serve=lambda: True)
    assert not gw._standby()


# -- end to end: two managers on localhost ------------------------------------------------------
class Box:
    def __init__(self, tmp: Path, name: str, *, active: bool, people: int, port: int):
        self.dir = tmp / name
        self.dir.mkdir()
        self.db = self.dir / "quota.db"
        make_db(self.db, people=people)
        self.cfgfile = self.dir / "config.yaml"
        self.cfgfile.write_text(f"db_path: {self.db}\ndhcp:\n  interface: lan0\n")
        self.leases = self.dir / "dnsmasq.leases"
        self.leases.write_text(f"1 aa:bb:cc:00:00:01 192.168.2.10{port % 10} {name} *\n")
        self.store = IdentityStore(self.dir, self.db)
        self.store.load(default_role=ROLE_ACTIVE if active else ROLE_STANDBY)
        self.store.identity.role_choice = "serve"      # this box has been set up
        if not active:
            self.store.set_role(ROLE_STANDBY)
        self.fake = FakeHost(has_ip=active)
        hn = _hostnet(self.dir, self.fake)
        hn.topology = "lan"
        self.restarted = False
        cfg = SimpleNamespace(db_path=str(self.db),
                              dhcp=SimpleNamespace(lease_file=str(self.leases), router_ip=""))
        self.mgr = M.MigrationManager(cfg, config_path=str(self.cfgfile), store=self.store,
                                      hostnet=hn, version="0.6.1", pair_port=port,
                                      disco_port=port + 100, health_cmd="true",
                                      on_restart=self._restart)
        self.mgr.hostnet.dhcp_running = lambda: True

    def _restart(self):
        self.restarted = True


async def _wait(cond, timeout=10.0):
    for _ in range(int(timeout / 0.05)):
        if cond():
            return
        await asyncio.sleep(0.05)
    raise AssertionError("timed out")


def test_full_takeover_between_two_boxes(tmp_path, monkeypatch):
    monkeypatch.setattr(P, "arp_probe", lambda iface, ip, **k: "")
    monkeypatch.setattr(P, "gratuitous_arp", lambda iface, ip, **k: True)
    monkeypatch.setattr(P, "dhcp_probe", lambda iface, **k: [])

    async def scenario():
        old = Box(tmp_path, "old", active=True, people=3, port=48821)
        new = Box(tmp_path, "new", active=False, people=0, port=48822)
        await old.mgr.start()
        await new.mgr.start()
        try:
            await new.mgr.connect(addr="127.0.0.1", port=48821)
            await _wait(lambda: old.mgr.session and old.mgr.session.state == "code_shown"
                        and new.mgr.session.state == "enter_code")
            code = old.mgr.status()["session"]["code"]
            await new.mgr.submit_code(code)
            await _wait(lambda: old.mgr.session.state == "awaiting_approval")
            await old.mgr.approve()
            await _wait(lambda: new.mgr.session.state == "ready")
            await new.mgr.takeover()
            await _wait(lambda: new.restarted)
            # old box let go of the network, new box has the data and the next epoch
            assert old.store.identity.role == ROLE_STANDBY and old.mgr.frozen
            assert any(c.startswith("ip addr del") for c in old.fake.calls)
            assert count(new.db, "users") == 3
            assert new.store.identity.role == ROLE_ACTIVE and new.store.identity.epoch == 2
            assert new.store.identity.network_id == old.store.identity.network_id
            assert new.leases.read_text().split()[3] == "old"
            # "after the restart": take the network, check health, report back
            ok, _ = new.mgr.take_network_now()
            assert ok
            await new.mgr.finish_takeover()
            await _wait(lambda: old.mgr.session.state == "moved")
            assert new.mgr.session.state == "done" and not new.store.identity.takeover
        finally:
            await new.mgr.stop()
            await old.mgr.stop()

    asyncio.run(scenario())


def test_wrong_code_ends_pairing_and_counts_towards_lockout(tmp_path):
    async def scenario():
        old = Box(tmp_path, "old", active=True, people=1, port=48831)
        new = Box(tmp_path, "new", active=False, people=0, port=48832)
        await old.mgr.start()
        await new.mgr.start()
        try:
            await new.mgr.connect(addr="127.0.0.1", port=48831)
            await _wait(lambda: new.mgr.session.state == "enter_code")
            real = old.mgr.session.code
            wrong = f"{(int(real) + 1) % 10**8:08d}"
            await new.mgr.submit_code(wrong)
            await _wait(lambda: new.mgr.session.state == "failed")
            await _wait(lambda: old.mgr.session.state == "failed")
            assert "wrong code" in new.mgr.session.error
            assert len(old.mgr._failed) == 1
            assert old.store.identity.role == ROLE_ACTIVE and not old.mgr.frozen
            assert count(new.db, "users") == 0
        finally:
            await new.mgr.stop()
            await old.mgr.stop()

    asyncio.run(scenario())


def test_failed_health_check_gives_the_network_back(tmp_path, monkeypatch):
    monkeypatch.setattr(P, "arp_probe", lambda iface, ip, **k: "")
    monkeypatch.setattr(P, "gratuitous_arp", lambda iface, ip, **k: True)
    monkeypatch.setattr(P, "dhcp_probe", lambda iface, **k: [])

    async def scenario():
        old = Box(tmp_path, "old", active=True, people=2, port=48841)
        new = Box(tmp_path, "new", active=False, people=0, port=48842)
        new.mgr.health_cmd = "false"                       # uplink "dead" on the new box
        monkeypatch.setattr(M, "HEALTH_WAIT", 30.0)
        await old.mgr.start()
        await new.mgr.start()
        try:
            await new.mgr.connect(addr="127.0.0.1", port=48841)
            await _wait(lambda: old.mgr.session and old.mgr.session.state == "code_shown")
            await new.mgr.submit_code(old.mgr.session.code)
            await _wait(lambda: old.mgr.session.state == "awaiting_approval")
            await old.mgr.approve()
            await _wait(lambda: new.mgr.session.state == "ready")
            await new.mgr.takeover()
            await _wait(lambda: new.restarted)
            new.mgr.take_network_now()

            async def fast_health():
                return ["uplink not answering"]
            new.mgr._health_check = fast_health
            await new.mgr.finish_takeover()
            await _wait(lambda: old.mgr.session.state == "rolled_back")
            assert old.store.identity.role == ROLE_ACTIVE and not old.mgr.frozen
            assert new.store.identity.role == ROLE_STANDBY
            assert new.mgr.session.state == "failed"
        finally:
            await new.mgr.stop()
            await old.mgr.stop()

    asyncio.run(scenario())


def test_identity_key_never_travels(tmp_path):
    old = tmp_path / "o.db"
    make_db(old)
    blob = B.build_bundle(B.BundleSource(db_path=str(old)))
    s = IdentityStore(tmp_path / "id", tmp_path / "id" / "quota.db")
    s.load()
    assert public_raw(s.key()) not in blob


# -- API: edits are frozen while the last copy is being taken ----------------------------------
def test_api_refuses_edits_while_moving(tmp_path):
    from datetime import datetime
    from fastapi.testclient import TestClient
    from api.app import create_app
    from quota import db as _db
    from quota.engine import SnapshotHolder
    from quota.service import QuotaService

    loop = asyncio.new_event_loop()
    database = _db.Database(tmp_path / "api.db")
    loop.run_until_complete(database.connect())
    service = QuotaService(database, timezone="Africa/Cairo", clock=lambda: datetime(2026, 8, 15, 12, 0))
    mig = SimpleNamespace(frozen=False, status=lambda: {"session": None})
    app = create_app(database, service, SnapshotHolder(), migration=mig)
    try:
        with TestClient(app) as c:
            assert c.post("/api/login", json={"password": "admin"}).status_code == 200
            assert c.post("/api/users", json={"name": "before"}).status_code != 423
            mig.frozen = True
            r = c.post("/api/users", json={"name": "during"})
            assert r.status_code == 423
            assert c.get("/api/users").status_code == 200          # reading still works
            assert c.get("/api/migration").status_code == 200
            assert c.post("/api/login", json={"password": "admin"}).status_code == 200
    finally:
        loop.run_until_complete(database.close())
        loop.close()


def test_standby_box_never_repairs_the_network():
    import run as runmod
    gw = SimpleNamespace(migration=SimpleNamespace(may_serve=lambda: False),
                         engine=SimpleNamespace(available=True),
                         _net_problems=lambda: ["nat", "engine"],
                         _startup_self_heal=lambda *a: (_ for _ in ()).throw(AssertionError("healed")))
    assert runmod.Gateway._network_heal(gw, "manual") == []
