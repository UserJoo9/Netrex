import json
import pytest

from quota.vpn_parser import (
    parse_vpn_link,
    generate_sing_box_config,
    validate_sing_box_config,
)
from quota.history_analytics import classify_domain, get_base_domain


def test_vless_reality_parser():
    uri = (
        "vless://a58463c6-8d2c-446d-af7b-094c00f70e86@141.95.67.238:10410"
        "?security=reality&sni=ea.com&fp=chrome"
        "&pbk=FoZ9E318eNFWUamdTGsUClliyx6pSR9OEFdHONzArgQ"
        "&sid=3c8df165d3&flow=xtls-rprx-vision#France-Reality"
    )
    name, proto, outbound = parse_vpn_link(uri)
    assert name == "France-Reality"
    assert proto == "vless"
    assert outbound["server"] == "141.95.67.238"
    assert outbound["server_port"] == 10410
    assert outbound["uuid"] == "a58463c6-8d2c-446d-af7b-094c00f70e86"
    assert outbound["flow"] == "xtls-rprx-vision"
    assert outbound["tls"]["enabled"] is True
    assert outbound["tls"]["server_name"] == "ea.com"
    assert outbound["tls"]["reality"]["public_key"] == "FoZ9E318eNFWUamdTGsUClliyx6pSR9OEFdHONzArgQ"
    assert outbound["tls"]["reality"]["short_id"] == "3c8df165d3"
    assert outbound["tls"]["utls"]["fingerprint"] == "chrome"

    cfg = generate_sing_box_config(outbound)
    assert cfg["inbounds"][0]["interface_name"] == "quota-vpn"
    assert cfg["inbounds"][0]["auto_route"] is True
    assert cfg["experimental"]["clash_api"]["external_controller"] == "127.0.0.1:9090"

    # DNS must route through local dnsmasq (127.0.0.1:53) so ad-blocker & parental rules apply
    dns_servers = cfg["dns"]["servers"]
    assert any(s.get("server") == "127.0.0.1" and s.get("server_port") == 53 for s in dns_servers)

    # Route rules must direct private LAN IPs to "direct" outbound while public traffic (including upstream DNS) goes to proxy-out
    route_rules = cfg["route"]["rules"]
    assert any("192.168.0.0/16" in r.get("ip_cidr", []) and r.get("outbound") == "direct" for r in route_rules)
    assert not any(r.get("port") == 53 and r.get("outbound") == "direct" for r in route_rules)

    valid, err = validate_sing_box_config(cfg)
    assert valid is True
    assert err == ""


def test_vmess_parser():
    # vmess:// with base64 json
    uri = (
        "vmess://eyJhZGQiOiIxLjIuMy40IiwicG9ydCI6IjQ0MyIsImlkIjoiYTU4NDYzYzYtOGQyYy00NDZkLWFmN2ItMDk0YzAwZjcwZTg2"
        "IiwiYWlkIjowLCJzY3kiOiJhdXRvIiwibmV0Ijoid3MiLCJob3N0IjoiZXhhbXBsZS5jb20iLCJwYXRoIjoiL3dzIiwidGxzIjoidGxzIiwicHMiOiJUZXN0Vk1lc3MifQ=="
    )
    name, proto, outbound = parse_vpn_link(uri)
    assert name == "TestVMess"
    assert proto == "vmess"
    assert outbound["server"] == "1.2.3.4"
    assert outbound["server_port"] == 443
    assert outbound["uuid"] == "a58463c6-8d2c-446d-af7b-094c00f70e86"
    assert outbound["transport"]["type"] == "ws"
    assert outbound["transport"]["path"] == "/ws"

    cfg = generate_sing_box_config(outbound)
    valid, err = validate_sing_box_config(cfg)
    assert valid is True


def test_trojan_parser():
    uri = "trojan://mypassword@9.8.7.6:443?sni=trojan.example.com#TrojanNode"
    name, proto, outbound = parse_vpn_link(uri)
    assert name == "TrojanNode"
    assert proto == "trojan"
    assert outbound["password"] == "mypassword"
    assert outbound["server"] == "9.8.7.6"
    assert outbound["tls"]["server_name"] == "trojan.example.com"


def test_shadowsocks_parser():
    # ss://base64(method:password)@server:port#name
    # aes-128-gcm:secretpass -> YWVzLTEyOC1nY206c2VjcmV0cGFzcw==
    uri = "ss://WVlaLTEyOC1nY206c2VjcmV0cGFzcw==@1.2.3.4:8388#MySSNode"
    name, proto, outbound = parse_vpn_link(uri)
    assert name == "MySSNode"
    assert proto == "shadowsocks"
    assert outbound["server"] == "1.2.3.4"
    assert outbound["server_port"] == 8388


def test_invalid_link_raises():
    with pytest.raises(ValueError, match="Unsupported link protocol"):
        parse_vpn_link("http://example.com")


def test_history_classifier():
    assert classify_domain("rr3---sn-vgqsrn7e.googlevideo.com")[0] == "YouTube"
    assert classify_domain("static.xx.fbcdn.net")[0] == "Facebook"
    assert classify_domain("web.whatsapp.com")[0] == "WhatsApp"
    assert classify_domain("v16-webapp-prime.tiktok.com")[0] == "TikTok"
    assert classify_domain("chatgpt.com")[0] == "ChatGPT / AI"
    assert get_base_domain("sub.domain.co.uk") == "domain.co.uk"
    assert get_base_domain("portal.quota.com.eg") == "quota.com.eg"
    assert get_base_domain("api.github.com") == "github.com"


def test_vpn_api_endpoints(tmp_path):
    from datetime import datetime
    from zoneinfo import ZoneInfo
    from fastapi.testclient import TestClient
    from api.app import create_app
    from quota import db as _db
    from quota.service import QuotaService
    from quota.engine import SnapshotHolder

    TZ = ZoneInfo("Africa/Cairo")
    database = _db.Database(tmp_path / "vpn_api.db")
    service = QuotaService(database, timezone="Africa/Cairo",
                           clock=lambda: datetime(2026, 8, 15, 12, 0, tzinfo=TZ))
    holder = SnapshotHolder()

    import asyncio
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.run_until_complete(database.connect())

    app = create_app(database=database, service=service, holder=holder)
    c = TestClient(app)

    # Login
    r_login = c.post("/api/login", json={"password": "admin"})
    assert r_login.status_code == 200

    # 1. Check VPN status initially
    r = c.get("/api/vpn/status")
    assert r.status_code == 200
    st = r.json()
    assert st["state"] == "disconnected"
    assert st["active_node_id"] is None

    # 2. Add a VPN Node
    vless_uri = (
        "vless://a58463c6-8d2c-446d-af7b-094c00f70e86@141.95.67.238:10410"
        "?security=reality&sni=ea.com&fp=chrome"
        "&pbk=FoZ9E318eNFWUamdTGsUClliyx6pSR9OEFdHONzArgQ"
        "&sid=3c8df165d3&flow=xtls-rprx-vision#MyVlessNode"
    )
    r = c.post("/api/vpn/nodes", json={"raw": vless_uri, "name": "CustomNodeName"})
    assert r.status_code == 201
    node = r.json()
    assert node["name"] == "CustomNodeName"
    assert node["protocol"] == "vless"
    node_id = node["id"]

    # 3. List VPN nodes
    r = c.get("/api/vpn/nodes")
    assert r.status_code == 200
    nodes = r.json()
    assert len(nodes) == 1
    assert nodes[0]["id"] == node_id

    # 4. Check routing rules
    r = c.get("/api/vpn/routing")
    assert r.status_code == 200
    routing = r.json()
    assert "users" in routing
    assert "devices" in routing

    # 5. Set routing rule
    r = c.post("/api/vpn/routing", json={"target_type": "user", "target_id": 1, "route_vpn": False})
    assert r.status_code == 200
    assert r.json()["route_vpn"] is False

    # 6. Delete VPN node
    r = c.delete(f"/api/vpn/nodes/{node_id}")
    assert r.status_code == 200
    assert r.json()["deleted"] is True

    # Check list is empty
    r = c.get("/api/vpn/nodes")
    assert len(r.json()) == 0


def test_history_analytics_endpoint(tmp_path):
    from datetime import datetime
    from zoneinfo import ZoneInfo
    from fastapi.testclient import TestClient
    from api.app import create_app
    from quota import db as _db
    from quota.service import QuotaService
    from quota.engine import SnapshotHolder

    TZ = ZoneInfo("Africa/Cairo")
    database = _db.Database(tmp_path / "hist_api.db")
    service = QuotaService(database, timezone="Africa/Cairo",
                           clock=lambda: datetime(2026, 8, 15, 12, 0, tzinfo=TZ))
    holder = SnapshotHolder()

    import asyncio
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.run_until_complete(database.connect())

    # Add a device and some mock dns history
    async def seed_data():
        dev = await database.upsert_device("aa:bb:cc:dd:ee:01", name="Tester Phone")
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
        rows = [
            (dev.id, now_str, "r2---sn-vgqsrn7e.googlevideo.com", 25),
            (dev.id, now_str, "web.whatsapp.com", 15),
            (dev.id, now_str, "news.bbc.co.uk", 10),
        ]
        await database.batch_add_dns_history(rows)
        return dev

    dev = loop.run_until_complete(seed_data())

    app = create_app(database=database, service=service, holder=holder)
    c = TestClient(app)
    c.post("/api/login", json={"password": "admin"})

    r = c.get(f"/api/history/{dev.id}/analytics?hours=24")
    assert r.status_code == 200
    data = r.json()
    assert data["total_queries"] >= 50
    apps = [a["name"] for a in data["top_apps"]]
    assert "YouTube" in apps
    assert "WhatsApp" in apps
    websites = [w["domain"] for w in data["top_websites"]]
    assert "bbc.co.uk" in websites


def test_user_vless_tls_link():
    uri = (
        "vless://8689fa6b-c467-4d46-b2f1-b6d6e062c938@yax.ddns.net:443"
        "?alpn=h2%2Chttp%2F1.1&encryption=none"
        "&fm=%7B%22tcp%22%3A%5B%7B%22settings%22%3A%7B%22delays%22%3A%5B%5D%2C%22lengths%22%3A%5B%22100-200%22%5D%2C%22maxSplit%22%3A%22300-400%22%2C%22packets%22%3A%22tlshello%22%7D%2C%22type%22%3A%22fragment%22%7D%5D%7D"
        "&fp=chrome&security=tls&sni=www.speedtest.net&type=tcp#main"
    )
    name, proto, outbound = parse_vpn_link(uri)
    assert name == "main"
    assert proto == "vless"
    assert outbound["server"] == "yax.ddns.net"
    assert outbound["server_port"] == 443
    assert outbound["tls"]["enabled"] is True
    assert outbound["tls"]["server_name"] == "www.speedtest.net"

    cfg = generate_sing_box_config(outbound)
    valid, err = validate_sing_box_config(cfg)
    assert valid is True, f"Validation failed: {err}"
    assert err == ""


def test_allow_insecure_sing_box_config():
    uri = "vless://8689fa6b-c467-4d46-b2f1-b6d6e062c938@1.1.1.1:443?security=tls&sni=example.com#test"
    _, _, outbound = parse_vpn_link(uri)
    cfg_secure = generate_sing_box_config(outbound, allow_insecure=False)
    assert cfg_secure["outbounds"][0]["tls"].get("insecure") is not True

    cfg_insecure = generate_sing_box_config(outbound, allow_insecure=True)
    assert cfg_insecure["outbounds"][0]["tls"]["insecure"] is True


def test_vpn_node_patch_and_delete(tmp_path):
    import asyncio
    from fastapi.testclient import TestClient
    from api.app import create_app
    from quota import db as _db
    from quota.service import QuotaService
    from quota.engine import SnapshotHolder

    database = _db.Database(tmp_path / "test_patch.db")
    service = QuotaService(database)
    holder = SnapshotHolder()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.run_until_complete(database.connect())

    app = create_app(database=database, service=service, holder=holder)
    client = TestClient(app)
    client.post("/api/login", json={"password": "admin"})

    # 1. Create a node
    uri = "vless://8689fa6b-c467-4d46-b2f1-b6d6e062c938@1.1.1.1:443?security=tls&sni=example.com#NodeOriginal"
    r = client.post("/api/vpn/nodes", json={"raw": uri})
    assert r.status_code == 201
    node_id = r.json()["id"]
    assert r.json()["name"] == "NodeOriginal"

    # 2. Patch name only
    r = client.patch(f"/api/vpn/nodes/{node_id}", json={"name": "Renamed Node"})
    assert r.status_code == 200
    assert r.json()["name"] == "Renamed Node"

    # 3. Patch raw configuration
    uri2 = "vless://11111111-2222-3333-4444-555555555555@2.2.2.2:443?security=tls&sni=other.com#UpdatedLink"
    r = client.patch(f"/api/vpn/nodes/{node_id}", json={"raw": uri2})
    assert r.status_code == 200
    assert "2.2.2.2" in r.json()["config_json"]

    # 3b. Patch structured fields (server, port, uuid, sni, flow, transport)
    r = client.patch(f"/api/vpn/nodes/{node_id}", json={
        "name": "youssef-laptop",
        "server": "yax.ddns.net",
        "server_port": 443,
        "uuid": "2dbd2d69-bd7b-4ad2-872b-61991c421eba",
        "sni": "www.speedtest.net",
        "flow": "xtls-rprx-vision",
        "transport": "TCP",
    })
    assert r.status_code == 200
    cfg = json.loads(r.json()["config_json"])
    assert cfg["server"] == "yax.ddns.net"
    assert cfg["server_port"] == 443
    assert cfg["uuid"] == "2dbd2d69-bd7b-4ad2-872b-61991c421eba"
    assert cfg["flow"] == "xtls-rprx-vision"
    assert cfg["tls"]["server_name"] == "www.speedtest.net"

    # 4. Delete node
    r = client.delete(f"/api/vpn/nodes/{node_id}")
    assert r.status_code == 200
    assert r.json()["deleted"] is True

    # Check it's gone
    r = client.get("/api/vpn/nodes")
    assert not any(n["id"] == node_id for n in r.json())


def test_vpn_settings_endpoint(tmp_path):
    import asyncio
    from fastapi.testclient import TestClient
    from api.app import create_app
    from quota import db as _db
    from quota.service import QuotaService
    from quota.engine import SnapshotHolder

    database = _db.Database(tmp_path / "test_settings.db")
    service = QuotaService(database)
    holder = SnapshotHolder()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.run_until_complete(database.connect())

    app = create_app(database=database, service=service, holder=holder)
    client = TestClient(app)
    client.post("/api/login", json={"password": "admin"})

    # Default is false
    r = client.get("/api/vpn/settings")
    assert r.status_code == 200
    assert r.json()["allow_insecure"] is False

    # Turn on
    r = client.post("/api/vpn/settings", json={"allow_insecure": True})
    assert r.status_code == 200
    assert r.json()["allow_insecure"] is True

    # Verify persisted
    r = client.get("/api/vpn/settings")
    assert r.json()["allow_insecure"] is True


def test_vpn_connect_disconnect_persists_vpn_share(tmp_path):
    import asyncio
    from quota import db as _db
    from quota.vpn_manager import VpnManager

    database = _db.Database(tmp_path / "test_mgr.db")
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.run_until_complete(database.connect())

    mgr = VpnManager(db=database)

    # Initial state: vpn_share_enabled should be 0
    st = loop.run_until_complete(database.get_setting("vpn_share_enabled", "0"))
    assert st == "0"

    # Simulate connect setting persistence
    async def sim_connect():
        await database.set_setting("vpn_share_enabled", "1")
        await database.set_setting("vpn_share_interface", "quota-vpn")
        await database.set_setting("vpn_allow_insecure", "1")
    loop.run_until_complete(sim_connect())

    assert loop.run_until_complete(database.get_setting("vpn_share_enabled", "0")) == "1"
    assert loop.run_until_complete(database.get_setting("vpn_share_interface", "")) == "quota-vpn"

    # Disconnect
    loop.run_until_complete(mgr.disconnect())
    assert loop.run_until_complete(database.get_setting("vpn_share_enabled", "0")) == "0"
    assert loop.run_until_complete(database.get_setting("vpn_share_interface", "")) == ""




def test_generated_singbox_resolves_server_name_via_system_dns():
    """The VPN server's hostname must resolve through the system resolver — nothing
    listens on 127.0.0.1:53, so routing it there gave REFUSED and no internet."""
    from quota.vpn_parser import generate_sing_box_config
    cfg = generate_sing_box_config({"type": "vless", "server": "x.example", "server_port": 443})
    assert cfg["dns"]["final"] == "direct-dns"
    assert {r["server"] for r in cfg["dns"]["rules"]} == {"direct-dns"}
    assert cfg["route"]["default_domain_resolver"] == "direct-dns"


def test_server_hostname_is_pinned_to_ip_keeping_sni_and_host():
    """The VPN server's DDNS name is resolved before the TUN exists; the name
    stays as SNI / WS Host so TLS + CDN setups still match."""
    from quota.vpn_parser import pin_server_hostnames
    cfg = {"outbounds": [
        {"type": "vless", "tag": "proxy-out", "server": "yax.ddns.net",
         "tls": {"enabled": True}, "transport": {"type": "ws"}},
        {"type": "direct", "tag": "direct"}]}
    pin_server_hostnames(cfg, resolver=lambda h: "195.110.58.167")
    ob = cfg["outbounds"][0]
    assert ob["server"] == "195.110.58.167"
    assert ob["tls"]["server_name"] == "yax.ddns.net"
    assert ob["transport"]["headers"]["Host"] == "yax.ddns.net"


def test_pinning_keeps_explicit_sni_ips_and_failed_lookups():
    # Behaviour change (P0-3, Phase 2): a failed lookup now RAISES instead of
    # warn-and-continue, so the gone.example leg is asserted as a raise here
    # (and in test_pin_server_hostnames_raises_on_unresolvable). The IP +
    # explicit-SNI legs below are unchanged.
    from quota.vpn_parser import PinError, pin_server_hostnames
    cfg = {"outbounds": [
        {"type": "vless", "server": "a.example", "tls": {"server_name": "front.example"}},
        {"type": "vless", "server": "1.2.3.4"}]}
    pin_server_hostnames(cfg, resolver=lambda h: "9.9.9.9" if h == "a.example" else None)
    a, b = cfg["outbounds"]
    assert a["server"] == "9.9.9.9" and a["tls"]["server_name"] == "front.example"
    assert b["server"] == "1.2.3.4"
    with pytest.raises(PinError, match="gone.example"):
        pin_server_hostnames({"outbounds": [{"type": "vless", "server": "gone.example"}]},
                             resolver=lambda h: None)

# ---------------------------------------------------------------------------
# Phase 2 (P0-2 + P0-3): "Connected" only after verification.
# Red tests, written before the fix. They FAIL on the pre-fix head because
# connect() reports CONNECTED on process-alive alone and pinning warns
# instead of failing. Helpers follow the repo's fake-injection convention:
# a stub sing-box script (monkeypatched find_sing_box_binary), a fake Clash
# HTTP server on 127.0.0.1:9090, a fake /sys/class/net tree + fake `run`
# for the TUN check, and stubbed probe methods on the manager instance.
# ---------------------------------------------------------------------------

import asyncio as _asyncio
import socket as _socket
import threading as _threading
from http.server import BaseHTTPRequestHandler as _BaseHTTPRequestHandler
from http.server import ThreadingHTTPServer as _ThreadingHTTPServer
from types import SimpleNamespace as _SimpleNamespace

from quota import db as _db2
from quota.vpn_manager import VpnManager as _VpnManager
import quota.vpn_manager as _vm
from quota.vpn_parser import pin_server_hostnames as _orig_pin


def _phase2_loop():
    loop = _asyncio.new_event_loop()
    _asyncio.set_event_loop(loop)
    return loop


def _phase2_stub_sing_box(tmp_path):
    script = tmp_path / "sing-box"
    script.write_text("#!/bin/sh\nif [ \"$1\" = \"check\" ]; then exit 0; fi\nexec sleep 120\n")
    script.chmod(0o755)
    return str(script)


def _phase2_make_node(loop, tmp_path, db_name, server, node_name="node"):
    database = _db2.Database(tmp_path / db_name)
    loop.run_until_complete(database.connect())
    outbound = {
        "type": "vless", "tag": "proxy-out", "server": server, "server_port": 443,
        "uuid": "a58463c6-8d2c-446d-af7b-094c00f70e86",
        "tls": {"enabled": True, "server_name": "example.com"},
    }
    node = loop.run_until_complete(
        database.create_vpn_node(node_name, "vless", "", json.dumps(outbound)))
    return database, node


class _FakeClash:
    """Minimal Clash control-plane stand-in on 127.0.0.1:9090."""

    def __init__(self):
        self.up = True
        self.payload = {"downloadTotal": 0, "uploadTotal": 0, "connections": []}
        self._srv = None
        self._thread = None

    def __enter__(self):
        state = self

        class Handler(_BaseHTTPRequestHandler):
            def do_GET(self):
                if not state.up:
                    self.send_response(503)
                    self.end_headers()
                    return
                body = json.dumps(state.payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self._srv = _ThreadingHTTPServer(("127.0.0.1", 9090), Handler)
        self._thread = _threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._srv.shutdown()
        self._srv.server_close()
        return False


def _phase2_fake_tun(mgr, tmp_path, up=True):
    """Fake the TUN gate: sysfs operstate + `ip addr show` output."""
    sysdir = tmp_path / "sys" / "quota-vpn"
    sysdir.mkdir(parents=True, exist_ok=True)
    (sysdir / "operstate").write_text("up" if up else "down")
    addr_out = (
        "2: quota-vpn: <POINTOPOINT,MULTICAST,UP,LOWER_UP> mtu 1400\n"
        "    inet 172.19.0.1/30 scope global quota-vpn\n"
    ) if up else ""
    mgr._sysfs_root = str(tmp_path / "sys")
    mgr._run = lambda argv, **kw: _SimpleNamespace(returncode=0, stdout=addr_out, stderr="")


async def _phase2_probe_ok(target, timeout=10.0):
    return True, "HTTP 204"


async def _phase2_probe_fail(target, timeout=10.0):
    return False, f"no response from {target} in {timeout}s"


def _phase2_setup(loop, tmp_path, monkeypatch, server, db_name="p2.db"):
    database, node = _phase2_make_node(loop, tmp_path, db_name, server)
    mgr = _VpnManager(db=database)
    monkeypatch.setattr(_vm, "find_sing_box_binary", lambda: _phase2_stub_sing_box(tmp_path))
    _phase2_fake_tun(mgr, tmp_path, up=True)
    return database, node, mgr


def _phase2_cleanup(loop, mgr):
    try:
        loop.run_until_complete(mgr.disconnect())
    except Exception:
        pass
    try:
        for task in _asyncio.all_tasks(loop):
            if not task.done():
                task.cancel()
        loop.run_until_complete(_asyncio.sleep(0))
    except Exception:
        pass


def test_connect_wrong_credentials_never_shows_connected(tmp_path, monkeypatch):
    """P0-2 reproduction: live stub sing-box + Clash 200 with zero traffic +
    failing tunnel probe must NOT report Connected."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4")
    mgr._probe_tunnel = _phase2_probe_fail
    mgr._probe_mixed_in = _phase2_probe_fail
    try:
        with _FakeClash():
            ok, msg = loop.run_until_complete(mgr.connect(node.id))
            assert ok is False
            assert mgr.state == "error"
            assert "tunnel-probe" in mgr.last_error
            assert loop.run_until_complete(mgr.get_status()).state != "connected"
            assert loop.run_until_complete(database.get_setting("vpn_share_enabled", "0")) == "0"
            assert loop.run_until_complete(database.get_setting("vpn_auto_connect", "0")) == "0"
            assert mgr._proc is None
    finally:
        _phase2_cleanup(loop, mgr)


def test_connect_unresolvable_hostname_fails_before_spawn(tmp_path, monkeypatch):
    """P0-3 reproduction: unresolvable server hostname fails before sing-box
    is spawned, naming the hostname."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "gone.example")
    monkeypatch.setattr(_vm, "pin_server_hostnames",
                        lambda cfg: _orig_pin(cfg, resolver=lambda h: None))
    mgr._probe_tunnel = _phase2_probe_ok
    mgr._probe_mixed_in = _phase2_probe_ok
    try:
        with _FakeClash():
            ok, msg = loop.run_until_complete(mgr.connect(node.id))
            assert ok is False
            assert "gone.example" in mgr.last_error
            assert mgr._proc is None
            assert mgr.state == "error"
    finally:
        _phase2_cleanup(loop, mgr)


def test_pin_server_hostnames_raises_on_unresolvable():
    """Pinning raises a dedicated error naming the unresolvable hostname —
    for ANY proxy outbound, not just proxy-out."""
    from quota.vpn_parser import PinError, pin_server_hostnames
    cfg = {"outbounds": [
        {"type": "vless", "tag": "proxy-out", "server": "yax.ddns.net"},
        {"type": "vless", "tag": "second-out", "server": "gone.example"}]}
    with pytest.raises(PinError, match="gone.example"):
        pin_server_hostnames(cfg, resolver=lambda h: "1.2.3.4" if h == "yax.ddns.net" else None)


def test_connect_succeeds_when_probe_passes(tmp_path, monkeypatch):
    """Happy-path guard: a verified tunnel reports Connected and persists
    the share settings (guards against over-strict verification)."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4")
    mgr._probe_tunnel = _phase2_probe_ok
    mgr._probe_mixed_in = _phase2_probe_ok
    try:
        with _FakeClash():
            ok, msg = loop.run_until_complete(mgr.connect(node.id))
            assert ok is True
            assert mgr.state == "connected"
            assert loop.run_until_complete(mgr.get_status()).state == "connected"
            assert loop.run_until_complete(database.get_setting("vpn_share_enabled", "0")) == "1"
            assert loop.run_until_complete(database.get_setting("vpn_share_interface", "")) == "quota-vpn"
            assert loop.run_until_complete(database.get_setting("vpn_active_node_id", "")) == str(node.id)
            assert loop.run_until_complete(database.get_setting("vpn_auto_connect", "0")) == "1"
    finally:
        _phase2_cleanup(loop, mgr)


def test_monitor_demotes_connected_when_clash_api_down(tmp_path, monkeypatch):
    """Regression for the CONNECTING->CONNECTED promotion: a verified tunnel
    whose Clash control plane goes dark for 3 polls is demoted to ERROR."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4")
    mgr._probe_tunnel = _phase2_probe_ok
    mgr._probe_mixed_in = _phase2_probe_ok
    try:
        with _FakeClash() as clash:
            ok, _ = loop.run_until_complete(mgr.connect(node.id))
            assert ok is True
            assert mgr.state == "connected"
            clash.up = False
            demoted = False
            for _ in range(80):
                loop.run_until_complete(_asyncio.sleep(0.25))
                if mgr.state == "error":
                    demoted = True
                    break
            assert demoted, "monitor did not demote CONNECTED after Clash went down"
            assert mgr.last_error, "demotion must set last_error"
            assert "Clash" in mgr.last_error
    finally:
        _phase2_cleanup(loop, mgr)


def test_tcp_ping_is_not_verification(tmp_path, monkeypatch):
    """A reachable TCP port (what the Ping button measures) is reachability,
    not a working tunnel: probe failure still means not Connected."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4")
    mgr._probe_tunnel = _phase2_probe_fail
    mgr._probe_mixed_in = _phase2_probe_fail
    listener = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
    listener.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    port = listener.getsockname()[1]
    try:
        with _FakeClash():
            ping_ms = loop.run_until_complete(mgr.ping_node("127.0.0.1", port))
            assert ping_ms > 0, "setup: the TCP port must be reachable for this test"
            ok, _ = loop.run_until_complete(mgr.connect(node.id))
            assert ok is False
            assert mgr.state == "error"
            assert loop.run_until_complete(mgr.get_status()).state != "connected"
    finally:
        listener.close()
        _phase2_cleanup(loop, mgr)


def test_failed_connect_clears_stale_auto_connect(tmp_path, monkeypatch):
    """A failed (re-)connect must not leave stale auto-connect/share settings
    from a previous good session behind."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4")
    mgr._probe_tunnel = _phase2_probe_fail
    mgr._probe_mixed_in = _phase2_probe_fail
    loop.run_until_complete(database.set_setting("vpn_share_enabled", "1"))
    loop.run_until_complete(database.set_setting("vpn_share_interface", "quota-vpn"))
    loop.run_until_complete(database.set_setting("vpn_active_node_id", str(node.id)))
    loop.run_until_complete(database.set_setting("vpn_auto_connect", "1"))
    try:
        with _FakeClash():
            ok, _ = loop.run_until_complete(mgr.connect(node.id))
            assert ok is False
            assert loop.run_until_complete(database.get_setting("vpn_auto_connect", "0")) == "0"
            assert loop.run_until_complete(database.get_setting("vpn_share_enabled", "0")) == "0"
            assert loop.run_until_complete(database.get_setting("vpn_active_node_id", "")) == ""
            assert loop.run_until_complete(database.get_setting("vpn_share_interface", "")) == ""
    finally:
        _phase2_cleanup(loop, mgr)


def test_verification_failure_schedules_no_reconnect(tmp_path, monkeypatch):
    """A verification failure must not schedule an auto-reconnect — otherwise
    a broken node is replayed forever (and boot auto-restore replays it too)."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4")
    mgr._probe_tunnel = _phase2_probe_fail
    mgr._probe_mixed_in = _phase2_probe_fail
    try:
        with _FakeClash():
            ok, _ = loop.run_until_complete(mgr.connect(node.id))
            assert ok is False
            assert mgr.state == "error"
            task = getattr(mgr, "_reconnect_task", None)
            assert task is None or task.done()
            loop.run_until_complete(_asyncio.sleep(4))
            assert mgr.state == "error"
    finally:
        _phase2_cleanup(loop, mgr)
