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


def _phase2_fake_tun(mgr, tmp_path, up=True, operstate=None):
    """Fake the TUN gate: sysfs operstate + `ip addr show` output."""
    sysdir = tmp_path / "sys" / "quota-vpn"
    sysdir.mkdir(parents=True, exist_ok=True)
    (sysdir / "operstate").write_text(operstate or ("up" if up else "down"))
    addr_out = (
        "2: quota-vpn: <POINTOPOINT,MULTICAST,UP,LOWER_UP> mtu 1400\n"
        "    inet 172.19.0.1/30 scope global quota-vpn\n"
    ) if up else ""
    mgr._sysfs_root = str(tmp_path / "sys")
    mgr._run = lambda argv, **kw: _SimpleNamespace(returncode=0, stdout=addr_out, stderr="")


async def _phase2_probe_ok(target, timeout=10.0, **kwargs):
    return True, "HTTP 204"


async def _phase2_probe_fail(target, timeout=10.0, **kwargs):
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


def test_monitor_demotes_connected_when_clash_payload_malformed(tmp_path, monkeypatch):
    """L-80-1: a 200 response with a malformed Clash payload (non-numeric
    downloadTotal -> int() raises inside _process_clash_data) must count as
    a Clash miss, not loop forever with the miss counter frozen — after 3
    bad polls the tunnel demotes to ERROR."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4")
    mgr._probe_tunnel = _phase2_probe_ok
    mgr._probe_mixed_in = _phase2_probe_ok
    try:
        with _FakeClash() as clash:
            ok, _ = loop.run_until_complete(mgr.connect(node.id))
            assert ok is True
            assert mgr.state == "connected"
            clash.payload = {"downloadTotal": "not-a-number", "uploadTotal": 0, "connections": []}
            demoted = False
            for _ in range(80):
                loop.run_until_complete(_asyncio.sleep(0.25))
                if mgr.state == "error":
                    demoted = True
                    break
            assert demoted, "monitor did not demote CONNECTED after 3 malformed Clash payloads"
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


def test_failed_connect_keeps_saved_settings(tmp_path, monkeypatch):
    """Maintainer override 2026-12-03 (replaces the old clears-settings
    behaviour): a failed (re-)connect must NOT clear the admin's saved
    auto-connect/share settings — a temporary outage must not silently
    disable the saved setup. Only the error state is recorded: state
    error, last_error set, sing-box killed, nothing new persisted."""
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
            assert mgr.state == "error"
            assert mgr.last_error, "failure must record last_error"
            assert mgr._proc is None, "sing-box must be killed on failure"
            assert loop.run_until_complete(database.get_setting("vpn_auto_connect", "0")) == "1"
            assert loop.run_until_complete(database.get_setting("vpn_share_enabled", "0")) == "1"
            assert loop.run_until_complete(database.get_setting("vpn_active_node_id", "")) == str(node.id)
            assert loop.run_until_complete(database.get_setting("vpn_share_interface", "")) == "quota-vpn"
    finally:
        _phase2_cleanup(loop, mgr)


def test_persist_failure_reports_persist_not_spawn(tmp_path, monkeypatch):
    """L-80-3: a DB failure while persisting share settings after a verified
    tunnel must be reported as check 'persist' — not mislabelled 'spawn' /
    'Launch failed' — and the state must be ERROR, never CONNECTED (fail
    closed: sing-box killed, no CONNECTED with unwritten settings)."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4")
    mgr._probe_tunnel = _phase2_probe_ok
    mgr._probe_mixed_in = _phase2_probe_ok

    async def _failing_set_setting(*args, **kwargs):
        raise RuntimeError("simulated DB failure during persist")

    try:
        with _FakeClash():
            mgr.db.set_setting = _failing_set_setting
            ok, _ = loop.run_until_complete(mgr.connect(node.id))
            assert ok is False
            assert mgr.state == "error"
            assert "persist" in mgr.last_error, mgr.last_error
            assert "spawn" not in mgr.last_error, mgr.last_error
            assert "Launch failed" not in mgr.last_error, mgr.last_error
            assert mgr._proc is None, "sing-box must be killed on persist failure"
    finally:
        _phase2_cleanup(loop, mgr)


async def _probe_primary_fail_fallback_ok(target, timeout=10.0, **kwargs):
    """Second-host probe stub: the primary target is unreachable, the
    fallback (cp.cloudflare.com) answers."""
    if target == _vm.DNS_CHECK_TARGET:
        return True, "HTTP 204"
    return False, f"no response from {target} in {timeout}s"


def test_probe_tries_second_host_before_failing(tmp_path, monkeypatch):
    """Maintainer fix 2026-12-03: gate 4 tries the primary probe target
    first, then the fallback https://cp.cloudflare.com/generate_204,
    before declaring failure — both inside the shared 30 s budget.
    Primary down + fallback up -> connect succeeds; both down ->
    (False, ...) with BOTH targets named in last_error."""
    # Leg 1: primary unreachable, fallback reachable -> connect succeeds.
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4")
    mgr._probe_tunnel = _probe_primary_fail_fallback_ok
    mgr._probe_mixed_in = _phase2_probe_fail
    try:
        with _FakeClash():
            ok, _ = loop.run_until_complete(mgr.connect(node.id))
            assert ok is True, mgr.last_error
            assert mgr.state == "connected"
    finally:
        _phase2_cleanup(loop, mgr)
    # Leg 2: both unreachable -> failure naming both targets tried.
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4")
    mgr._probe_tunnel = _phase2_probe_fail
    mgr._probe_mixed_in = _phase2_probe_fail
    try:
        with _FakeClash():
            ok, _ = loop.run_until_complete(mgr.connect(node.id))
            assert ok is False
            assert mgr.state == "error"
            assert "connectivitycheck.gstatic.com" in mgr.last_error, mgr.last_error
            assert "cp.cloudflare.com" in mgr.last_error, mgr.last_error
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

# ---------------------------------------------------------------------------
# Phase 2 fix pass (review findings T1-T7): red tests first. Each test below
# FAILS on the pre-fix head 8a198cf and passes after the fix.
# ---------------------------------------------------------------------------

import inspect as _inspect
import ssl as _ssl
import time as _time


async def _fix_probe_dns_fail(target, timeout=10.0, **kwargs):
    """Transport probe passes, DNS-through-tunnel check fails (T2)."""
    if kwargs.get("fresh_dns") or target == _vm.DNS_CHECK_TARGET:
        return False, "DNS resolution failed for cp.cloudflare.com: no IPv4 address"
    return True, "HTTP 204"


def test_dns_through_tunnel_failure_fails_connect(tmp_path, monkeypatch):
    """T2: TUN up + transport probe passing but DNS resolution failing must
    fail connect() with state error and a last_error naming the DNS check."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4")
    mgr._probe_tunnel = _fix_probe_dns_fail
    try:
        with _FakeClash():
            ok, _ = loop.run_until_complete(mgr.connect(node.id))
            assert ok is False
            assert mgr.state == "error"
            assert "dns-through-tunnel" in mgr.last_error
            assert "DNS" in mgr.last_error
            assert loop.run_until_complete(database.get_setting("vpn_share_enabled", "0")) == "0"
    finally:
        _phase2_cleanup(loop, mgr)


def test_auto_reconnect_recovers_after_verified_drop(tmp_path, monkeypatch):
    """T1(a): verified connect -> Clash down -> demoted to ERROR with a
    reconnect scheduled -> Clash back -> connected again within ~15 s.
    (Pre-fix: connect() cancels its own reconnect task, so the state stays
    disconnected/error and attempts stick at 1.)"""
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
            for _ in range(60):
                loop.run_until_complete(_asyncio.sleep(0.25))
                if mgr.state == "error":
                    demoted = True
                    break
            assert demoted, "monitor did not demote CONNECTED after Clash went down"
            assert mgr._reconnect_attempts >= 1, "no reconnect was scheduled after demotion"
            clash.up = True
            recovered = False
            for _ in range(60):
                loop.run_until_complete(_asyncio.sleep(0.25))
                if mgr.state == "connected":
                    recovered = True
                    break
            assert recovered, "auto-reconnect did not restore connected within ~15 s"
            assert mgr._verified is True
    finally:
        _phase2_cleanup(loop, mgr)


def test_failed_reconnect_leaves_error_state(tmp_path, monkeypatch):
    """T1(b): a reconnect attempt that fails verification must leave state
    error (not disconnected) — the CancelledError must not clobber the
    error signal."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4")
    mgr._probe_tunnel = _phase2_probe_ok
    mgr._probe_mixed_in = _phase2_probe_ok
    try:
        with _FakeClash() as clash:
            ok, _ = loop.run_until_complete(mgr.connect(node.id))
            assert ok is True
            clash.up = False
            demoted = False
            for _ in range(60):
                loop.run_until_complete(_asyncio.sleep(0.25))
                if mgr.state == "error":
                    demoted = True
                    break
            assert demoted, "monitor did not demote CONNECTED after Clash went down"
            # The tunnel is back up for gates 1-3, but the probe now fails.
            clash.up = True
            mgr._probe_tunnel = _phase2_probe_fail
            mgr._probe_mixed_in = _phase2_probe_fail
            # Follow-up 2026-12-05 (maintainer): a failed attempt chains the
            # next backoff rung (same capped ladder) instead of stopping —
            # wait for the chain to advance past the first scheduled attempt.
            chained = False
            for _ in range(60):
                loop.run_until_complete(_asyncio.sleep(0.25))
                if mgr._reconnect_attempts >= 2:
                    chained = True
                    break
            assert chained, "failed reconnect did not schedule the next backoff rung within ~15 s"
            assert mgr.state == "error", f"failed reconnect left state {mgr.state!r}, expected 'error'"
            assert "tunnel-probe" in mgr.last_error
            task = getattr(mgr, "_reconnect_task", None)
            assert task is not None and not task.done(), \
                "no follow-up reconnect attempt pending after a failed attempt"
    finally:
        _phase2_cleanup(loop, mgr)


def test_boot_auto_restore_retries_with_backoff_then_succeeds(tmp_path, monkeypatch):
    """Follow-up 2026-12-05 (maintainer, PR #80): a failed boot-time
    auto_restore schedules the same capped, backed-off reconnect (3 s
    doubling to 60 s, 5 attempts), re-checking vpn_auto_connect before
    each try. Leg 1: the probe fails twice, then succeeds -> the gateway
    comes back up on its own. Leg 2 (fresh manager): vpn_auto_connect
    flipped off mid-retry -> no further attempt is made."""
    # -- Leg 1: fail twice, then succeed. ---------------------------------
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4",
                                        db_name="boot1.db")
    mgr._probe_tunnel = _phase2_probe_fail
    mgr._probe_mixed_in = _phase2_probe_fail
    try:
        with _FakeClash():
            loop.run_until_complete(database.set_setting("vpn_auto_connect", "1"))
            loop.run_until_complete(database.set_setting("vpn_active_node_id", str(node.id)))
            loop.run_until_complete(mgr.auto_restore())
            assert mgr.state == "error", f"boot connect unexpectedly left state {mgr.state!r}"
            assert mgr._reconnect_attempts == 1, \
                "failed boot auto_restore did not schedule a reconnect"
            # Retry 1 (after 3 s) must run, fail, and CHAIN the next rung.
            chained = False
            for _ in range(60):
                loop.run_until_complete(_asyncio.sleep(0.25))
                if mgr._reconnect_attempts >= 2:
                    chained = True
                    break
            assert chained, "boot retry 1 never ran / did not chain the next rung within ~15 s"
            # The ISP is back: retry 2 (after 6 s) must succeed.
            mgr._probe_tunnel = _phase2_probe_ok
            mgr._probe_mixed_in = _phase2_probe_ok
            recovered = False
            for _ in range(80):
                loop.run_until_complete(_asyncio.sleep(0.25))
                if mgr.state == "connected":
                    recovered = True
                    break
            assert recovered, "boot auto-reconnect did not restore connected within ~20 s"
            assert mgr._verified is True
            assert mgr._reconnect_attempts == 0, \
                "verified connect did not reset the reconnect counter"
    finally:
        _phase2_cleanup(loop, mgr)
    # -- Leg 2: auto-connect flipped off mid-retry stops the chain. --------
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4",
                                        db_name="boot2.db")
    calls: list[str] = []

    async def _counting_probe(target, timeout=10.0, **kwargs):
        calls.append(target)
        return await _phase2_probe_fail(target, timeout, **kwargs)

    mgr._probe_tunnel = _counting_probe
    mgr._probe_mixed_in = _phase2_probe_fail
    try:
        with _FakeClash():
            loop.run_until_complete(database.set_setting("vpn_auto_connect", "1"))
            loop.run_until_complete(database.set_setting("vpn_active_node_id", str(node.id)))
            loop.run_until_complete(mgr.auto_restore())
            assert mgr.state == "error"
            assert mgr._reconnect_attempts == 1, \
                "failed boot auto_restore did not schedule a reconnect"
            before = len(calls)
            assert before > 0, "boot connect never probed the tunnel"
            # Admin turns auto-connect off while the 3 s retry is pending.
            loop.run_until_complete(database.set_setting("vpn_auto_connect", "0"))
            for _ in range(20):
                loop.run_until_complete(_asyncio.sleep(0.25))
            assert len(calls) == before, \
                f"reconnect attempted after auto-connect was turned off ({before} -> {len(calls)} probe calls)"
            assert mgr.state == "error"
            assert mgr._reconnect_attempts == 1, \
                "a cancelled retry still advanced the reconnect counter"
    finally:
        _phase2_cleanup(loop, mgr)


def test_connect_total_wall_clock_within_shared_budget(tmp_path, monkeypatch):
    """T3: the 30 s budget must start at connect() entry. With a 5 s budget
    and pinning eating 4.5 s, a TUN gate that would take 5 s on its own must
    fail at the shared deadline (~5 s total), not at 4.5 + 5 = 9.5 s."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "slow.example")
    mgr.verify_budget = 5.0
    _phase2_fake_tun(mgr, tmp_path, up=False)

    def _slow_pin(cfg):
        _time.sleep(4.5)
        return _orig_pin(cfg, resolver=lambda h: "1.2.3.4")

    monkeypatch.setattr(_vm, "pin_server_hostnames", _slow_pin)
    mgr._probe_tunnel = _phase2_probe_ok
    mgr._probe_mixed_in = _phase2_probe_ok
    try:
        with _FakeClash():
            start = _time.monotonic()
            ok, _ = loop.run_until_complete(mgr.connect(node.id))
            elapsed = _time.monotonic() - start
            assert ok is False
            assert mgr.state == "error"
            assert "tun-interface" in mgr.last_error
            assert 4.5 <= elapsed < 7.5, f"connect took {elapsed:.2f}s, expected ~5s shared deadline"
    finally:
        _phase2_cleanup(loop, mgr)


def test_state_connecting_during_gate0_pinning(tmp_path, monkeypatch):
    """T6: STATE_CONNECTING (with last_error cleared) must already hold
    during gate 0 (pinning), not only just before spawn."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "slow.example")
    mgr.last_error = "stale previous error"

    def _slow_pin(cfg):
        _time.sleep(2.0)
        return _orig_pin(cfg, resolver=lambda h: "1.2.3.4")

    monkeypatch.setattr(_vm, "pin_server_hostnames", _slow_pin)
    mgr._probe_tunnel = _phase2_probe_ok
    mgr._probe_mixed_in = _phase2_probe_ok
    try:
        with _FakeClash():
            seen = {}

            async def _drive():
                task = _asyncio.create_task(mgr.connect(node.id))
                await _asyncio.sleep(0.7)
                seen["state"] = mgr.state
                seen["last_error"] = mgr.last_error
                seen["active_node"] = mgr.active_node
                return await task

            ok, _ = loop.run_until_complete(_drive())
            assert seen["state"] == "connecting", f"state during gate 0 was {seen['state']!r}"
            assert seen["last_error"] == "", "last_error was not cleared at connect() entry"
            assert seen["active_node"] is not None
            assert ok is True
            assert mgr.state == "connected"
    finally:
        _phase2_cleanup(loop, mgr)


def test_monitor_demotes_connected_when_process_dies(tmp_path, monkeypatch):
    """T5 (AC2.4 second leg): a verified-connected manager whose sing-box
    process dies is demoted to ERROR with last_error set (and no '[FATAL] '
    prefix — T7c)."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4")
    mgr._probe_tunnel = _phase2_probe_ok
    mgr._probe_mixed_in = _phase2_probe_ok
    try:
        with _FakeClash():
            ok, _ = loop.run_until_complete(mgr.connect(node.id))
            assert ok is True
            assert mgr.state == "connected"
            assert mgr._proc is not None
            mgr._proc.kill()
            loop.run_until_complete(mgr._proc.wait())
            demoted = False
            for _ in range(40):
                loop.run_until_complete(_asyncio.sleep(0.25))
                if mgr.state == "error":
                    demoted = True
                    break
            assert demoted, "monitor did not demote CONNECTED after the process died"
            assert mgr.last_error.startswith("sing-box stopped unexpectedly"), mgr.last_error
            assert not mgr.last_error.startswith("[FATAL]"), mgr.last_error
    finally:
        _phase2_cleanup(loop, mgr)


def test_sing_box_not_found_uses_fail_connect_format(tmp_path, monkeypatch):
    """T7(a): the sing-box-not-found path must use the _fail_connect format
    (check + value + node prefix), not a plain message."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4")
    monkeypatch.setattr(_vm, "find_sing_box_binary", lambda: None)
    loop.run_until_complete(database.set_setting("vpn_auto_connect", "1"))
    try:
        with _FakeClash():
            ok, _ = loop.run_until_complete(mgr.connect(node.id))
            assert ok is False
            assert mgr.state == "error"
            assert mgr.last_error.startswith("VPN verification failed at sing-box-binary:"), mgr.last_error
            assert "node 'node'" in mgr.last_error
            # Maintainer override 2026-12-03: a failed connect keeps the
            # admin's saved auto-connect setting (it used to clear it).
            assert loop.run_until_complete(database.get_setting("vpn_auto_connect", "0")) == "1"
    finally:
        _phase2_cleanup(loop, mgr)


def test_pin_timeout_names_hostname(tmp_path, monkeypatch):
    """T7(e): a pinning timeout must name the hostname in the same
    `hostname '<host>'` form as PinError, so fail() can use the pin_failed
    toast — and must fail in ~5 s, not hang for the full resolver sleep."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "slow.example")

    def _hung_pin(cfg):
        _time.sleep(10.0)
        return _orig_pin(cfg, resolver=lambda h: "1.2.3.4")

    monkeypatch.setattr(_vm, "pin_server_hostnames", _hung_pin)
    mgr._probe_tunnel = _phase2_probe_ok
    mgr._probe_mixed_in = _phase2_probe_ok
    try:
        with _FakeClash():
            start = _time.monotonic()
            ok, _ = loop.run_until_complete(mgr.connect(node.id))
            elapsed = _time.monotonic() - start
            assert ok is False
            assert mgr.state == "error"
            assert "hostname 'slow.example'" in mgr.last_error, mgr.last_error
            assert mgr._proc is None
            assert 4.0 <= elapsed < 8.0, f"pin timeout took {elapsed:.2f}s, expected ~5s"
    finally:
        _phase2_cleanup(loop, mgr)


def test_verify_connection_has_no_dead_params():
    """T7(d): _verify_connection takes only (self, deadline) — the unused
    node/config_dict params are gone."""
    params = list(_inspect.signature(_VpnManager._verify_connection).parameters)
    assert params == ["self", "deadline"], params


def test_diagnostic_split_names_tun_vs_outbound(tmp_path, monkeypatch):
    """T4 (diagnostic split): probe failure + mixed-in success names
    TUN/routing; both failing names outbound/handshake."""
    for mixed_ok, phrase in (
        (True, "outbound works, TUN/routing broken"),
        (False, "outbound/handshake broken"),
    ):
        loop = _phase2_loop()
        database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4")
        mgr._probe_tunnel = _phase2_probe_fail
        mgr._probe_mixed_in = _phase2_probe_ok if mixed_ok else _phase2_probe_fail
        try:
            with _FakeClash():
                ok, _ = loop.run_until_complete(mgr.connect(node.id))
                assert ok is False
                assert "tunnel-probe" in mgr.last_error
                assert phrase in mgr.last_error, mgr.last_error
        finally:
            _phase2_cleanup(loop, mgr)


# --- T4: unit tests for the real probe code (no TUN required) ---------------

def _fix_local_tls_certs(tmp_path):
    """Generate a test CA + localhost leaf cert; return
    (cert_file, key_file, ca_file). Shared by the TLS probe fixtures."""
    import datetime as _dt
    import ipaddress as _ip
    from cryptography import x509 as _x509
    from cryptography.hazmat.primitives import hashes as _hashes
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
    from cryptography.x509.oid import NameOID as _NameOID

    from cryptography.hazmat.primitives import serialization as _ser

    def _write_cert(path, cert):
        path.write_bytes(cert.public_bytes(_ser.Encoding.PEM))

    def _write_key(path, key):
        path.write_bytes(key.private_bytes(
            _ser.Encoding.PEM, _ser.PrivateFormat.TraditionalOpenSSL, _ser.NoEncryption()))

    now = _dt.datetime.now(_dt.timezone.utc)
    ca_key = _rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = _x509.Name([_x509.NameAttribute(_NameOID.COMMON_NAME, "Test CA")])
    ca_cert = (
        _x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
        .serial_number(_x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=5))
        .not_valid_after(now + _dt.timedelta(days=1))
        .add_extension(_x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(_x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, _hashes.SHA256())
    )
    ca_file = tmp_path / "ca.pem"
    _write_cert(ca_file, ca_cert)

    leaf_key = _rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = _x509.Name([_x509.NameAttribute(_NameOID.COMMON_NAME, "localhost")])
    leaf_cert = (
        _x509.CertificateBuilder()
        .subject_name(leaf_name).issuer_name(ca_name).public_key(leaf_key.public_key())
        .serial_number(_x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=5))
        .not_valid_after(now + _dt.timedelta(days=1))
        .add_extension(
            _x509.SubjectAlternativeName(
                [_x509.DNSName("localhost"), _x509.IPAddress(_ip.IPv4Address("127.0.0.1"))]),
            critical=False)
        .add_extension(_x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, _hashes.SHA256())
    )
    cert_file = tmp_path / "cert.pem"
    key_file = tmp_path / "key.pem"
    _write_cert(cert_file, leaf_cert)
    _write_key(key_file, leaf_key)
    return cert_file, key_file, ca_file


def _fix_local_tls_server(tmp_path, status=204):
    """Local TLS server on 127.0.0.1 answering `status` for /generate_204.

    The leaf cert is signed by a test CA (created here) and carries SAN
    localhost / 127.0.0.1. Returns (server, port, ca_cert_file): tests point
    SSL_CERT_FILE at the CA file so the client's default context trusts
    the chain — certificate verification stays ON throughout (nothing is
    disabled to make the test pass)."""
    cert_file, key_file, ca_file = _fix_local_tls_certs(tmp_path)

    class Handler(_BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(status if self.path == "/generate_204" else 404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    srv = _ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_file), str(key_file))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    thread = _threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, srv.server_address[1], ca_file


def _fix_local_tls_server_split_status(tmp_path):
    """Raw TLS server that sends the 204 status line split across two
    packets: b"HTTP/1.1 20" first, then (after a short delay) the rest of
    the headers. Returns (server_socket, port, ca_cert_file). The caller
    must close the socket; the accept thread is a daemon."""
    cert_file, key_file, ca_file = _fix_local_tls_certs(tmp_path)
    ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_file), str(key_file))
    raw = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
    raw.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
    raw.bind(("127.0.0.1", 0))
    raw.listen(5)
    port = raw.getsockname()[1]
    srv = ctx.wrap_socket(raw, server_side=True)

    def _serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                conn.recv(4096)  # read the request
                conn.sendall(b"HTTP/1.1 20")
                _time.sleep(0.1)
                conn.sendall(b"4 No Content\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    _threading.Thread(target=_serve, daemon=True).start()
    return srv, port, ca_file


def test_probe_tunnel_socket_against_local_tls_server(tmp_path, monkeypatch):
    """T4: the real socket probe path (bind + TLS + 204 check) against a
    local TLS server. TUN_SOURCE_IP is pointed at loopback so the bind can
    succeed without a real TUN; cert verification stays on (CA-signed leaf
    with the right SAN, test CA trusted via SSL_CERT_FILE — no verification
    disabled)."""
    loop = _phase2_loop()
    database = _db2.Database(tmp_path / "tls.db")
    loop.run_until_complete(database.connect())
    mgr = _VpnManager(db=database)
    monkeypatch.setattr(_vm, "TUN_SOURCE_IP", "127.0.0.1")
    srv, port, ca_file = _fix_local_tls_server(tmp_path, status=204)
    monkeypatch.setenv("SSL_CERT_FILE", str(ca_file))
    try:
        ok, detail = mgr._probe_tunnel_sync(f"https://localhost:{port}/generate_204", 5.0)
        assert ok is True, detail
        assert detail == "HTTP 204"
    finally:
        srv.shutdown()
        srv.server_close()
        _phase2_cleanup(loop, mgr)


def test_probe_tunnel_socket_rejects_wrong_status(tmp_path, monkeypatch):
    """T4: the real socket probe path reports a non-204 status as failure."""
    loop = _phase2_loop()
    database = _db2.Database(tmp_path / "tls200.db")
    loop.run_until_complete(database.connect())
    mgr = _VpnManager(db=database)
    monkeypatch.setattr(_vm, "TUN_SOURCE_IP", "127.0.0.1")
    srv, port, ca_file = _fix_local_tls_server(tmp_path, status=200)
    monkeypatch.setenv("SSL_CERT_FILE", str(ca_file))
    try:
        ok, detail = mgr._probe_tunnel_sync(f"https://localhost:{port}/generate_204", 5.0)
        assert ok is False
        assert "unexpected HTTP status" in detail
        assert f"https://localhost:{port}/generate_204" in detail
    finally:
        srv.shutdown()
        srv.server_close()
        _phase2_cleanup(loop, mgr)


def test_probe_tunnel_socket_status_line_split_across_packets(tmp_path, monkeypatch):
    """L-80-2: the socket probe must keep reading until the header block
    is complete — a 204 status line split across two packets (b"HTTP/1.1 20"
    then the rest) must still parse as 204, not fail with a spurious
    'unexpected HTTP status'."""
    loop = _phase2_loop()
    database = _db2.Database(tmp_path / "tls-split.db")
    loop.run_until_complete(database.connect())
    mgr = _VpnManager(db=database)
    monkeypatch.setattr(_vm, "TUN_SOURCE_IP", "127.0.0.1")
    srv, port, ca_file = _fix_local_tls_server_split_status(tmp_path)
    monkeypatch.setenv("SSL_CERT_FILE", str(ca_file))
    try:
        ok, detail = mgr._probe_tunnel_sync(f"https://localhost:{port}/generate_204", 5.0)
        assert ok is True, detail
        assert detail == "HTTP 204"
    finally:
        srv.close()
        _phase2_cleanup(loop, mgr)


def test_probe_tunnel_curl_fallback(tmp_path, monkeypatch):
    """T4: with no TUN address to bind, the real code falls through to the
    curl --interface fallback (stubbed _run seam): 204 succeeds, a non-204
    fails with the target URL named (T7b)."""
    loop = _phase2_loop()
    database = _db2.Database(tmp_path / "curl.db")
    loop.run_until_complete(database.connect())
    mgr = _VpnManager(db=database)
    monkeypatch.setattr(_vm.shutil, "which", lambda _: "/usr/bin/curl")
    # Maintainer fix 2026-12-03: this test must not need real DNS — inject
    # the resolver seam (loopback IP) instead of resolving the real
    # connectivitycheck hostname. The socket bind to the (absent) TUN
    # address still fails, so the curl --interface fallback is exercised.
    monkeypatch.setattr(_vm, "_resolve_ipv4_host", lambda host: "127.0.0.1")
    target = "https://connectivitycheck.gstatic.com/generate_204"
    try:
        mgr._run = lambda argv, **kw: _SimpleNamespace(returncode=0, stdout="204", stderr="")
        ok, detail = mgr._probe_tunnel_sync(target, 5.0)
        assert ok is True, detail
        assert "curl --interface" in detail
        mgr._run = lambda argv, **kw: _SimpleNamespace(returncode=0, stdout="500", stderr="")
        ok, detail = mgr._probe_tunnel_sync(target, 5.0)
        assert ok is False
        assert target in detail, detail
        monkeypatch.setattr(_vm.shutil, "which", lambda _: None)
        ok, detail = mgr._probe_tunnel_sync(target, 5.0)
        assert ok is False
        assert target in detail, detail
    finally:
        _phase2_cleanup(loop, mgr)


def _fix_local_http_server(status=204):
    """Plain-HTTP server on 127.0.0.1 answering `status` for /generate_204."""

    class Handler(_BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(status if self.path == "/generate_204" else 404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    srv = _ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = _threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, srv.server_address[1]


def _fix_proxy_server():
    """Minimal absolute-URI HTTP proxy on 127.0.0.1 (for _probe_mixed_in)."""

    class Handler(_BaseHTTPRequestHandler):
        def do_GET(self):
            import urllib.request as _urlreq
            try:
                with _urlreq.urlopen(self.path, timeout=5) as resp:
                    body = resp.read()
                    self.send_response(resp.status)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
            except Exception:
                self.send_response(502)
                self.send_header("Content-Length", "0")
                self.end_headers()

        def log_message(self, *args):
            pass

    srv = _ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = _threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, srv.server_address[1]


def test_probe_mixed_in_against_local_http_server(tmp_path, monkeypatch):
    """T4: the real mixed-in probe (httpx path, then the urllib fallback
    with httpx disabled) through a local proxy to a local HTTP server."""
    loop = _phase2_loop()
    database = _db2.Database(tmp_path / "mixed.db")
    loop.run_until_complete(database.connect())
    mgr = _VpnManager(db=database)
    target_srv, target_port = _fix_local_http_server(status=204)
    proxy_srv, proxy_port = _fix_proxy_server()
    mgr.mixed_port = proxy_port
    target = f"http://127.0.0.1:{target_port}/generate_204"
    try:
        ok, detail = loop.run_until_complete(mgr._probe_mixed_in(target, timeout=5.0))
        assert ok is True, detail
        monkeypatch.setattr(_vm, "httpx", None)
        ok, detail = loop.run_until_complete(mgr._probe_mixed_in(target, timeout=5.0))
        assert ok is True, detail
    finally:
        target_srv.shutdown()
        target_srv.server_close()
        proxy_srv.shutdown()
        proxy_srv.server_close()
        _phase2_cleanup(loop, mgr)


def test_probe_tunnel_sync_fresh_dns_ignores_pre_resolved_ip(tmp_path, monkeypatch):
    """T4/T2: with fresh_dns=True the sync probe resolves the hostname now
    (ignoring a pre-resolved IP); a failed resolution is a named DNS
    failure. With fresh_dns=False the pre-resolved IP is used."""
    loop = _phase2_loop()
    database = _db2.Database(tmp_path / "dns.db")
    loop.run_until_complete(database.connect())
    mgr = _VpnManager(db=database)
    mgr._probe_target_ip = "1.2.3.4"
    monkeypatch.setattr(_vm, "_resolve_ipv4_host", lambda host: None)
    monkeypatch.setattr(_vm.shutil, "which", lambda _: "/usr/bin/curl")
    target = "https://cp.cloudflare.com/generate_204"
    try:
        ok, detail = mgr._probe_tunnel_sync(target, 5.0, fresh_dns=True)
        assert ok is False
        assert "DNS resolution failed for cp.cloudflare.com" in detail, detail
        mgr._run = lambda argv, **kw: _SimpleNamespace(returncode=0, stdout="204", stderr="")
        ok, detail = mgr._probe_tunnel_sync(target, 5.0, fresh_dns=False)
        assert ok is True, detail
    finally:
        _phase2_cleanup(loop, mgr)


def test_tun_gate_accepts_operstate_unknown(tmp_path):
    """#94: a real, attached TUN reports operstate 'unknown' (the tun driver
    has no link detection), never 'up'. Gate 2 must accept it, otherwise
    every real connect fails at tun-interface."""
    mgr = _phase2_make_mgr_for_tun_gate(tmp_path)
    _phase2_fake_tun(mgr, tmp_path, up=True, operstate="unknown")
    assert mgr._tun_interface_up() is True
    _phase2_fake_tun(mgr, tmp_path, up=True, operstate="up")
    assert mgr._tun_interface_up() is True


def test_tun_gate_rejects_down_or_missing_address(tmp_path):
    mgr = _phase2_make_mgr_for_tun_gate(tmp_path)
    _phase2_fake_tun(mgr, tmp_path, up=True, operstate="down")
    assert mgr._tun_interface_up() is False
    # 'unknown' but without the 172.19.0.1/30 address is still not ready.
    _phase2_fake_tun(mgr, tmp_path, up=False)
    (tmp_path / "sys" / "quota-vpn" / "operstate").write_text("unknown")
    assert mgr._tun_interface_up() is False


def _phase2_make_mgr_for_tun_gate(tmp_path):
    # _tun_interface_up only reads sysfs + `ip addr`; no database needed.
    return _VpnManager(db=None)


def test_dns_gate_tolerates_local_bind_failure(tmp_path, monkeypatch):
    """A failed fetch to the second host (Errno 99 or a timeout) is not DNS
    evidence: a fresh public lookup still passes gate 5; a bogus address or no
    answer still fails it."""
    loop = _phase2_loop()
    database, node, mgr = _phase2_setup(loop, tmp_path, monkeypatch, "1.2.3.4")
    err = ("TUN-bound probe to https://cp.cloudflare.com/generate_204 failed: "
           "[Errno 99] Cannot assign requested address; curl --interface "
           "returned HTTP 000")

    async def _fail(target, timeout=10.0, **kw):
        return False, err

    mgr._probe_tunnel = _fail
    try:
        for ip, expect in (("104.16.132.229", True), ("198.18.0.5", False),
                           ("0.0.0.0", False), (None, False)):
            monkeypatch.setattr(_vm, "_resolve_ipv4_host", lambda h, ip=ip: ip)
            ok, _ = loop.run_until_complete(mgr._probe_dns_through_tunnel(timeout=1.0))
            assert ok is expect, ip
        # A timeout to the second host with a good public lookup also passes.
        async def _net_fail(target, timeout=10.0, **kw):
            return False, "no response from x in 10s"
        mgr._probe_tunnel = _net_fail
        monkeypatch.setattr(_vm, "_resolve_ipv4_host", lambda h: "104.16.132.229")
        ok, _ = loop.run_until_complete(mgr._probe_dns_through_tunnel(timeout=1.0))
        assert ok is True
        # But a probe that itself reports a failed lookup is never excused.
        async def _dns_fail(target, timeout=10.0, **kw):
            return False, "DNS resolution failed for cp.cloudflare.com: no IPv4 address"
        mgr._probe_tunnel = _dns_fail
        ok, _ = loop.run_until_complete(mgr._probe_dns_through_tunnel(timeout=1.0))
        assert ok is False
    finally:
        _phase2_cleanup(loop, mgr)


def test_generated_config_hijacks_dns_after_sniff():
    """Box/client DNS must be answered by sing-box (direct-dns), not sent raw
    through the tunnel where an ISP resolver may refuse the VPN server's
    address and every lookup hangs (DNS-through-tunnel timeout)."""
    cfg = generate_sing_box_config({"type": "vless", "server": "1.2.3.4",
                                    "server_port": 443, "uuid": "x"})
    rules = cfg["route"]["rules"]
    actions = [r.get("action") for r in rules]
    assert "hijack-dns" in actions
    assert actions.index("sniff") < actions.index("hijack-dns")
    assert cfg["dns"]["final"] == "direct-dns"


def test_vless_link_keeps_its_alpn_list():
    """A link that asks for h2 only (or http/1.1 only) must carry that into the
    TLS block: dropping it made the handshake fail against servers that require
    a specific ALPN, with nothing in the log to explain it."""
    from quota.vpn_parser import parse_vpn_link

    name, proto, ob = parse_vpn_link(
        "vless://11111111-2222-3333-4444-555555555555@example.com:443"
        "?security=tls&type=tcp&sni=www.example.net&alpn=h2%2Chttp%2F1.1#t")
    assert proto == "vless" and name == "t"
    assert ob["tls"]["alpn"] == ["h2", "http/1.1"]
    assert ob["tls"]["server_name"] == "www.example.net"

    # no alpn in the link -> no alpn key (never an empty list)
    _n, _p, ob2 = parse_vpn_link(
        "vless://11111111-2222-3333-4444-555555555555@example.com:443"
        "?security=tls&type=tcp&sni=www.example.net#t")
    assert "alpn" not in ob2["tls"]


def test_generated_config_has_no_deprecated_outbound_dns_rule():
    """The bundled sing-box is 1.14, which REFUSES a config carrying the
    ``outbound`` DNS rule item ("FATAL ... set ENABLE_DEPRECATED..."). The
    config must be valid on a stock binary, with no environment variables:
    that behaviour is expressed by domain_resolver + default_domain_resolver
    now, so the rule itself must not come back."""
    import json
    from quota.vpn_parser import generate_sing_box_config, parse_vpn_link

    _n, _p, ob = parse_vpn_link(
        "vless://11111111-2222-3333-4444-555555555555@example.com:443"
        "?security=tls&type=tcp&sni=example.com#t")
    cfg = generate_sing_box_config(ob, mixed_port=2081)
    rules = (cfg.get("dns") or {}).get("rules") or []
    assert all("outbound" not in r for r in rules), rules
    # what the rule provided is still expressed the supported way
    assert (cfg.get("route") or {}).get("default_domain_resolver") == "direct-dns"
    assert any(o.get("domain_resolver") == "direct-dns" for o in cfg["outbounds"])
    json.dumps(cfg)  # still serialisable
