"""Setup wizard checks: cable, DHCP probe, leases, state (no network, no root)."""

from __future__ import annotations

import socket
import struct

import pytest

from quota import setup_wizard as sw


# -- helpers -----------------------------------------------------------------

def offer(*, xid: int, server_id: str, router: str, yiaddr: str = "192.168.2.50",
          dns: tuple[str, ...] = ("192.168.2.1",)) -> bytes:
    """A DHCPOFFER reply as a DHCP server would send it."""
    def ip(text: str) -> bytes:
        return socket.inet_aton(text)

    header = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128s",
        2, 1, 6, 0, xid, 0, 0,
        b"\0" * 4, ip(yiaddr), b"\0" * 4, b"\0" * 4,
        bytes.fromhex("001122334455").ljust(16, b"\0"), b"", b"")
    opts = bytearray(b"\x63\x82\x53\x63")
    opts += bytes([53, 1, 2])                 # OFFER
    opts += bytes([54, 4]) + ip(server_id)
    opts += bytes([1, 4]) + ip("255.255.255.0")
    opts += bytes([3, 4]) + ip(router)
    opts += bytes([6, 4 * len(dns)]) + b"".join(ip(d) for d in dns)
    opts += bytes([51, 4]) + struct.pack("!I", 3600)
    opts += b"\xff"
    return header + bytes(opts)


class FakeSocket:
    """A socket that replays canned replies, then times out."""

    def __init__(self, replies, *, bind_error: Exception | None = None,
                 sent: list | None = None) -> None:
        self._replies = list(replies)
        self._bind_error = bind_error
        self.sent = sent if sent is not None else []
        self.closed = False
        self.bound = None
        self.options: list[tuple] = []

    def setsockopt(self, *args):
        self.options.append(args)

    def bind(self, addr):
        # A real socket only refuses the DHCP client port when it is taken;
        # the ephemeral fallback bind then succeeds.
        if self._bind_error is not None and addr[1] == 68:
            raise self._bind_error
        self.bound = addr

    def sendto(self, data, addr):
        self.sent.append((data, addr))
        return len(data)

    def settimeout(self, value):
        pass

    def recvfrom(self, size):
        if not self._replies:
            raise socket.timeout()
        return self._replies.pop(0)

    def close(self):
        self.closed = True


def factory(sock):
    def make(*args, **kwargs):
        return sock
    return make


@pytest.fixture()
def sys_net(tmp_path):
    """A fake /sys/class/net with one card, cabled or not."""
    def build(iface="eth1", carrier="1", operstate="up", speed="1000",
              address="001122334455", exists=True):
        base = tmp_path / iface
        if not exists:
            return tmp_path
        base.mkdir(parents=True, exist_ok=True)
        (base / "carrier").write_text(carrier + "\n")
        (base / "operstate").write_text(operstate + "\n")
        (base / "speed").write_text(speed + "\n")
        (base / "address").write_text(address + "\n")
        return tmp_path
    return build


# -- step 1: the cable -------------------------------------------------------

def test_link_up(sys_net):
    check = sw.link_state("eth1", sys_net=sys_net())
    assert check.ok and check.code == "link-up"
    assert check.data["speed_mbps"] == 1000


def test_no_cable_is_not_a_pass(sys_net):
    check = sw.link_state("eth1", sys_net=sys_net(carrier="0", operstate="down"))
    assert not check.ok and check.code == "no-link"


def test_missing_card(sys_net):
    check = sw.link_state("eth9", sys_net=sys_net())
    assert not check.ok and check.code == "no-card"


def test_slow_link_still_passes_with_a_note(sys_net):
    check = sw.link_state("eth1", sys_net=sys_net(speed="10"))
    assert check.ok and check.code == "link-slow"


def test_unknown_speed_is_not_reported_as_slow(sys_net):
    # virtio/veth report -1 for speed; that is "unknown", not a bad cable.
    check = sw.link_state("eth1", sys_net=sys_net(speed="-1"))
    assert check.ok and check.code == "link-up"


def test_no_card_selected():
    check = sw.link_state("", sys_net=None)
    assert not check.ok and check.code == "no-card"


def test_client_address_present_and_missing():
    def run_with(text):
        return lambda argv: (0, text)

    ok = sw.client_address("eth1", "192.168.2.1",
                           run=run_with("2: eth1    inet 192.168.2.1/24 brd ..."))
    assert ok.ok and ok.code == "address-present"

    bad = sw.client_address("eth1", "192.168.2.1",
                            run=run_with("2: eth1    inet 192.168.1.20/24 brd ..."))
    assert not bad.ok and bad.code == "address-missing"
    assert bad.data["addresses"] == ["192.168.1.20"]


# -- the packet itself -------------------------------------------------------

def test_discover_packet_shape():
    packet = sw.build_discover(1234, "aabbccddeeff", "netrex")
    assert packet[0] == 1                      # BOOTREQUEST
    assert struct.unpack("!I", packet[4:8])[0] == 1234
    assert struct.unpack("!H", packet[10:12])[0] & 0x8000   # broadcast flag
    assert packet[236:240] == b"\x63\x82\x53\x63"
    assert bytes([53, 1, 1]) in packet          # DISCOVER
    assert bytes.fromhex("aabbccddeeff") in packet


def test_parse_reply_reads_the_offer():
    parsed = sw.parse_reply(offer(xid=7, server_id="192.168.1.1",
                                  router="192.168.1.1"))
    assert parsed is not None
    assert parsed["xid"] == 7
    assert parsed["server_id"] == "192.168.1.1"
    assert parsed["router"] == "192.168.1.1"
    assert parsed["offered_ip"] == "192.168.2.50"
    assert parsed["dns"] == ["192.168.2.1"]
    assert parsed["lease_s"] == 3600


def test_parse_reply_ignores_a_request():
    request = bytearray(offer(xid=7, server_id="192.168.1.1", router="192.168.1.1"))
    request[0] = 1                              # BOOTREQUEST, not a reply
    assert sw.parse_reply(bytes(request)) is None
    assert sw.parse_reply(b"short") is None


# -- step 2: who answers -----------------------------------------------------

def answering(make_reply):
    """A socket that answers whatever DISCOVER it is handed, like a server."""
    sock = FakeSocket([])
    real_send = sock.sendto

    def sendto(data, addr):
        sock._replies = [(make_reply(struct.unpack("!I", data[4:8])[0]), addr)]
        return real_send(data, addr)

    sock.sendto = sendto
    return sock


def test_probe_finds_a_foreign_server():
    sock = answering(lambda xid: offer(xid=xid, server_id="192.168.1.1",
                                       router="192.168.1.1"))
    check = sw.probe_dhcp("eth1", gateway_ip="192.168.2.1",
                          socket_factory=factory(sock))
    assert not check.ok
    assert check.code == "router-still-serving"
    assert check.data["foreign"] == ["192.168.1.1"]
    assert sock.sent and sock.sent[0][1] == ("255.255.255.255", 67)
    assert sock.closed


def test_probe_recognises_our_own_answer():
    sock = answering(lambda xid: offer(xid=xid, server_id="192.168.2.1",
                                       router="192.168.2.1"))
    check = sw.probe_dhcp("eth1", gateway_ip="192.168.2.1",
                          socket_factory=factory(sock))
    assert check.ok and check.code == "we-serve"
    assert check.data["foreign"] == []


def test_probe_with_no_answer_is_a_failure_not_a_pass():
    sock = FakeSocket([])                       # times out immediately
    check = sw.probe_dhcp("eth1", gateway_ip="192.168.2.1",
                          socket_factory=factory(sock))
    assert not check.ok and check.code == "nobody-serving"


def test_probe_on_an_ephemeral_port_is_not_trusted():
    sock = FakeSocket([], bind_error=OSError("address in use"))
    check = sw.probe_dhcp("eth1", gateway_ip="192.168.2.1",
                          socket_factory=factory(sock))
    # bind(68) failed, so no reply could reach us: never report "nobody
    # answered" from a probe that was listening on the wrong port.
    assert check.code == "probe-unreliable"
    assert check.degraded
    assert sock.bound == ("0.0.0.0", 0)


def test_probe_unavailable_is_degraded_and_never_a_silent_pass():
    def boom(*args, **kwargs):
        raise OSError("no permission")

    check = sw.probe_dhcp("eth1", gateway_ip="192.168.2.1",
                          socket_factory=boom)
    assert not check.ok
    assert check.code == "probe-unavailable"
    assert check.degraded


def test_probe_requires_a_card():
    check = sw.probe_dhcp("", socket_factory=lambda *a: None)
    assert not check.ok and check.code == "no-card"


# -- step 3: serving ---------------------------------------------------------

def test_serving_wraps_the_binding_probe():
    ok = sw.serving_status({"state": "healthy", "dhcp_v4": "eth1"})
    assert ok.ok and ok.code == "serving"

    bad = sw.serving_status({"state": "degraded", "reason_code": "dhcp-mismatch",
                             "reason": "DHCP is listening on eth0, but the LAN "
                                       "card is eth1"})
    assert not bad.ok
    assert bad.code == "dhcp-mismatch"
    assert "eth0" in bad.detail

    unknown = sw.serving_status({})
    assert not unknown.ok and unknown.code == "unknown"


# -- step 4: a device appeared ----------------------------------------------

def _write_leases(tmp_path, *lines):
    path = tmp_path / "dnsmasq.leases"
    path.write_text("\n".join(lines) + "\n")
    return str(path)


def test_read_leases_parses_the_file(tmp_path):
    path = _write_leases(tmp_path,
                         "1798765432 aa:bb:cc:dd:ee:ff 192.168.2.50 phone 01:aa",
                         "1798765433 11:22:33:44:55:66 192.168.2.51 * *")
    leases = sw.read_leases(path)
    assert len(leases) == 2
    assert leases[0].hostname == "phone"
    assert leases[1].hostname == ""


def test_read_leases_missing_file_is_empty():
    assert sw.read_leases("/nonexistent/dnsmasq.leases") == []


def test_client_leases_filters_to_the_client_subnet(tmp_path):
    path = _write_leases(tmp_path,
                         "1 aa:bb:cc:dd:ee:ff 192.168.2.50 phone *",
                         "2 11:22:33:44:55:66 192.168.1.80 other *")
    kept = sw.client_leases(path, "192.168.2.0/24")
    assert [l.ip for l in kept] == ["192.168.2.50"]


def test_first_device_without_leases():
    check = sw.first_device([])
    assert not check.ok and check.code == "no-lease"


def test_first_device_names_the_device(tmp_path):
    path = _write_leases(tmp_path, "10 aa:bb:cc:dd:ee:ff 192.168.2.50 * *")
    check = sw.first_device(sw.client_leases(path, "192.168.2.0/24"),
                            [{"ip": "192.168.2.50", "name": "Youssef's phone"}])
    assert check.ok and check.code == "device-seen"
    assert check.data["name"] == "Youssef's phone"
    assert check.data["known_device"] is True


# -- state -------------------------------------------------------------------

def test_state_is_clamped_and_defaults_are_safe():
    assert sw.normalize_state(None)["step"] == 0
    assert sw.normalize_state({"step": 99})["step"] == len(sw.STEPS) - 1
    assert sw.normalize_state({"step": -4})["step"] == 0
    assert sw.normalize_state({"step": "x"})["step"] == 0
    assert sw.normalize_state({"step": 2, "completed": True})["completed"] is True


# -- the whole picture -------------------------------------------------------

def test_evaluate_reports_every_step(sys_net, tmp_path):
    path = _write_leases(tmp_path, "10 aa:bb:cc:dd:ee:ff 192.168.2.50 * *")

    def run(argv):
        return 0, "2: eth1    inet 192.168.2.1/24 brd 192.168.2.255 scope global eth1"

    state = sw.evaluate(iface="eth1", gateway_ip="192.168.2.1",
                        subnet="255.255.255.0",
                        binding={"state": "healthy"},
                        lease_file=path, devices=[],
                        run=run, sys_net=sys_net())
    assert state["network"] == "192.168.2.0/24"
    assert state["cable"]["ok"] and state["address"]["ok"]
    assert state["serving"]["ok"]
    assert state["first_device"]["ok"]
    assert state["lease_count"] == 1


def test_evaluate_without_a_cable_does_not_claim_the_address(sys_net):
    state = sw.evaluate(iface="eth1", gateway_ip="192.168.2.1",
                        subnet="255.255.255.0", binding={},
                        run=lambda argv: (0, ""),
                        sys_net=sys_net(carrier="0", operstate="down"))
    assert not state["cable"]["ok"]
    assert not state["address"]["ok"]
    assert state["address"]["code"] == "waiting"
    assert not state["first_device"]["ok"]
