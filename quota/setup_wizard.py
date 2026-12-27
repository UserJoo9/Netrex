"""Guided setup wizard: the real checks behind every step.

The setup steps used to be prose in the README ("turn off DHCP on your
router", "plug the cable in").  A non-technical user follows them, ends up
with an empty device list and no way to tell which step went wrong.  This
module gives each step a check the box can actually run, so the UI can block
a step until it is genuinely done and, when it is not, say which one and why.

The checks are deliberately small and injectable (``sys_net``, ``run``,
``socket_factory``, ``lease_file``) so they can be tested without a network
and without root.

Nothing here mutates the host: the only packet sent is a DHCPDISCOVER, which
takes no address from any server (no REQUEST follows), so probing cannot
steal a lease or disturb the LAN.
"""

from __future__ import annotations

import ipaddress
import logging
import random
import re
import socket
import struct
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

log = logging.getLogger("quota.setup_wizard")

DEFAULT_LEASE_FILE = "/var/lib/misc/dnsmasq.leases"
SYS_NET = Path("/sys/class/net")
SETTING_KEY = "setup_wizard"

#: Step ids, in the order the wizard shows them.
STEPS = ("cable", "router-dhcp", "serving", "first-device", "done")

RunCommand = Callable[[list[str]], tuple[int, str]]
SocketFactory = Callable[..., Any]

_BOOTP_REQUEST, _BOOTP_REPLY = 1, 2
_DHCPDISCOVER, _DHCPOFFER = 1, 2
_MAGIC = b"\x63\x82\x53\x63"


@dataclass
class Check:
    """One step's verdict, plus the evidence behind it."""

    ok: bool
    code: str
    detail: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    degraded: bool = False   # the check could not run; never a silent pass

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "code": self.code, "detail": self.detail,
                "data": self.data, "degraded": self.degraded}


def _default_run(argv: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=10)
    except OSError:
        return 127, f"{argv[0]}: not found"
    except subprocess.TimeoutExpired:
        return 124, f"{argv[0]}: timed out"
    return proc.returncode, (proc.stdout or proc.stderr or "")


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="ascii").strip()
    except OSError:
        return ""


# -- step 1: the cable -------------------------------------------------------

def link_state(iface: str, *, sys_net: Path = SYS_NET) -> Check:
    """Is a cable actually plugged into ``iface``, with a live link?

    ``carrier`` is the only proof of a cable (operstate is "unknown" on many
    virtual NICs — same reasoning as ``quota.lan_interface``).
    """
    if not iface:
        return Check(False, "no-card",
                     "Netrex has not picked a LAN card yet")
    base = Path(sys_net) / iface
    if not base.is_dir():
        return Check(False, "no-card",
                     f"the network card {iface} does not exist",
                     {"iface": iface})
    carrier = _read(base / "carrier")
    operstate = _read(base / "operstate")
    speed = _read(base / "speed")
    try:
        speed_mbps = int(speed)
    except ValueError:
        speed_mbps = 0
    data = {"iface": iface, "carrier": carrier, "operstate": operstate,
            "speed_mbps": speed_mbps}
    if carrier != "1":
        return Check(False, "no-link",
                     f"no cable is plugged into {iface}", data)
    if operstate not in ("up", "unknown"):
        return Check(False, "link-down",
                     f"the cable is in {iface} but the link is down", data)
    if 0 < speed_mbps < 100:   # -1/0 means "not reported" (virtual NICs)
        return Check(True, "link-slow",
                     f"the link on {iface} is only {speed_mbps} Mbit/s "
                     f"(a bad cable, or a 100 Mbit port)", data)
    return Check(True, "link-up",
                 f"{iface} has a live link", data)


def client_address(iface: str, gateway_ip: str, *,
                   run: RunCommand = _default_run) -> Check:
    """Is the client-side address (the one devices talk to) on that card?"""
    if not iface or not gateway_ip:
        return Check(False, "no-address",
                     "Netrex does not know its client address yet",
                     {"iface": iface, "gateway_ip": gateway_ip})
    code, out = run(["ip", "-4", "-o", "addr", "show", "dev", iface])
    if code != 0:
        return Check(False, "no-address",
                     f"could not read the addresses of {iface}", {"iface": iface})
    have = set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)/", out))
    ok = gateway_ip in have
    return Check(ok, "address-present" if ok else "address-missing",
                 (f"{gateway_ip} is on {iface}" if ok else
                  f"{gateway_ip} is not on {iface} (it has "
                  f"{', '.join(sorted(have)) or 'no IPv4 address'})"),
                 {"iface": iface, "gateway_ip": gateway_ip,
                  "addresses": sorted(have)})


# -- step 2: who answers DHCP ------------------------------------------------

def _mac_bytes(mac: str) -> bytes:
    raw = re.sub(r"[^0-9a-fA-F]", "", mac or "")
    if len(raw) != 12:
        raw = "02" + "".join(f"{random.randrange(256):02x}" for _ in range(5))
    return bytes.fromhex(raw)


def build_discover(xid: int, mac: str, hostname: str = "") -> bytes:
    """A minimal DHCPDISCOVER (RFC 2131), broadcast flag set."""
    packet = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128s",
        _BOOTP_REQUEST, 1, 6, 0, xid, 0, 0x8000,
        b"\0" * 4, b"\0" * 4, b"\0" * 4, b"\0" * 4,
        _mac_bytes(mac).ljust(16, b"\0"), b"", b"")
    opts = bytearray(_MAGIC)
    opts += bytes([53, 1, _DHCPDISCOVER])          # message type
    opts += bytes([55, 4, 1, 3, 6, 54])            # mask, router, dns, server id
    if hostname:
        name = hostname.encode()[:40]
        opts += bytes([12, len(name)]) + name
    opts += b"\xff"
    return packet + bytes(opts)


def parse_reply(data: bytes) -> dict[str, Any] | None:
    """Pull the fields we care about out of a DHCPOFFER/ACK (None if not one)."""
    if len(data) < 240 or data[0] != _BOOTP_REPLY:
        return None
    xid = struct.unpack("!I", data[4:8])[0]
    yiaddr = socket.inet_ntoa(data[16:20])
    opts: dict[int, bytes] = {}
    i = 240
    while i < len(data):
        code = data[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(data):
            break
        length = data[i + 1]
        opts[code] = data[i + 2:i + 2 + length]
        i += 2 + length
    if not opts.get(53) or opts[53][0] not in (_DHCPOFFER, 5):
        return None
    return {
        "xid": xid,
        "offered_ip": yiaddr,
        "server_id": socket.inet_ntoa(opts[54]) if len(opts.get(54, b"")) == 4 else "",
        "router": socket.inet_ntoa(opts[3][:4]) if len(opts.get(3, b"")) >= 4 else "",
        "dns": [socket.inet_ntoa(opts[6][k:k + 4])
                for k in range(0, len(opts.get(6, b"")) - 3, 4)],
        "lease_s": struct.unpack("!I", opts[51][:4])[0] if len(opts.get(51, b"")) >= 4 else 0,
    }


def probe_dhcp(iface: str, *, gateway_ip: str = "", uplink_ip: str = "",
               timeout: float = 4.0, mac: str = "",
               socket_factory: SocketFactory = socket.socket,
               clock: Callable[[], float] = time.monotonic) -> Check:
    """Ask the segment "who hands out addresses?" and listen for the answer.

    Sends a DHCPDISCOVER (no REQUEST follows, so no server commits a lease)
    and collects every OFFER.  Replies whose server id is one of this box's
    own addresses are marked ``self``; anything else is a foreign DHCP server
    — the router still doing its old job.
    """
    if not iface:
        return Check(False, "no-card", "Netrex has not picked a LAN card yet")
    sock = None
    try:
        sock = socket_factory(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                            iface.encode())
        except (AttributeError, OSError):
            pass                      # non-Linux / no permission: best effort
        # Servers answer the DHCP client port; anywhere else we would be
        # listening on a port no reply is sent to. If 68 is taken (another
        # DHCP client on the box), the probe is not trustworthy and says so
        # instead of reporting "nobody answered".
        on_client_port = True
        try:
            sock.bind(("0.0.0.0", 68))
        except OSError:
            sock.bind(("0.0.0.0", 0))
            on_client_port = False
        xid = random.randrange(1, 2 ** 32)
        sock.sendto(build_discover(xid, mac or _own_mac(iface)),
                    ("255.255.255.255", 67))
        ours = {ip for ip in (gateway_ip, uplink_ip) if ip}
        offers: list[dict[str, Any]] = []
        deadline = clock() + timeout
        while True:
            remaining = deadline - clock()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                data, addr = sock.recvfrom(2048)
            except (socket.timeout, TimeoutError):
                break
            except OSError as exc:     # pragma: no cover - platform specific
                log.debug("DHCP probe receive failed: %s", exc)
                break
            reply = parse_reply(data)
            if reply is None or reply.get("xid") != xid:
                continue
            reply["from"] = addr[0] if addr else ""
            reply["self"] = bool(reply["server_id"] and reply["server_id"] in ours) \
                or (bool(reply["router"]) and reply["router"] in ours)
            if any(o["server_id"] == reply["server_id"] and o["server_id"]
                   for o in offers):
                continue
            offers.append(reply)
    except OSError as exc:
        return Check(False, "probe-unavailable",
                     f"could not open a DHCP socket: {exc}",
                     {"iface": iface}, degraded=True)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    foreign = [o for o in offers if not o["self"]]
    mine = [o for o in offers if o["self"]]
    data = {"iface": iface, "offers": offers,
            "foreign": sorted({o["server_id"] or o["from"] for o in foreign}),
            "self": [o["server_id"] for o in mine]}
    if foreign:
        who = ", ".join(data["foreign"])
        return Check(False, "router-still-serving",
                     f"another DHCP server is still answering on this network "
                     f"({who})", data)
    if mine:
        return Check(True, "we-serve",
                     "no other DHCP server answered, and Netrex did", data)
    if not on_client_port:
        return Check(False, "probe-unreliable",
                     "the DHCP client port (68) is already in use on this box, "
                     "so an answer could not be received", data, degraded=True)
    return Check(False, "nobody-serving",
                 "nothing answered: the router's DHCP is off and Netrex is "
                 "not handing out addresses", data)


def _own_mac(iface: str) -> str:
    return _read(SYS_NET / iface / "address")


# -- step 3: Netrex is the one serving --------------------------------------

def serving_status(binding: dict[str, Any] | None,
                   expected_interface: str = "") -> Check:
    """Wrap the existing dnsmasq binding probe as a wizard step."""
    binding = binding or {}
    state = str(binding.get("state") or "unknown")
    if state == "healthy":
        return Check(True, "serving", "Netrex is serving addresses",
                     dict(binding))
    if not binding:
        return Check(False, "unknown",
                     "Netrex has not reported its DHCP state yet")
    return Check(False, str(binding.get("reason_code") or "degraded"),
                 str(binding.get("reason") or "DHCP is not verified"),
                 dict(binding))


# -- step 4: a device actually appeared -------------------------------------

@dataclass
class Lease:
    expires: int
    mac: str
    ip: str
    hostname: str


def read_leases(path: str | None = None) -> list[Lease]:
    path = path or DEFAULT_LEASE_FILE
    """dnsmasq's lease file: ``<expiry> <mac> <ip> <hostname> <client-id>``."""
    leases: list[Lease] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 3:
                    continue
                try:
                    expires = int(parts[0])
                except ValueError:
                    continue
                leases.append(Lease(expires=expires, mac=parts[1].lower(),
                                    ip=parts[2],
                                    hostname="" if parts[3] == "*" else parts[3]))
    except OSError:
        return []
    return leases


def client_leases(path: str,
                  network: str | ipaddress.IPv4Network | None) -> list[Lease]:
    """Only the leases that belong to the client subnet."""
    if not network:
        return read_leases(path)
    try:
        net = ipaddress.ip_network(str(network), strict=False)
    except ValueError:
        return read_leases(path)
    out = []
    for lease in read_leases(path):
        try:
            if ipaddress.ip_address(lease.ip) in net:
                out.append(lease)
        except ValueError:
            continue
    return out


def first_device(leases: list[Lease],
                 devices: list[dict[str, Any]] | None = None) -> Check:
    """Has any device taken an address from us (and shown up as a device)?"""
    if not leases:
        return Check(False, "no-lease",
                     "no device has asked Netrex for an address yet")
    newest = max(leases, key=lambda l: l.expires)
    named = next((d for d in (devices or [])
                  if str(d.get("ip") or "") == newest.ip), None)
    label = (named or {}).get("name") or newest.hostname or newest.mac
    return Check(True, "device-seen",
                 f"{label} is on the network at {newest.ip}",
                 {"count": len(leases), "mac": newest.mac, "ip": newest.ip,
                  "name": label, "known_device": named is not None})


# -- wizard state ------------------------------------------------------------

def default_state() -> dict[str, Any]:
    return {"step": 0, "completed": False, "dismissed_at": "",
            "started_at": "", "last_step": ""}


def normalize_state(raw: Any) -> dict[str, Any]:
    state = default_state()
    if isinstance(raw, dict):
        try:
            state["step"] = max(0, min(len(STEPS) - 1, int(raw.get("step") or 0)))
        except (TypeError, ValueError):
            state["step"] = 0
        state["completed"] = bool(raw.get("completed"))
        state["dismissed_at"] = str(raw.get("dismissed_at") or "")
        state["started_at"] = str(raw.get("started_at") or "")
        state["last_step"] = str(raw.get("last_step") or "")
    return state


def evaluate(*, iface: str, gateway_ip: str, subnet: str,
             binding: dict[str, Any] | None,
             lease_file: str | None = None,
             devices: list[dict[str, Any]] | None = None,
             run: RunCommand = _default_run,
             sys_net: Path = SYS_NET) -> dict[str, Any]:
    """Cheap checks for every step (no DHCP probe — that one is on demand)."""
    network: ipaddress.IPv4Network | None = None
    if gateway_ip and subnet:
        try:
            network = ipaddress.ip_network(f"{gateway_ip}/{subnet}", strict=False)
        except ValueError:
            network = None
    lease_file = lease_file or DEFAULT_LEASE_FILE
    link = link_state(iface, sys_net=sys_net)
    address = client_address(iface, gateway_ip, run=run) if link.ok else \
        Check(False, "waiting", "the cable comes first")
    serving = serving_status(binding, iface)
    leases = client_leases(lease_file, network)
    device = first_device(leases, devices)
    return {
        "iface": iface,
        "gateway_ip": gateway_ip,
        "network": str(network) if network else "",
        "cable": link.as_dict(),
        "address": address.as_dict(),
        "serving": serving.as_dict(),
        "first_device": device.as_dict(),
        "lease_count": len(leases),
        "lease_file": lease_file,
    }
