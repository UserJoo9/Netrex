"""Device identity: stable names, merge suggestions, mDNS capture.

A modern phone/tablet rotates its private (locally-administered) MAC, so
one physical device fragments into several rows — each with its own slice
of usage history and, worse, its own onboarding lock. The MAC is the
enforcement key and cannot be wished away, but the device usually keeps
announcing stable names: the DHCP hostname in its lease request and the
mDNS instance name it advertises on the LAN ("Living-Room-TV._airplay…").

This module is the pure-logic half:

* :func:`normalize_name` — comparable form of a learned/admin name;
* :func:`merge_suggestions` — device pairs that look like one physical
  device (same normalized hostname / mDNS name / admin name). Suggestions
  only: merging is always an explicit admin action, never automatic;
* mDNS wire helpers — build one PTR query for the common service types
  and parse responses into ``{ip: instance_name}``. Stdlib only, no
  zeroconf dependency; the socket work lives in run.py's throttled
  maintenance step and every failure degrades to "no names learned".

Settings (DB ``settings`` key ``identity``): how many offline days before
a device row is archived (display only), 0 disables archiving.
"""

from __future__ import annotations

import re
import struct
from typing import Any, Iterable

SETTING_KEY = "identity"
DEFAULTS: dict[str, Any] = {"archive_offline_days": 30}
MAX_ARCHIVE_DAYS = 3650

#: Service types worth asking about: they cover phones, TVs, speakers,
#: printers and computers, and their instance names are usually the
#: human name of the device. One PTR query each, answers collected for a
#: couple of seconds every few minutes — negligible LAN chatter.
MDNS_SERVICES = (
    "_airplay._tcp.local",
    "_googlecast._tcp.local",
    "_spotify-connect._tcp.local",
    "_ipp._tcp.local",
    "_smb._tcp.local",
    "_ssh._tcp.local",
    "_http._tcp.local",
    "_companion-link._tcp.local",
)

# Names that identify nothing: every second router/phone announces one of
# these, so matching on them would suggest merging strangers.
_GENERIC_NAMES = {
    "", "android", "iphone", "ipad", "localhost", "unknown", "device",
    "smartphone", "phone", "tablet", "tv", "computer", "pc", "laptop",
    "desktop", "router", "gateway", "host", "user", "admin", "default",
    "androidtv", "chromecast", "apple-tv", "appletv",
}

_SUFFIX_RE = re.compile(r"(\.local|\.lan|\.home|\.internal)$")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9\u0600-\u06ff]+")


def normalize_name(raw: str) -> str:
    """Comparable form of a device name: lowercased, domain suffix and
    punctuation stripped, whitespace collapsed to single dashes.

    "Mac-Mini.local" / "mac mini" / "MAC_MINI" all become "mac-mini".
    Returns "" for generic names that carry no identity signal."""
    name = (raw or "").strip().lower()
    # mDNS instance names arrive as "Instance._service._tcp.local" — the
    # instance label is the identity, the rest is the service type.
    if "._" in name:
        name = name.split("._", 1)[0]
    name = _SUFFIX_RE.sub("", name)
    name = _NON_ALNUM_RE.sub("-", name).strip("-")
    if name in _GENERIC_NAMES or len(name) < 3:
        return ""
    return name


def device_identity_names(dev: Any) -> set[str]:
    """Normalized identity signals of one device row (admin name counts:
    the admin naming two rows the same is itself a strong hint)."""
    names = set()
    for raw in (getattr(dev, "hostname", ""), getattr(dev, "mdns_name", ""),
                getattr(dev, "name", "")):
        norm = normalize_name(raw or "")
        if norm:
            names.add(norm)
    return names


def merge_suggestions(devices: Iterable[Any],
                      gateway_mac: str = "") -> list[dict[str, Any]]:
    """Pairs of device rows that look like one physical device.

    A pair is suggested when both rows share a normalized identity name.
    The survivor is the row seen most recently (the address the device
    currently wears); ties break toward the row with an admin name, then
    the older row. Archived rows still participate — a stale duplicate is
    exactly what merging cleans up. The gateway device never participates.
    """
    rows = [d for d in devices if d.mac != gateway_mac]
    by_name: dict[str, list[Any]] = {}
    for dev in rows:
        for name in device_identity_names(dev):
            by_name.setdefault(name, []).append(dev)
    seen_pairs: set[tuple[int, int]] = set()
    out: list[dict[str, Any]] = []
    for name, group in sorted(by_name.items()):
        if len(group) < 2:
            continue
        ranked = sorted(
            group,
            key=lambda d: (d.last_seen or 0.0, bool(d.name), -d.id),
            reverse=True)
        survivor = ranked[0]
        for dup in ranked[1:]:
            pair = (survivor.id, dup.id)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            out.append({
                "survivor_id": survivor.id,
                "duplicate_id": dup.id,
                "matched_name": name,
                "same_user": survivor.user_id == dup.user_id,
            })
    return out


def normalize_settings(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Validate the saved/posted identity settings."""
    src = dict(DEFAULTS)
    src.update({k: v for k, v in (raw or {}).items() if k in DEFAULTS})
    try:
        days = int(src["archive_offline_days"])
    except (TypeError, ValueError):
        raise ValueError("archive_offline_days must be a number") from None
    if days < 0 or days > MAX_ARCHIVE_DAYS:
        raise ValueError(
            f"archive_offline_days must be between 0 and {MAX_ARCHIVE_DAYS}")
    return {"archive_offline_days": days}


# -- mDNS wire format (RFC 6762 / 1035 name compression) --------------------

_QTYPE_PTR, _QTYPE_SRV, _QTYPE_A = 12, 33, 1


def build_mdns_query(services: Iterable[str] = MDNS_SERVICES) -> bytes:
    """One mDNS query packet asking PTR for each service type."""
    questions = b""
    count = 0
    for service in services:
        for label in service.rstrip(".").split("."):
            encoded = label.encode("utf-8", "ignore")[:63]
            questions += bytes([len(encoded)]) + encoded
        questions += b"\x00" + struct.pack(">HH", _QTYPE_PTR, 1)
        count += 1
    return struct.pack(">HHHHHH", 0, 0, count, 0, 0, 0) + questions


def _read_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Read a (possibly compressed) DNS name; return (name, next_offset)."""
    labels: list[str] = []
    jumped = False
    next_offset = offset
    hops = 0
    while offset < len(packet):
        length = packet[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                break
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                next_offset = offset + 2
                jumped = True
            offset = pointer
            hops += 1
            if hops > 16:  # compression loop: give up on this name
                break
            continue
        offset += 1
        label = packet[offset:offset + length]
        labels.append(label.decode("utf-8", "replace"))
        offset += length
    if not jumped:
        next_offset = offset
    return ".".join(labels), next_offset


def parse_mdns_response(packet: bytes) -> dict[str, str]:
    """Extract ``{ipv4: instance_name}`` from one mDNS response packet.

    Follows PTR (service -> instance) + SRV (instance -> host) + A
    (host -> IPv4) chains inside the packet; also accepts an A record
    whose owner is the instance host directly. Anything malformed yields
    whatever was decoded so far — mDNS is a hint, never a hard failure."""
    if len(packet) < 12:
        return {}
    _tid, _flags, qd, an, ns, ar = struct.unpack(">HHHHHH", packet[:12])
    offset = 12
    for _ in range(qd):
        _name, offset = _read_name(packet, offset)
        offset += 4
        if offset > len(packet):
            return {}
    instance_host: dict[str, str] = {}   # instance -> host target
    host_ip: dict[str, str] = {}         # host -> ipv4
    instances: set[str] = set()
    for _ in range(an + ns + ar):
        if offset >= len(packet):
            break
        name, offset = _read_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack(
            ">HHIH", packet[offset:offset + 10])
        offset += 10
        rdata = packet[offset:offset + rdlen]
        if rtype == _QTYPE_PTR and rdata:
            instance, _ = _read_name(packet, offset)
            if instance:
                instances.add(instance)
        elif rtype == _QTYPE_SRV and len(rdata) > 6:
            target, _ = _read_name(packet, offset + 6)
            if name and target:
                instance_host[name] = target
                instances.add(name)
        elif rtype == _QTYPE_A and len(rdata) == 4:
            host_ip[name] = ".".join(str(b) for b in rdata)
        offset += rdlen
    out: dict[str, str] = {}
    for instance in instances:
        host = instance_host.get(instance, instance)
        ip = host_ip.get(host) or host_ip.get(instance)
        label = instance.split("._", 1)[0].strip()
        if ip and label:
            out.setdefault(ip, label)
    return out
