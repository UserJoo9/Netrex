#!/usr/bin/env python3
"""Carry an admin's settings across a re-run of ``setup_gateway_kali.sh``.

The setup script regenerates ``/etc/quota-gateway/config.yaml`` from its own
variables. Every package upgrade (deb / rpm / Arch / tarball / in-app updater)
re-runs it, so anything the script does not write itself used to be lost on each
update. This helper has two jobs, both standard library only (it runs under the
system ``python3``, before/without the app's venv):

``defaults OLD``
    Print ``NAME=value`` lines for the network variables the script takes from the
    environment (client subnet, pool, lease time, router/uplink address, ...) read
    from the existing config, so a re-run keeps the admin's real network instead of
    the factory defaults. Only validated values are printed.

``merge OLD NEW``
    Append to NEW every nested key that OLD has and NEW lacks, inside the sections
    both files share (``dhcp``, ``engine``, ``web``, ``shaping``, ``history``), and let
    the OLD value win for the "tunable" keys listed in ``KEEP_OLD`` (the script only
    writes those as first-run defaults). Top-level sections only OLD has are copied
    whole (the script's own merge did that already; it is repeated here so one call
    does the whole job).
"""

from __future__ import annotations

import ipaddress
import re
import sys

#: ``section -> keys`` whose OLD value beats the one the setup script just wrote.
#: These are first-run defaults the admin may have tuned; everything the script
#: derives from the machine (interface, topology, router, subnets, ARP lock, ...)
#: stays NEW — except the network variables, which ``defaults`` feeds back in.
KEEP_OLD: dict[str, frozenset[str]] = {
    "dhcp": frozenset({"enable", "dns_forward", "lease_file"}),
    "engine": frozenset({"enabled", "backend", "table", "panel_port80_redirect"}),
    "shaping": frozenset({"enabled", "lan_rate_mbps", "ifb"}),
    "history": frozenset({"enabled", "retention_days"}),
    "web": frozenset({"host", "port"}),
}

MARKER = "# --- carried over from the previous config.yaml ---"
_TOP = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*):(.*)$")
_SUB = re.compile(r"^( {2}|\t)([A-Za-z_][A-Za-z0-9_]*):(.*)$")


def _strip(v: str) -> str:
    v = v.split(" #", 1)[0].strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        v = v[1:-1]
    return v


def parse(text: str) -> tuple[dict[str, dict], list[str]]:
    """Return ``{section: {"head": line, "keys": {k: [lines]}, "order": [k], "flow": bool,
    "lines": [all lines]}}`` and the top-level order. Text level, comment preserving."""
    out: dict[str, dict] = {}
    order: list[str] = []
    cur: dict | None = None
    pend: list[str] = []
    key: str | None = None
    for line in text.splitlines():
        m = _TOP.match(line)
        if m:
            name, rest = m.group(1), m.group(2).strip()
            cur = {"head": line, "keys": {}, "order": [], "pre": pend,
                   "flow": bool(rest) and not rest.startswith("#"), "lines": [line]}
            out[name] = cur
            order.append(name)
            pend, key = [], None
        elif cur is not None and (line.startswith((" ", "\t")) or not line.strip()):
            cur["lines"].append(line)
            s = _SUB.match(line)
            if s:
                key = s.group(2)
                cur["keys"][key] = [line]
                cur["order"].append(key)
            elif key is not None and line.strip():
                cur["keys"][key].append(line)
        elif line.startswith("#"):
            if line.strip() != MARKER:      # our own header is re-added, never carried
                pend.append(line)
            cur, key = None, None
        else:
            pend, cur, key = [], None, None
    return out, order


def scalar(section: dict | None, key: str) -> str | None:
    if not section or key not in section["keys"]:
        return None
    m = _SUB.match(section["keys"][key][0])
    return _strip(m.group(3)) if m else None


def _flow_items(section: dict) -> dict[str, str]:
    """``shaping: {enabled: true, interface: eth0}`` -> {"enabled": "true", ...}."""
    m = re.match(r"^[A-Za-z_]\w*:\s*\{(.*)\}\s*(#.*)?$", section["head"])
    items: dict[str, str] = {}
    if m:
        for part in re.split(r",\s*(?![^\[]*\])", m.group(1)):
            if ":" in part:
                k, v = part.split(":", 1)
                items[k.strip()] = _strip(v)
    return items


def _get(sections: dict, name: str, key: str) -> str | None:
    sec = sections.get(name)
    if sec is None:
        return None
    return _flow_items(sec).get(key) if sec["flow"] else scalar(sec, key)


def _ip(v: str | None) -> str | None:
    try:
        return str(ipaddress.IPv4Address(v)) if v else None
    except ValueError:
        return None


def _net(v: str | None) -> str | None:
    try:
        return str(ipaddress.IPv4Network(v, strict=False)) if v else None
    except ValueError:
        return None


def defaults(old_text: str) -> dict[str, str]:
    s, _ = parse(old_text)
    out: dict[str, str] = {}

    def put(name: str, val: str | None) -> None:
        if val:
            out[name] = val

    put("CLIENT_IP", _ip(_get(s, "dhcp", "gateway_ip")))
    put("SUBNET_MASK", _ip(_get(s, "dhcp", "subnet")))
    put("POOL_START", _ip(_get(s, "dhcp", "pool_start")))
    put("POOL_END", _ip(_get(s, "dhcp", "pool_end")))
    put("WAN_GATEWAY", _ip(_get(s, "dhcp", "lan_router_ip")))
    put("LAN_IP", _ip(_get(s, "dhcp", "uplink_ip")))
    cidr = _get(s, "dhcp", "lan_cidr")
    if cidr and cidr.isdigit() and 8 <= int(cidr) <= 30:
        out["LAN_CIDR"] = cidr
    lh = _get(s, "dhcp", "lease_hours")
    if lh and lh.isdigit() and int(lh) > 0:
        out["LEASE_HOURS"] = lh
    redirect = (_get(s, "engine", "panel_port80_redirect") or "").lower()
    if redirect in ("true", "false", "yes", "no", "on", "off", "1", "0"):
        out["PANEL_PORT80_REDIRECT"] = (
            "false" if redirect in ("false", "no", "off", "0") else "true")
    net = _net(_get(s, "engine", "client_subnet"))
    put("CLIENT_NET", net)
    dns = _get(s, "dhcp", "lan_dns_servers") or ""
    parts = [p.strip() for p in dns.strip("[]").split(",") if p.strip()]
    if len(parts) >= 2:
        put("UPSTREAM_DNS", _ip(_strip(parts[1])))
    return out


def merge(old_text: str, new_text: str) -> str:
    old, old_order = parse(old_text)
    new, _ = parse(new_text)
    lines = new_text.rstrip("\n").split("\n")

    # 1. old value wins for the tunables (block-style sections only)
    for sec, keys in KEEP_OLD.items():
        o, n = old.get(sec), new.get(sec)
        if not o or not n or o["flow"] or n["flow"]:
            continue
        for k in keys:
            if k in o["keys"] and k in n["keys"] and o["keys"][k] != n["keys"][k]:
                block_new = "\n".join(n["keys"][k])
                text = "\n".join(lines)
                if block_new in text:
                    lines = text.replace(block_new, "\n".join(o["keys"][k]), 1).split("\n")
                    new, _ = parse("\n".join(lines))

    text = "\n".join(lines) + "\n"

    # 2. keys only OLD has, inside shared sections: insert at the end of that section
    new, new_order = parse(text)
    cur = text.rstrip("\n").split("\n")
    for sec in new_order:
        o, n = old.get(sec), new[sec]
        if not o or o["flow"] or n["flow"]:
            continue
        add: list[str] = []
        for k in o["order"]:
            if k not in n["keys"]:
                add.extend(o["keys"][k])
        if not add:
            continue
        # position: right after the last non-blank line of the section in `cur`
        start = cur.index(n["head"])
        end = start + 1
        while end < len(cur) and (cur[end].startswith((" ", "\t")) or not cur[end].strip()):
            end += 1
        while end > start + 1 and not cur[end - 1].strip():
            end -= 1
        cur[end:end] = add
        new, new_order = parse("\n".join(cur) + "\n")

    # 3. sections only OLD has
    extra = [k for k in old_order if k not in new]
    out = "\n".join(cur).rstrip("\n") + "\n"
    if extra:
        out += "\n" + MARKER + "\n"
        for k in extra:
            out += "\n".join(old[k]["pre"] + old[k]["lines"]).rstrip() + "\n"
    return out


def main(argv: list[str]) -> int:
    if len(argv) >= 3 and argv[1] == "defaults":
        with open(argv[2], encoding="utf-8") as f:
            for k, v in defaults(f.read()).items():
                print(f"{k}={v}")
        return 0
    if len(argv) >= 4 and argv[1] == "merge":
        with open(argv[2], encoding="utf-8") as f:
            old = f.read()
        with open(argv[3], encoding="utf-8") as f:
            new = f.read()
        merged = merge(old, new)
        tmp = argv[3] + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(merged)
        import os
        os.replace(tmp, argv[3])
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
