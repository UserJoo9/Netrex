"""Configurable dynamic DHCP pool range (issue #156, first part).

The pool already existed in ``config.yaml`` (``dhcp.pool_start`` /
``dhcp.pool_end``) and in the setup-generated dnsmasq fragment, but the
dashboard could not show, validate, save or apply it — changing it meant
hand-editing two files and restarting dnsmasq. This module is the missing
piece, following the ``quota.dns_mode`` pattern:

* :func:`normalize` validates a posted range against the LAN subnet and
  returns non-blocking warnings (gateway / static-lease overlap);
* :func:`patch_gateway_conf` rewrites the untagged IPv4 ``dhcp-range`` line
  in the setup-owned fragment (tagged guest-VLAN and IPv6 ranges untouched);
* :func:`patch_config_yaml` keeps ``config.yaml`` in agreement, so a setup
  re-run (``scripts/config_carry.py``) carries the dashboard value over;
* :class:`DhcpPool` applies both files transactionally: write, ``dnsmasq
  --test``, restart, verify active — any failure restores both files and
  restarts dnsmasq on the old config.

Defaults are exactly the pre-existing behaviour: with no saved setting the
config.yaml values stand and nothing here writes anything.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import subprocess
from pathlib import Path
from typing import Any, Callable

log = logging.getLogger("quota.dhcp_pool")

RunCommand = Callable[[list[str]], tuple[int, str]]

SETTING_KEY = "dhcp_pool"
GATEWAY_CONF = Path("/etc/dnsmasq.d/quota-gateway.conf")


def _default_run(argv: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=20)
    except FileNotFoundError:
        return 127, f"{argv[0]}: not found"
    except subprocess.TimeoutExpired:
        return 124, f"{argv[0]}: timed out"
    return proc.returncode, (proc.stdout or proc.stderr or "")


def lan_network(gateway_ip: str, subnet_mask: str) -> ipaddress.IPv4Network:
    """The client LAN network derived from gateway + mask (ValueError if bad)."""
    try:
        return ipaddress.ip_network(f"{gateway_ip}/{subnet_mask}", strict=False)
    except ValueError:
        raise ValueError("the LAN gateway/subnet configuration is invalid") from None


def normalize(raw: dict[str, Any] | None, *, gateway_ip: str, subnet_mask: str,
              static_ips: list[str] | None = None) -> dict[str, Any]:
    """Validate a posted/saved pool; ``ValueError`` with a plain message.

    Returns ``{pool_start, pool_end, warnings}``. Overlap with the gateway
    or a static reservation is a warning, not a refusal: dnsmasq itself
    never hands a reserved address to another device, and the admin may be
    mid-migration — but they must see it."""
    src = raw or {}
    try:
        start = ipaddress.IPv4Address(str(src.get("pool_start") or "").strip())
        end = ipaddress.IPv4Address(str(src.get("pool_end") or "").strip())
    except ValueError:
        raise ValueError("the DHCP pool start and end must be valid IPv4 addresses") from None
    net = lan_network(gateway_ip, subnet_mask)
    if start not in net or end not in net:
        raise ValueError(f"the DHCP pool must sit inside the LAN subnet {net}")
    if start > end:
        raise ValueError("the DHCP pool start must not be after its end")
    if start in (net.network_address, net.broadcast_address) or \
            end in (net.network_address, net.broadcast_address):
        raise ValueError("the DHCP pool must not include the network or broadcast address")
    warnings: list[str] = []
    try:
        gw = ipaddress.IPv4Address(gateway_ip)
    except ValueError:
        gw = None
    if gw is not None and start <= gw <= end:
        warnings.append(
            f"The DHCP pool contains the gateway address {gw} — a device "
            "could be handed the gateway's own address. Move the pool so "
            "the gateway sits outside it.")
    inside = []
    for ip in static_ips or []:
        try:
            addr = ipaddress.IPv4Address(str(ip).strip())
        except ValueError:
            continue
        if start <= addr <= end:
            inside.append(str(addr))
    if inside:
        warnings.append(
            "Static reservations inside the DHCP pool: "
            + ", ".join(sorted(inside))
            + ". dnsmasq keeps those for their devices, but a pool that "
              "excludes reservations is easier to reason about.")
    return {"pool_start": str(start), "pool_end": str(end), "warnings": warnings}


_RANGE_RE = re.compile(r"^\s*dhcp-range\s*=\s*(?P<rest>\S.*?)\s*(?:#.*)?$")


def _is_main_ipv4_range(line: str) -> bool:
    """True for the untagged IPv4 pool line (not guest-VLAN, not IPv6)."""
    m = _RANGE_RE.match(line)
    if not m:
        return False
    first = m.group("rest").split(",")[0].strip()
    if first.startswith("set:") or ":" in first:
        return False
    try:
        ipaddress.IPv4Address(first)
    except ValueError:
        return False
    return True


def patch_gateway_conf(text: str, cfg: dict[str, Any], *, subnet_mask: str,
                       lease_hours: int) -> str:
    """Replace the main IPv4 ``dhcp-range`` line (append if absent).

    ``dhcp-sequential-ip`` and any other lines are preserved; only the one
    untagged IPv4 range line is rewritten."""
    line = (f"dhcp-range={cfg['pool_start']},{cfg['pool_end']},"
            f"{subnet_mask},{int(lease_hours)}h")
    lines = text.splitlines()
    for i, existing in enumerate(lines):
        if _is_main_ipv4_range(existing):
            lines[i] = line
            return "\n".join(lines) + "\n"
    lines.append(line)
    return "\n".join(lines) + "\n"


def patch_config_yaml(text: str, cfg: dict[str, Any]) -> str:
    """Set ``dhcp.pool_start`` / ``dhcp.pool_end`` in config.yaml text.

    Line-based (comments and unrelated keys preserved). Inserts the keys
    under an existing ``dhcp:`` section, or appends the section."""
    lines = text.splitlines()
    in_dhcp = False
    dhcp_at: int | None = None
    seen: set[str] = set()
    for i, line in enumerate(lines):
        if re.match(r"^dhcp\s*:\s*(?:#.*)?$", line):
            in_dhcp = True
            dhcp_at = i
            continue
        if in_dhcp and re.match(r"^\S", line):
            in_dhcp = False
        if in_dhcp:
            m = re.match(r"^(\s+)(pool_start|pool_end)\s*:.*$", line)
            if m:
                key = m.group(2)
                current = line.split(":", 1)[1].split("#")[0].strip()
                if current != cfg[key]:
                    lines[i] = f"{m.group(1)}{key}: {cfg[key]}"
                seen.add(key)
    missing = [k for k in ("pool_start", "pool_end") if k not in seen]
    if missing:
        insert = [f"  {k}: {cfg[k]}" for k in missing]
        if dhcp_at is None:
            lines += ["dhcp:"] + insert
        else:
            lines[dhcp_at + 1:dhcp_at + 1] = insert
    return "\n".join(lines) + "\n"


class DhcpPool:
    """Applies the normalized pool to the host. Never raises."""

    def __init__(self, *, run: RunCommand | None = None,
                 gateway_conf_path: Path | None = None,
                 config_yaml_path: Path | None = None) -> None:
        self.run = run or _default_run
        self.gateway_conf_path = gateway_conf_path or GATEWAY_CONF
        self.config_yaml_path = config_yaml_path
        self.last_error = ""

    @staticmethod
    def _read(path: Path) -> str | None:
        try:
            return path.read_text(encoding="utf-8")
        except OSError:
            return None

    def _dnsmasq_active(self) -> bool:
        return self.run(["systemctl", "is-active", "--quiet", "dnsmasq"])[0] == 0

    def apply(self, cfg: dict[str, Any], *, subnet_mask: str,
              lease_hours: int) -> bool:
        """Make host files match ``cfg`` transactionally. Idempotent: no
        file change means no dnsmasq restart. Returns True when applied
        (or already matching); on failure both files are rolled back."""
        try:
            desired: dict[Path, str] = {}
            gateway_text = self._read(self.gateway_conf_path)
            if gateway_text is not None:
                desired[self.gateway_conf_path] = patch_gateway_conf(
                    gateway_text, cfg, subnet_mask=subnet_mask,
                    lease_hours=lease_hours)
            if self.config_yaml_path is not None:
                yaml_text = self._read(self.config_yaml_path)
                if yaml_text is not None:
                    desired[self.config_yaml_path] = patch_config_yaml(yaml_text, cfg)
            before = {p: self._read(p) for p in desired}
            changed = {p: c for p, c in desired.items() if before[p] != c}
            if not changed:
                self.last_error = ""
                return True
            for path, content in changed.items():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            if not self._restart_dnsmasq():
                for path, content in before.items():
                    if content is None:
                        path.unlink(missing_ok=True)
                    else:
                        path.write_text(content, encoding="utf-8")
                self.run(["systemctl", "restart", "dnsmasq"])
                raise RuntimeError(
                    "dnsmasq did not start with the new DHCP pool; rolled back")
            self.last_error = ""
            return True
        except Exception as exc:  # noqa: BLE001 — never kills a tick
            self.last_error = str(exc)
            log.error("DHCP pool apply failed: %s", exc)
            return False

    def _restart_dnsmasq(self) -> bool:
        code, out = self.run(["dnsmasq", "--test"])
        if code not in (0, 127):        # 127: no binary (dev box) — restart anyway
            log.error("dnsmasq config rejected: %s", out.strip())
            return False
        self.run(["systemctl", "restart", "dnsmasq"])
        return self._dnsmasq_active()
