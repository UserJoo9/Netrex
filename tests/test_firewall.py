from __future__ import annotations

import asyncio
_cached_loop = None
def _get_loop():
    global _cached_loop
    if _cached_loop is None or _cached_loop.is_closed():
        _cached_loop = asyncio.new_event_loop()
        asyncio.set_event_loop(_cached_loop)
    return _cached_loop
"""Firewall module tests (``quota.firewall``).

Covers the 9 acceptance sections with a fake ``nft`` binary (same pattern as
test_nftables.py — no root / no kernel on the dev box):

1. mode-aware posture (LAN permissive / WAN default-deny, topology-derived)
2. never breaks quota/accounting (own table, priority -100, LAN pass-through)
3. safe-apply snapshot + watchdog auto-revert + last-good restore
4. bans / SYN-flood guard / brute-force hook / port-scan detection
5. allow/deny CIDR lists (deny > allow) + ordered custom rules
6. port forwards + DMZ (WAN-only; API 409 in LAN)
7. logging: every drop/ban/apply surfaces a level+timestamped event
8. reconcile convergence (no rebuild when unchanged; converges on change)
9. API surface: CRUD, revert, ban/unban, geo, 409/404, auth, brute-force ban

Every test shuts the manager down (the safe-apply watchdog schedules an
``asyncio.sleep``; a leaked task on an unclosed loop hangs the pytest process
at exit) — the ``env`` fixture guarantees it via ``yield``/finally.
"""


# import asyncio
import ipaddress
import json
import os
import re
from pathlib import Path
from typing import Any, NamedTuple

import pytest
from fastapi.testclient import TestClient

from api.app import create_app
from core.config import Config
from quota import db as _db
from quota.engine import SnapshotHolder
from quota.firewall import (
    CHAIN_DNAT,
    CHAIN_FORWARD,
    CHAIN_INPUT,
    COUNTER_BAN_DROP,
    COUNTER_SYN_DROP,
    COUNTER_SYN_PASS,
    COUNTER_WAN_FWD_DROP,
    COUNTER_WAN_IN_DROP,
    SET_ALLOW,
    SET_BANS,
    SET_DENY,
    SET_SCAN,
    FirewallManager,
    render_commands,
)
from quota.service import QuotaService

TZ = "Africa/Cairo"

LOCAL_NETS = ["192.168.1.0/24", "192.168.2.0/24"]
BOX_IPS = ["192.168.2.1", "192.168.1.1"]


def _run(coro):
    return _get_loop().run_until_complete(coro)


def _find_v6(text: str) -> str | None:
    """First IPv6 literal in ``text`` (bare address or CIDR), else None.

    Proved against real nft 1.0.9 (``unshare -r -n nft --check -f``):
    a v6 literal in an ``ip saddr`` rule or an ``ipv4_addr`` set element is
    rejected, while ``192.168.2.10:22`` (v4:port) is not an IPv6 literal.
    """
    for tok in re.split(r"[\s{},;]+", text):
        tok = tok.strip()
        if not tok or ":" not in tok:
            continue
        parsed = None
        try:
            parsed = ipaddress.ip_address(tok)
        except ValueError:
            try:
                parsed = ipaddress.ip_network(tok, strict=False)
            except ValueError:
                continue
        if parsed.version == 6:
            return tok
    return None


class FakeNft:
    """In-memory stand-in for ``nft`` scoped to the ``quota_firewall`` table.

    Records every invocation; simulates the sets, named counters, the
    ``-j list set`` / ``-j list counters`` JSON the manager parses, and the
    ``list chain`` text the watchdog self-audit reads.
    """

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.rules: list[str] = []
        self.elements: dict[str, set[str]] = {SET_ALLOW: set(), SET_DENY: set()}
        self.bans: dict[str, int] = {}   # ip -> timeout seconds
        self.counters: dict[str, int] = {}  # name -> packets
        self.scan_set: dict[str, int] = {}  # ip -> syn packets
        self.chain_rules: dict[str, list[str]] = {}  # hook -> [expr]
        #: set name -> nft address type (from `add set` lines; the real table
        #: defines every set as ipv4_addr).
        self.set_types: dict[str, str] = {SET_ALLOW: "ipv4_addr",
                                          SET_DENY: "ipv4_addr",
                                          SET_BANS: "ipv4_addr",
                                          SET_SCAN: "ipv4_addr"}
        #: test hook: any `add` command whose text contains this substring is
        #: rejected by nft (simulates a kernel rejection validation cannot see).
        self.fail_substring: str | None = None
        #: file modes (st_mode & 0o777) of every `-f` script the fake read.
        self.script_modes: list[int] = []
        #: text of the most recent `-f` script the fake read.
        self.last_script: str = ""
        #: persistent write failure (add/flush/delete/reset all return 1).
        self.reject_writes = False
        #: simulates `nft flush ruleset` having wiped the table
        self.table_gone = False

    def _counters_json(self) -> tuple[int, str]:
        entries = [{"name": name, "value": {"packets": packets, "bytes": packets * 96}}
                   for name, packets in self.counters.items()]
        return 0, json.dumps({"counters": entries})

    def _scan_json(self) -> tuple[int, str]:
        return 0, json.dumps({
            "set": {"elem": {ip: {"counter": {"packets": n}}
                             for ip, n in self.scan_set.items()}}})

    def _validate_script_line(self, line: str,
                              set_types: dict[str, str]) -> str | None:
        """Validate one nft script line (v6 rejection); None when valid.

        ``set_types`` is updated in order as `add set` lines are seen, so an
        element line is checked against the set's type as declared in the
        same script (real nft resolves the same way)."""
        toks = line.split()
        if len(toks) >= 2 and toks[0] == "add" and toks[1] == "set":
            m = re.search(r"type\s+(ipv[46]_addr)", line)
            if m and len(toks) >= 5:
                set_types[toks[4]] = m.group(1)
            return None
        if len(toks) >= 2 and toks[0] == "add" and toks[1] == "element":
            name = toks[4] if len(toks) >= 5 else ""
            if set_types.get(name, "ipv4_addr") == "ipv4_addr":
                bad = _find_v6(line)
                if bad:
                    return (f"fake: IPv6 value {bad!r} in ipv4_addr set "
                            f"{name}")
            return None
        bad = _find_v6(line)
        if bad:
            return f"fake: IPv6 value {bad!r} is not valid here"
        return None

    @staticmethod
    def _script_line_argv(line: str) -> list[str]:
        """Rebuild the per-command argv for one serialized script line.

        The manager serializes each rendered command with " ".join(cmd), so
        ``inet quota_firewall`` (one argv element) becomes two words on the
        line; this folds it back so the per-command branches see the same
        argv shape they get from a direct call."""
        toks = line.split()
        verb, obj = toks[0], toks[1]
        table = "inet quota_firewall"
        if verb == "add" and obj == "table":
            return ["add", "table", table]
        if verb == "flush":
            return ["flush", "table", table]
        if verb == "add" and obj == "chain":
            return ["add", "chain", table, toks[4], " ".join(toks[5:])]
        if verb == "add" and obj == "set":
            return ["add", "set", table, toks[4], " ".join(toks[5:])]
        if verb == "add" and obj == "counter":
            return ["add", "counter", table, toks[4]]
        if verb == "add" and obj == "element":
            return ["add", "element", table, toks[4], " ".join(toks[5:])]
        if verb == "add" and obj == "rule":
            return ["add", "rule", table, toks[4], " ".join(toks[5:])]
        if verb == "delete" and obj == "element":
            return ["delete", "element", table, toks[4], " ".join(toks[5:])]
        return toks

    def _run_script(self, args: list[str]) -> tuple[int, str]:
        """Handle ``nft [-f FILE | --check -f FILE]`` all-or-nothing.

        Proved against real nft 1.0.9 in a user namespace: a mid-file failure
        leaves the previous ruleset byte-identical (the `flush table` inside
        the failed script does NOT take effect), and `--check` validates
        without mutating anything."""
        check = args[0] in ("--check", "-c")
        try:
            fidx = args.index("-f")
            path = args[fidx + 1]
        except (ValueError, IndexError):
            return 1, "fake: -f requires a file"
        try:
            self.script_modes.append(os.stat(path).st_mode & 0o777)
        except OSError as exc:
            return 1, f"fake: cannot stat {path}: {exc}"
        try:
            text = Path(path).read_text(encoding="utf-8")
        except OSError as exc:
            return 1, f"fake: cannot read {path}: {exc}"
        self.last_script = text
        lines = [ln.strip() for ln in text.splitlines()
                 if ln.strip() and not ln.strip().startswith("#")]
        # Validation pass: the WHOLE script before ANY mutation.
        set_types = dict(self.set_types)
        for ln in lines:
            err = self._validate_script_line(ln, set_types)
            if err:
                return 1, err
        if self.fail_substring and self.fail_substring in text:
            return 1, (f"fake: nft rejected script containing "
                       f"{self.fail_substring!r}")
        if check:
            return 0, ""
        if self.reject_writes:
            return 1, "fake: write rejected"
        saved = self.reject_writes
        self.reject_writes = False
        try:
            for ln in lines:
                code, out = self(["nft", *self._script_line_argv(ln)])
                if code != 0:
                    return code, out
        finally:
            self.reject_writes = saved
        return 0, ""

    def __call__(self, argv: list[str]) -> tuple[int, str]:
        self.calls.append(list(argv))
        if argv[0] != "nft":
            return 1, f"unknown binary {argv[0]}"
        args = argv[1:]
        if args and args[0] in ("-f", "--check", "-c"):
            return self._run_script(args)
        if args and args[0] == "add" and self.fail_substring \
                and self.fail_substring in " ".join(argv):
            return 1, (f"fake: nft rejected {self.fail_substring!r}")
        if self.reject_writes and args[0] in ("add", "flush", "delete", "reset"):
            return 1, "fake: write rejected"
        if args[:2] == ["list", "table"]:
            return (1, "Error: No such file or directory") if self.table_gone else (0, "")
        if args[:2] == ["add", "table"]:
            self.table_gone = False
        if args[0] == "-j":
            if args[1] == "list" and args[2] == "counters":
                return self._counters_json()
            if args[1] == "list" and args[2] == "set":
                return self._scan_json()
            return 0, ""
        if args[0] == "list":
            if args[1] == "chain":
                parts = args[2].split()
                hook = parts[-1]
                lines = ""
                for i, expr in enumerate(self.chain_rules.get(hook, [])):
                    lines += f"\t{expr} # handle {i + 1}\n"
                return 0, lines
            if args[1] == "ruleset":
                return 0, "table inet quota_firewall { }"
            return 0, ""
        if args[0] == "add":
            if args[1] == "rule":
                expr = args[-1]
                bad = _find_v6(expr)
                if bad:
                    return 1, (f"fake: IPv6 value {bad!r} is not valid in "
                               f"an IPv4 rule")
                self.rules.append(expr)
                hook = args[3]
                self.chain_rules.setdefault(hook, []).append(expr)
                return 0, ""
            if args[1] in ("table", "chain"):
                return 0, ""
            if args[1] == "set":
                m = re.search(r"type\s+(ipv[46]_addr)", args[-1])
                if m:
                    self.set_types[args[3]] = m.group(1)
                return 0, ""
            if args[1] == "counter":
                self.counters.setdefault(args[-1], 0)
                return 0, ""
            if args[1] == "element":
                # ban_ip/scan/seed use "inet quota_firewall fw_bans" (one arg);
                # render uses ["inet quota_firewall", "fw_allow", "{...}"] (split).
                if len(args) >= 4 and args[3] in (SET_ALLOW, SET_DENY, SET_BANS):
                    name = args[3]
                else:
                    name = args[2].split()[-1]
                members = {m.strip()
                           for m in args[-1].strip("{}").split(",") if m.strip()}
                if self.set_types.get(name, "ipv4_addr") == "ipv4_addr":
                    for m in members:
                        bad = _find_v6(m.split()[0] if m.split() else m)
                        if bad:
                            return 1, (f"fake: IPv6 value {bad!r} in "
                                       f"ipv4_addr set {name}")
                if name == SET_BANS:
                    for m in members:
                        ip, _, timeout = m.partition("timeout")
                        self.bans[ip.strip()] = int(timeout.strip().rstrip("s"))
                else:
                    self.elements.setdefault(name, set()).update(members)
                return 0, ""
            return 0, ""
        if args[0] == "flush" and args[1] == "table":
            # Real nft `flush table` clears rules but NOT set elements
            # (proved in a user namespace: elements survive the flush).
            self.rules = []
            self.chain_rules = {}
            return 0, ""
        if args[0] == "delete" and args[1] == "element":
            name = args[2].split()[-1]
            members = {m.strip() for m in args[-1].strip("{}").split(",") if m.strip()}
            if name == SET_BANS:
                for m in members:
                    self.bans.pop(m, None)
            return 0, ""
        if args[0] == "reset":
            return 0, ""
        return 0, ""


class Env(NamedTuple):
    fw: FirewallManager
    db: Any
    fake: FakeNft
    cfg: Config


def _make_env(tmp_path, *, fake=None, probe=None, topology="lan") -> Env:
    cfg = Config()
    cfg.engine.client_subnet = "192.168.2.0/24"
    cfg.engine.uplink_subnet = "192.168.1.0/24"
    cfg.engine.topology = topology
    cfg.dhcp.gateway_ip = "192.168.2.1"
    cfg.dhcp.router_ip = "192.168.1.1"
    db = _db.Database(tmp_path / "fw.db")
    _run(db.connect())
    fake = fake or FakeNft()
    fw = FirewallManager(cfg, db, run_command=fake, probe=probe,
                         snapshot_dir=tmp_path / "snaps", web_port=8080)
    return Env(fw, db, fake, cfg)


def _close(env: Env) -> None:
    """Cancel watchdogs + close the DB. A leaked watchdog task (asyncio.sleep)
    on an unclosed loop hangs the pytest process at exit, so this MUST always
    run even when a test's assertions fail."""
    _run(env.fw.shutdown())
    _run(env.db.close())


@pytest.fixture
def env(tmp_path):
    e = _make_env(tmp_path)
    yield e
    _close(e)


def _base_cfg(**overrides) -> dict:
    data = {
        "enabled": True,
        "watchdog_seconds": 45,
        "services": [], "port_forwards": [], "rules": [], "dmz": "",
        "allow_cidrs": [], "deny_cidrs": [],
        "syn_flood": {"rate": 10, "burst": 20},
        "brute_force": {"threshold": 10, "ban_seconds": 1800},
        "scan_detect": {"enabled": True, "syn_threshold": 200, "ban_seconds": 3600},
        "geo_block": False, "wan_confirmed": False,
    }
    data.update(overrides)
    return data


def _rules(cfg_cmds):
    return [c[-1] for c in cfg_cmds if c[0] == "add" and c[1] == "rule"]


# ---------------------------------------------------------------------------
# 1. mode-aware posture (derived from topology, LAN permissive / WAN default-deny)
# ---------------------------------------------------------------------------


def test_lan_render_is_permissive_no_wan_default_deny():
    cmds = render_commands(_base_cfg(), "lan", LOCAL_NETS, BOX_IPS)
    joined = " | ".join(_rules(cmds))
    assert "ppp0" not in joined, "LAN mode must not contain WAN rules"
    assert "limit rate 10/second burst 20 packets" in joined  # box SYN-flood guard
    assert "policy accept" in " ".join(c[-1] for c in cmds)
    assert not any(c[1] == "chain" and CHAIN_DNAT in c for c in cmds)


def test_wan_render_adds_default_deny_on_ppp0():
    cmds = render_commands(_base_cfg(), "wan", LOCAL_NETS, BOX_IPS)
    joined = " | ".join(_rules(cmds))
    # input + forward both default-deny NEW inbound on ppp0 with named counters
    assert f'iifname "ppp0" ct state new counter name {COUNTER_WAN_IN_DROP} drop' in joined
    assert f'iifname "ppp0" ct state new counter name {COUNTER_WAN_FWD_DROP} drop' in joined
    # fw_dnat chain exists in WAN
    assert any(c[1] == "chain" and CHAIN_DNAT in c for c in cmds)
    # dashboard is NOT exposed without wan_confirmed
    assert "tcp dport 8080 accept" not in joined
    # LAN traffic always accepted even under WAN
    for net in LOCAL_NETS:
        assert f"ip saddr {net} accept" in joined


def test_wan_confirmed_exposes_dashboard_only_when_explicit():
    cmds = render_commands(_base_cfg(wan_confirmed=True), "wan", LOCAL_NETS, BOX_IPS)
    assert 'iifname "ppp0" tcp dport 8080 accept' in " | ".join(_rules(cmds))


def test_render_keeps_runtime_web_port_and_geo_cidrs():
    # Regression: the dataclass round-trip in _merge_defaults dropped every
    # "_"-prefixed key, so the injected web port was always 8080 and geo-blocking
    # rendered no rules at all.
    cfg = _base_cfg(wan_confirmed=True, geo_block=True)
    cfg["_web_port"] = 9191
    cfg["_geo_cidrs"] = ["203.0.113.0/24", "198.51.100.0/24"]
    text = " | ".join(_rules(render_commands(cfg, "wan", LOCAL_NETS, BOX_IPS)))
    assert 'iifname "ppp0" tcp dport 9191 accept' in text
    assert "dport 8080" not in text
    assert "203.0.113.0/24" in text and "198.51.100.0/24" in text


def test_apply_programs_configured_web_port_and_geo(env):
    env.fw._web_port = 9292
    env.fw._config["wan_confirmed"] = True
    env.fw._config["geo_block"] = True
    env.fw._geo_cidrs = lambda: ["203.0.113.0/24"]
    env.fw.set_topology_override("wan")
    assert env.fw.apply() is True
    flat = " | ".join(c[-1] for c in env.fake.calls if c)
    assert "tcp dport 9292" in flat
    assert "203.0.113.0/24" in flat
    # runtime-only keys must not leak into the stored config
    assert not any(k.startswith("_") for k in env.fw._config)


def test_all_named_counters_declared_before_use():
    # Real nftables rejects `counter name X` in a rule when the counter object
    # has not been declared first — "Could not process rule: No such file or
    # directory" (the bug that shipped in the first pass; the fake nft in tests
    # tolerated it, the live Kali box did not). Every counter a rule references
    # must have a prior `add counter` command.
    cmds = render_commands(_base_cfg(
        rules=[{"chain": "forward", "src": "0.0.0.0/0", "dst": "",
                "dst_port": 6881, "protocol": "tcp", "action": "deny",
                "log": True},
               {"chain": "input", "src": "", "dst": "", "dst_port": 0,
                "protocol": "", "action": "allow", "log": False}],
        port_forwards=[{"name": "ssh", "source_port": 2222,
                        "target_ip": "192.168.2.10", "target_port": 22,
                        "protocol": "tcp"}],
        dmz="192.168.2.77",
        wan_confirmed=True,
    ), "wan", LOCAL_NETS, BOX_IPS)

    declared = {c[3] for c in cmds
                if c[0] == "add" and c[1] == "counter"}
    used = set()
    for c in cmds:
        if c[0] == "add" and c[1] == "rule":
            toks = c[-1].split()
            for i, t in enumerate(toks[:-1]):
                if t == "name" and toks[i + 1].startswith("fw_"):
                    used.add(toks[i + 1])
    assert used, "test config should reference named counters"
    assert declared >= used, f"undeclared counters: {used - declared}"
    # Declarations are emitted BEFORE the first rule that uses them.
    rule_pos = {i for i, c in enumerate(cmds)
                if c[0] == "add" and c[1] == "rule"}
    counter_pos = {i for i, c in enumerate(cmds)
                   if c[0] == "add" and c[1] == "counter"}
    assert counter_pos and max(counter_pos) < min(rule_pos)


def test_topology_is_derived_and_overridable(env):
    assert env.fw.topology == "lan"
    env.cfg.engine.topology = "wan"
    assert env.fw.topology == "wan"
    env.fw.set_topology_override("lan")
    assert env.fw.topology == "lan"
    env.fw.set_topology_override("wan")
    assert env.fw.topology == "wan"
    env.fw.set_topology_override(None)
    assert env.fw.topology == "wan"  # back to cfg


def test_reconcile_converges_on_topology_change(env):
    _run(env.fw.reconcile())
    before = list(env.fake.rules)
    env.cfg.engine.topology = "wan"
    _run(env.fw.reconcile())
    after = list(env.fake.rules)
    assert after != before
    assert any('iifname "ppp0"' in r for r in after)
    assert not any('iifname "ppp0"' in r for r in before)


# ---------------------------------------------------------------------------
# 2. never breaks quota / accounting
# ---------------------------------------------------------------------------


def test_firewall_uses_its_own_table_only(env):
    _run(env.fw.reconcile())
    joined = " ".join(" ".join(c) for c in env.fake.calls)
    assert "quota_firewall" in joined
    for alien in ("quota_gateway", "quota_nat", "quota_arp_lock"):
        assert alien not in joined


def test_chains_priority_before_quota_engine():
    cmds = render_commands(_base_cfg(), "lan", LOCAL_NETS, BOX_IPS)
    chain_defs = " | ".join(c[-1] for c in cmds if c[0] == "add" and c[1] == "chain")
    # priority -100 => firewall verdicts land before the engine's priority-0
    # hooks, so denied traffic is never counted and quota blocks still apply.
    assert "hook input priority -100" in chain_defs
    assert "hook forward priority -100" in chain_defs


def test_lan_pass_through_always_accepted():
    for topology in ("lan", "wan"):
        joined = " | ".join(_rules(render_commands(
            _base_cfg(), topology, LOCAL_NETS, BOX_IPS)))
        for net in LOCAL_NETS:
            assert f"ip saddr {net} accept" in joined


# ---------------------------------------------------------------------------
# 3. safe-apply snapshot + watchdog auto-revert + last-good
# ---------------------------------------------------------------------------


def test_sanitize_refuses_lockout_deny_rules(env):
    clean = env.fw.sanitize(_base_cfg(rules=[
        {"name": "lock-dashboard", "chain": "input", "action": "deny",
         "src": "0.0.0.0/0", "dst": "0.0.0.0/0", "protocol": "tcp"},
        {"name": "cut-everyone", "chain": "forward", "action": "deny",
         "src": "192.168.2.0/24", "dst": "0.0.0.0/0", "protocol": ""},
        {"name": "torrent", "chain": "forward", "action": "deny",
         "src": "0.0.0.0/0", "dst": "0.0.0.0/0", "protocol": "tcp",
         "dst_port": 6881},
    ]))
    assert [r["name"] for r in clean["rules"]] == ["torrent"]
    warnings = clean.pop("_warnings", [])
    assert any("lock the dashboard" in w for w in warnings)
    assert any("cut the whole client subnet" in w for w in warnings)


def test_sanitize_drops_deny_cidr_over_protected_keeps_allow(env):
    clean = env.fw.sanitize(_base_cfg(
        allow_cidrs=["10.0.0.0/8", "garbage"],
        deny_cidrs=["203.0.113.0/24", "192.168.2.0/24"]))
    assert clean["allow_cidrs"] == ["10.0.0.0/8"]  # invalid dropped
    assert clean["deny_cidrs"] == ["203.0.113.0/24"]  # protected overlap refused
    assert any("protected IP" in w for w in clean.pop("_warnings", []))


def test_sanitize_garbage_dmz_warns_by_name(env):
    """L-88-3: a garbage dmz is dropped WITH a warning naming it, like
    every other field — it used to vanish silently."""
    clean = env.fw.sanitize(_base_cfg(dmz="garbage"))
    assert clean["dmz"] == ""
    warnings = clean.pop("_warnings", [])
    assert any("garbage" in w and "dmz" in w for w in warnings), warnings
    clean = env.fw.sanitize(_base_cfg(dmz=V6_IP))
    assert clean["dmz"] == ""
    warnings = clean.pop("_warnings", [])
    assert any(V6_IP in w and "dmz" in w for w in warnings), warnings
    # An empty dmz (off) is not a drop — no warning.
    clean = env.fw.sanitize(_base_cfg(dmz=""))
    assert clean["dmz"] == ""
    assert not any("dmz" in w for w in clean.pop("_warnings", []))


def test_safe_apply_snapshots_and_persists(env):
    result = _run(env.fw.safe_apply(_base_cfg(rules=[
        {"name": "torrent", "chain": "forward", "action": "deny",
         "protocol": "tcp", "dst_port": 6881}])))
    assert result["ok"] and result["applied"]
    assert result["watchdog_seconds"] == 45
    assert _run(env.db.get_setting("firewall_config")) != ""
    assert _run(env.db.get_setting("firewall_last_good")) != ""
    snaps = list((env.fw._snapshot_dir).glob("fw-snapshot-*.json"))
    assert snaps
    payload = json.loads(snaps[0].read_text(encoding="utf-8"))
    assert payload["topology"] == "lan"
    assert any("rules applied" in e["message"] for e in env.fw.recent_log(20))


def test_watchdog_reverts_when_probe_fails(tmp_path):
    env = _make_env(tmp_path, probe=lambda: False)
    try:
        _run(env.fw.safe_apply(_base_cfg(watchdog_seconds=1)))
        _run(asyncio.sleep(1.3))  # pump the loop so the watchdog task fires
        messages = [e["message"] for e in env.fw.recent_log(20)]
        assert any("auto-reverting" in m for m in messages)
        assert env.fw._last_good is not None
    finally:
        _close(env)


def test_watchdog_no_revert_when_reachable(tmp_path):
    env = _make_env(tmp_path, probe=lambda: True)
    try:
        _run(env.fw.safe_apply(_base_cfg(watchdog_seconds=1)))
        _run(asyncio.sleep(1.3))
        messages = [e["message"] for e in env.fw.recent_log(20)]
        assert not any("auto-reverting" in m for m in messages)
    finally:
        _close(env)


def test_revert_last_good_restores_previous_config(env):
    _run(env.fw.safe_apply(_base_cfg(rules=[]), reason="first"))
    assert not any("fw_custom" in r for r in env.fake.rules)
    _run(env.fw.safe_apply(_base_cfg(rules=[
        {"name": "block-x", "chain": "forward", "action": "deny",
         "protocol": "tcp", "dst_port": 443}]), reason="second"))
    assert any("fw_custom_0" in r for r in env.fake.rules)
    _run(env.fw.revert_last_good())
    assert not any("fw_custom" in r for r in env.fake.rules), \
        "revert must re-apply the last-good ruleset"
    assert any("reverted to last-good" in e["message"]
               for e in env.fw.recent_log(20))


def test_revert_after_a_single_apply_since_boot_really_reverts(env):
    """Boot -> ONE apply -> Revert must go back to what was running before it
    (it used to 'revert' to the freshly applied rules, a silent no-op)."""
    rule = {"name": "block-x", "chain": "forward", "action": "deny",
            "protocol": "tcp", "dst_port": 443}
    _run(env.fw.safe_apply(_base_cfg(rules=[rule]), reason="only"))
    assert any("fw_custom_0" in r for r in env.fake.rules)
    _run(env.fw.revert_last_good())
    assert not any("fw_custom" in r for r in env.fake.rules)
    # and the stored config follows, so a restart does not resurrect the rule
    assert json.loads(_run(env.db.get_setting("firewall_config")))["rules"] == []


def test_revert_goes_back_one_step_not_to_the_first_apply(env):
    r1 = {"name": "one", "chain": "forward", "action": "deny", "protocol": "tcp", "dst_port": 1111}
    r2 = {"name": "two", "chain": "forward", "action": "deny", "protocol": "tcp", "dst_port": 2222}
    _run(env.fw.safe_apply(_base_cfg(rules=[]), reason="a"))
    _run(env.fw.safe_apply(_base_cfg(rules=[r1]), reason="b"))
    _run(env.fw.safe_apply(_base_cfg(rules=[r1, r2]), reason="c"))
    _run(env.fw.revert_last_good())
    joined = "\n".join(env.fake.rules)
    assert "1111" in joined and "2222" not in joined, "must return to the config before the last apply"


def test_last_good_is_the_newly_applied_config(env):
    """M-88-1: ``firewall_last_good`` is the config that JUST applied (the
    quarantine fallback), NOT the config before it — the pre-apply config
    lives under ``firewall_prev_good`` instead, and only the watchdog /
    manual Revert (one-step undo) reads it."""
    r1 = {"name": "one", "chain": "forward", "action": "deny", "protocol": "tcp", "dst_port": 1111}
    r2 = {"name": "two", "chain": "forward", "action": "deny", "protocol": "tcp", "dst_port": 2222}
    _run(env.fw.safe_apply(_base_cfg(rules=[r1]), reason="first"))
    _run(env.fw.safe_apply(_base_cfg(rules=[r1, r2]), reason="second"))
    last_raw = _run(env.db.get_setting("firewall_last_good"))
    prev_raw = _run(env.db.get_setting("firewall_prev_good"))
    assert prev_raw != "", "pre-apply config must be kept under firewall_prev_good"
    last = json.loads(last_raw)
    prev = json.loads(prev_raw)
    assert [r["name"] for r in last["rules"]] == ["one", "two"], \
        "last-good must be the newly applied config, not the one before it"
    assert [r["name"] for r in prev["rules"]] == ["one"]
    assert [r["name"] for r in env.fw._last_good["rules"]] == ["one", "two"]
    assert [r["name"] for r in env.fw._prev_good["rules"]] == ["one"]


def test_disabled_apply_updates_last_good_and_prev_good(env):
    """M-88-1, disabled branch: disabling the firewall is also an apply —
    last-good becomes the disabled config, prev-good the enabled one."""
    r1 = {"name": "one", "chain": "forward", "action": "deny", "protocol": "tcp", "dst_port": 1111}
    _run(env.fw.safe_apply(_base_cfg(rules=[r1]), reason="enabled"))
    result = _run(env.fw.safe_apply(_base_cfg(rules=[r1], enabled=False),
                                    reason="disabled"))
    assert result["ok"] and result["applied"]
    last = json.loads(_run(env.db.get_setting("firewall_last_good")))
    prev = json.loads(_run(env.db.get_setting("firewall_prev_good")))
    assert last["enabled"] is False
    assert [r["name"] for r in prev["rules"]] == ["one"]
    assert prev["enabled"] is True


def test_revert_uses_prev_good_and_consumes_the_undo(env):
    """M-88-1: Revert applies ``firewall_prev_good``; afterwards the
    reverted config becomes the new last-good (a quarantine boot must
    never resurrect the config just reverted away from) and the undo is
    consumed, so a second Revert is a no-op, not a toggle back."""
    r1 = {"name": "one", "chain": "forward", "action": "deny", "protocol": "tcp", "dst_port": 1111}
    r2 = {"name": "two", "chain": "forward", "action": "deny", "protocol": "tcp", "dst_port": 2222}
    _run(env.fw.safe_apply(_base_cfg(rules=[r1]), reason="a"))
    _run(env.fw.safe_apply(_base_cfg(rules=[r1, r2]), reason="b"))
    _run(env.fw.revert_last_good())
    joined = "\n".join(env.fake.rules)
    assert "1111" in joined and "2222" not in joined, "must return to the config before the last apply"
    last = json.loads(_run(env.db.get_setting("firewall_last_good")))
    assert [r["name"] for r in last["rules"]] == ["one"], \
        "the reverted config is now the last-good"
    assert _run(env.db.get_setting("firewall_prev_good")) == "", \
        "the undo is consumed — no stale prev-good left behind"
    assert env.fw._prev_good is None
    _run(env.fw.revert_last_good())
    joined = "\n".join(env.fake.rules)
    assert "1111" in joined and "2222" not in joined, \
        "a second Revert must not toggle back to the reverted-away config"


def test_apply_failure_degrades_gracefully(env):
    env.fake.reject_writes = True
    ok = _run(env.fw.safe_apply(_base_cfg()))
    assert not ok["ok"]
    assert not env.fw.available
    assert any("apply failed" in e["message"] for e in env.fw.recent_log(20))


# ---------------------------------------------------------------------------
# 4. bans / SYN-flood guard / brute-force hook / port-scan detection
# ---------------------------------------------------------------------------


def test_render_syn_flood_guard():
    cmds = render_commands(_base_cfg(syn_flood={"rate": 25, "burst": 50}),
                           "lan", LOCAL_NETS, BOX_IPS)
    joined = " | ".join(_rules(cmds))
    assert "limit rate 25/second burst 50 packets" in joined
    assert f"counter name {COUNTER_SYN_PASS} accept" in joined
    assert f"counter name {COUNTER_SYN_DROP} drop" in joined
    # SYN guard is placed AFTER the local accepts so LAN SYN is never limited
    assert joined.index("ip saddr 192.168.2.0/24 accept") < joined.index("== syn")


def test_ban_ip_adds_kernel_element_and_tracks(env):
    _run(env.fw.reconcile())
    ok = _run(env.fw.ban_ip("203.0.113.9", 1800, "manual"))
    assert ok
    assert env.fake.bans["203.0.113.9"] == 1800
    bans = env.fw.list_bans()
    assert bans[0]["ip"] == "203.0.113.9"
    assert bans[0]["reason"] == "manual"
    assert 0 < bans[0]["remaining"] <= 1800


def test_ban_refuses_box_ip_and_client_subnet(env):
    assert not _run(env.fw.ban_ip("192.168.2.1", 1800, "self"))      # box itself
    assert not _run(env.fw.ban_ip("192.168.2.50", 1800, "client"))   # client subnet
    assert not _run(env.fw.ban_ip("not-an-ip", 1800, "junk"))        # invalid
    assert env.fake.bans == {}


def test_unban_removes_kernel_element(env):
    _run(env.fw.reconcile())
    _run(env.fw.ban_ip("203.0.113.9", 1800, "manual"))
    assert _run(env.fw.unban_ip("203.0.113.9"))
    assert env.fake.bans == {}
    assert env.fw.list_bans() == []
    assert any("unbanned" in e["message"] for e in env.fw.recent_log(20))


def test_scan_detect_bans_threshold_source(env):
    _run(env.fw.reconcile())
    env.fake.scan_set = {"203.0.113.7": 250}
    drained = env.fw._drain()  # tick-level drain pushes the event to the log
    assert any("port-scan" in msg for _, msg in drained)
    assert env.fake.bans["203.0.113.7"]
    assert any("port-scan" in e["message"] for e in env.fw.recent_log(20))


def test_scan_detect_counts_deltas_only(env):
    _run(env.fw.reconcile())
    env.fake.scan_set = {"203.0.113.7": 250}
    env.fw.scan_detect_tick()
    assert env.fake.bans["203.0.113.7"]
    env.fake.bans.clear()  # simulate ban expiry in the kernel
    env.fw.scan_detect_tick()  # same absolute count -> delta 0 -> no new ban
    assert env.fake.bans == {}
    env.fake.scan_set = {"203.0.113.7": 500}
    env.fw.scan_detect_tick()  # delta 250 >= threshold -> banned again
    assert env.fake.bans["203.0.113.7"]


def test_counter_drains_emit_drop_events(env):
    _run(env.fw.reconcile())
    env.fake.counters[COUNTER_BAN_DROP] = 7
    events = env.fw.drain_counters()
    assert any("kernel ban dropped 7 packets" in e for e in events)
    assert env.fw.drain_counters() == []  # baseline updated -> nothing new


# ---------------------------------------------------------------------------
# 5. allow/deny CIDR lists (deny > allow) + ordered custom rules
# ---------------------------------------------------------------------------


def test_deny_before_allow_and_before_bans():
    cmds = render_commands(_base_cfg(allow_cidrs=["10.0.0.0/8"],
                                     deny_cidrs=["203.0.113.0/24"]),
                           "wan", LOCAL_NETS, BOX_IPS)
    for chain in (CHAIN_INPUT, CHAIN_FORWARD):
        chain_rules = [c[-1] for c in cmds
                       if c[0] == "add" and c[1] == "rule" and c[3] == chain]
        order = [i for i, r in enumerate(chain_rules)
                 if f"@{SET_DENY}" in r or f"@{SET_ALLOW}" in r or f"@{SET_BANS}" in r]
        deny_i, allow_i, bans_i = order
        assert deny_i < allow_i < bans_i, "deny > allow > bans ordering"
    assert any(c[1] == "element" and c[3] == SET_ALLOW for c in cmds)
    assert any(c[1] == "element" and c[3] == SET_DENY for c in cmds)


def test_allow_bypasses_wan_default_deny():
    cmds = render_commands(_base_cfg(allow_cidrs=["203.0.113.0/24"]),
                           "wan", LOCAL_NETS, BOX_IPS)
    joined = " | ".join(_rules(cmds))
    # @fw_allow accept sits before the WAN default-deny, so a whitelisted
    # source reaches the box / is forwarded even though NEW is otherwise denied
    assert joined.index(f"ip saddr @{SET_ALLOW} accept") < \
        joined.index('iifname "ppp0" ct state new')


def test_custom_rules_rendered_ordered_with_counters():
    cmds = render_commands(_base_cfg(rules=[
        {"name": "web-allow", "chain": "input", "action": "allow",
         "protocol": "tcp", "dst_port": 8080},
        {"name": "torrent", "chain": "forward", "action": "deny",
         "protocol": "tcp", "dst_port": 6881},
        {"name": "no-log", "chain": "forward", "action": "deny",
         "protocol": "udp", "dst_port": 9, "log": False},
    ]), "lan", LOCAL_NETS, BOX_IPS)
    joined = " | ".join(_rules(cmds))
    assert "tcp dport 8080 counter name fw_custom_0 accept" in joined
    assert "tcp dport 6881 counter name fw_custom_1 drop" in joined
    assert "meta l4proto udp udp dport 9" in joined  # log=False -> no counter
    assert "counter name fw_custom_2" not in joined


# ---------------------------------------------------------------------------
# 6. port forwards + DMZ (WAN-only)
# ---------------------------------------------------------------------------


def test_wan_renders_port_forward_and_dmz():
    cfg = _base_cfg(
        port_forwards=[{"name": "ssh", "protocol": "tcp", "source_port": 2222,
                        "target_ip": "192.168.2.10", "target_port": 22}],
        dmz="192.168.2.99")
    cmds = render_commands(cfg, "wan", LOCAL_NETS, BOX_IPS)
    joined = " | ".join(_rules(cmds))
    assert 'iifname "ppp0" meta l4proto tcp tcp dport 2222' in joined
    assert "dnat to 192.168.2.10:22" in joined
    assert 'iifname "ppp0" meta l4proto tcp ip daddr 192.168.2.10' in joined
    # DMZ dnat excludes the client nets (never re-dnat LAN traffic)
    assert "ip daddr != 192.168.1.0/24" in joined
    assert "ip daddr != 192.168.2.0/24" in joined
    assert "dnat to 192.168.2.99" in joined


def test_port_forward_ignored_in_lan_render():
    cfg = _base_cfg(
        port_forwards=[{"name": "ssh", "protocol": "tcp", "source_port": 2222,
                        "target_ip": "192.168.2.10", "target_port": 22}],
        dmz="192.168.2.99")
    cmds = render_commands(cfg, "lan", LOCAL_NETS, BOX_IPS)
    joined = " | ".join(" ".join(c) for c in cmds)
    assert CHAIN_DNAT not in joined
    assert "dnat" not in joined


def test_port_forward_api_409_in_lan_mode(tmp_path):
    env = _make_env(tmp_path, topology="lan")
    try:
        service = QuotaService(env.db, timezone=TZ)
        app = create_app(env.db, service, SnapshotHolder(), firewall=env.fw)
        with TestClient(app) as c:
            assert c.post("/api/login",
                          json={"password": "admin"}).status_code == 200
            body = _base_cfg(port_forwards=[
                {"name": "ssh", "protocol": "tcp", "source_port": 2222,
                 "target_ip": "192.168.2.10", "target_port": 22}])
            r = c.post("/api/firewall", json=body)
            assert r.status_code == 409
            assert "WAN-mode only" in r.json()["detail"]
            # WAN mode accepts the same payload
            env.cfg.engine.topology = "wan"
            r = c.post("/api/firewall", json=body)
            assert r.status_code == 200, r.text
    finally:
        _close(env)


# ---------------------------------------------------------------------------
# 7. logging: every drop/ban/apply surfaces a level + timestamp event
# ---------------------------------------------------------------------------


def test_events_have_level_and_timestamp(env):
    _run(env.fw.reconcile())
    _run(env.fw.ban_ip("203.0.113.9", 1800, "manual"))
    env.fake.counters[COUNTER_BAN_DROP] = 3
    env.fw._drain()  # counter deltas -> info events + DB persistence path
    events = env.fw.recent_log(20)
    assert events
    for e in events:
        assert e["level"] in ("info", "warn", "error")
        assert isinstance(e["ts"], float) and e["ts"] > 0
        assert e["message"]
    assert any(e["level"] == "warn" and "banned" in e["message"] for e in events)
    assert any(e["level"] == "info" and "dropped 3 packets" in e["message"]
               for e in events)
    rows = _run(env.db.list_events(limit=50))
    assert any("FW: banned 203.0.113.9" in r["message"] for r in rows)


# ---------------------------------------------------------------------------
# 8. reconcile convergence + performance (no rebuild when unchanged)
# ---------------------------------------------------------------------------


def test_reconcile_no_rebuild_when_unchanged(env):
    _run(env.fw.reconcile())
    assert env.fw._applied_sig == env.fw._last_sig
    writes = lambda: [c for c in env.fake.calls
                      if c[1] in ("add", "flush", "delete", "reset")]
    n_writes = len(writes())
    _run(env.fw.reconcile())
    assert len(writes()) == n_writes, "unchanged config must not reprogram"
    _run(env.fw.reconcile())  # a second no-op tick for good measure
    assert len(writes()) == n_writes


def test_reconcile_rebuilds_after_config_change(env):
    _run(env.fw.reconcile())
    n_writes = len([c for c in env.fake.calls
                    if c[1] in ("add", "flush", "delete")])
    _run(env.fw.persist_config(_base_cfg(deny_cidrs=["203.0.113.0/24"])))
    _run(env.fw.reconcile())
    assert any(c[1] == "add" and c[2] == "element" and c[4] == SET_DENY
               for c in env.fake.calls)
    assert len([c for c in env.fake.calls
                if c[1] in ("add", "flush", "delete")]) > n_writes


def test_reconcile_reapplies_when_table_was_flushed_externally(env):
    _run(env.fw.reconcile())
    n = len([c for c in env.fake.calls if c[1] == "flush"])
    env.fake.table_gone = True
    _run(env.fw.reconcile())
    assert len([c for c in env.fake.calls if c[1] == "flush"]) > n
    assert env.fake.table_gone is False


def test_failed_apply_is_retried_instead_of_staying_off(env):
    env.fake.reject_writes = True
    assert env.fw.apply() is False and env.fw.available is False
    env.fake.reject_writes = False
    _run(env.fw.reconcile())                 # too soon: still off
    assert env.fw.available is False
    env.fw._fail_mono -= 61
    assert _run(env.fw.reconcile()) is True
    assert env.fw.available is True


def test_config_survives_a_replaced_database_via_mirror(tmp_path):
    env = _make_env(tmp_path)
    try:
        env.fw._state_dir = tmp_path / "state"
        _run(env.fw.persist_config(_base_cfg(deny_cidrs=["198.51.100.0/24"])))
        assert (tmp_path / "state" / "firewall_config.json").exists()
        _run(env.db.set_setting("firewall_config", ""))      # DB reset by a deploy
        cfg = _run(env.fw.load_config())
        assert "198.51.100.0/24" in cfg["deny_cidrs"]
        assert _run(env.db.get_setting("firewall_config", ""))   # written back
    finally:
        _close(env)


def test_state_dir_defaults_next_to_the_database(tmp_path):
    cfg = Config()
    cfg.db_path = str(tmp_path / "var" / "quota.db")
    fw = FirewallManager(cfg, None, run_command=FakeNft())
    assert fw._snapshot_dir == tmp_path / "var" / "firewall_snapshots"


# ---------------------------------------------------------------------------
# 9. API surface: CRUD, revert, ban/unban, geo, auth, brute-force ban
# ---------------------------------------------------------------------------


def test_api_get_firewall_requires_auth(env):
    service = QuotaService(env.db, timezone=TZ)
    app = create_app(env.db, service, SnapshotHolder(), firewall=env.fw)
    with TestClient(app) as c:
        assert c.get("/api/firewall").status_code == 401


def test_api_firewall_crud_and_revert(env):
    service = QuotaService(env.db, timezone=TZ)
    app = create_app(env.db, service, SnapshotHolder(), firewall=env.fw)
    with TestClient(app) as c:
        assert c.post("/api/login", json={"password": "admin"}).status_code == 200
        r = c.get("/api/firewall")
        assert r.status_code == 200
        data = r.json()
        assert data["available"] is True
        assert data["mode"] == "lan"
        assert "config" in data and "status" in data and "log" in data
        # apply config with a custom rule + a lockout rule (warning surfaced)
        r = c.post("/api/firewall", json=_base_cfg(rules=[
            {"name": "torrent", "chain": "forward", "action": "deny",
             "protocol": "tcp", "dst_port": 6881},
            {"name": "lock", "chain": "input", "action": "deny",
             "src": "0.0.0.0/0"}]))
        assert r.status_code == 200, r.text
        assert r.json()["warnings"], "lockout rule must surface a warning"
        cfg = c.get("/api/firewall").json()["config"]
        assert [x["name"] for x in cfg["rules"]] == ["torrent"]
        # revert restores last-good
        assert c.post("/api/firewall/revert").json()["applied"]
        # ban + unban via API
        r = c.post("/api/firewall/ban", json={"ip": "203.0.113.9",
                                              "seconds": 1800, "reason": "manual"})
        assert r.status_code == 200 and r.json()["ok"]
        assert env.fake.bans["203.0.113.9"] == 1800
        assert c.post("/api/firewall/unban",
                      json={"ip": "203.0.113.9"}).status_code == 200
        assert "203.0.113.9" not in env.fake.bans
        r = c.get("/api/firewall/log")
        assert r.status_code == 200 and isinstance(r.json()["log"], list)


def test_api_firewall_geo(env):
    service = QuotaService(env.db, timezone=TZ)
    app = create_app(env.db, service, SnapshotHolder(), firewall=env.fw)
    with TestClient(app) as c:
        assert c.post("/api/login", json={"password": "admin"}).status_code == 200
        r = c.post("/api/firewall/geo", json={"mapping": {"CN": ["1.0.1.0/24"]}})
        assert r.status_code == 200
        assert c.get("/api/firewall").json()["geo"] == {"CN": ["1.0.1.0/24"]}
        assert c.post("/api/firewall", json=_base_cfg(geo_block=False)).status_code == 200


def test_api_firewall_geo_rejects_ipv6(env):
    """POST /api/firewall/geo with a v6 mapping is a 422 naming the value
    (like every other firewall field) — render used to drop it silently."""
    service = QuotaService(env.db, timezone=TZ)
    app = create_app(env.db, service, SnapshotHolder(), firewall=env.fw)
    with TestClient(app) as c:
        assert c.post("/api/login", json={"password": "admin"}).status_code == 200
        r = c.post("/api/firewall/geo",
                   json={"mapping": {"CN": ["2001:db8::/32"]}})
        assert r.status_code == 422, r.text
        assert "2001:db8" in r.text
        assert c.get("/api/firewall").json()["geo"] == {}, \
            "a rejected mapping must not be stored"
        r = c.post("/api/firewall/geo",
                   json={"mapping": {"CN": ["1.0.1.0/24"]}})
        assert r.status_code == 200, r.text
        assert c.get("/api/firewall").json()["geo"] == {"CN": ["1.0.1.0/24"]}


def test_api_firewall_geo_rejects_empty_cidr(env):
    """L-88-3: {"CN": [""]} must be a 422, not stored-then-silently-
    dropped on load (``_v4_ip_or_cidr("")`` returns ``""`` — inert —
    so the stored map looked fine while the kernel saw nothing)."""
    service = QuotaService(env.db, timezone=TZ)
    app = create_app(env.db, service, SnapshotHolder(), firewall=env.fw)
    with TestClient(app) as c:
        assert c.post("/api/login", json={"password": "admin"}).status_code == 200
        r = c.post("/api/firewall/geo", json={"mapping": {"CN": [""]}})
        assert r.status_code == 422, r.text
        assert "CN" in r.text
        assert c.get("/api/firewall").json()["geo"] == {}, \
            "a rejected mapping must not be stored"


def test_login_brute_force_triggers_firewall_ban(tmp_path):
    env = _make_env(tmp_path)
    try:
        _run(env.fw.persist_config(_base_cfg(
            brute_force={"threshold": 2, "ban_seconds": 900})))
        calls: list[tuple[str, int, str]] = []

        async def _spy(ip, seconds, reason):
            calls.append((ip, seconds, reason))
            return True

        env.fw.ban_ip = _spy  # type: ignore[method-assign]
        service = QuotaService(env.db, timezone=TZ)
        app = create_app(env.db, service, SnapshotHolder(), firewall=env.fw)
        with TestClient(app) as c:
            assert c.post("/api/login",
                          json={"password": "nope"}).status_code == 401
            assert calls == []
            assert c.post("/api/login",
                          json={"password": "nope"}).status_code == 401
            assert calls, "2nd failure must trip the brute-force kernel ban"
            assert calls[0] == ("testclient", 900, "login brute-force")
    finally:
        _close(env)


def test_api_without_firewall_degrades_gracefully(tmp_path):
    db = _db.Database(tmp_path / "api.db")
    _run(db.connect())
    try:
        service = QuotaService(db, timezone=TZ)
        app = create_app(db, service, SnapshotHolder(), firewall=None)
        with TestClient(app) as c:
            assert c.post("/api/login",
                          json={"password": "admin"}).status_code == 200
            assert c.get("/api/firewall").json()["available"] is False
            assert c.post("/api/firewall", json=_base_cfg()).status_code == 404
            assert c.post("/api/firewall/revert").status_code == 404
            assert c.post("/api/firewall/ban",
                          json={"ip": "1.2.3.4"}).status_code == 404
            assert c.post("/api/firewall/geo",
                          json={"mapping": {}}).status_code == 404
    finally:
        _run(db.close())

def test_lan_mode_closes_dashboard_to_the_internet_by_default():
    """Behind the ISP router the box sees a port-forwarded public client's own
    source address: with remote access OFF the dashboard port refuses NEW
    connections from anything outside the home networks."""
    cmds = render_commands(_base_cfg(), "lan", LOCAL_NETS, BOX_IPS)
    joined = " | ".join(_rules(cmds))
    assert ("tcp dport 8080 ct state new ip saddr != 192.168.1.0/24 "
            f"ip saddr != 192.168.2.0/24 counter name {COUNTER_WAN_IN_DROP} drop") in joined
    # the counter it references is declared, and home networks are accepted first
    assert any(c[:2] == ["add", "counter"] and c[-1] == COUNTER_WAN_IN_DROP for c in cmds)
    rules = _rules(cmds)
    drop_i = next(i for i, r in enumerate(rules) if "tcp dport 8080 ct state new" in r)
    for net in LOCAL_NETS:
        assert rules.index(f"ip saddr {net} accept") < drop_i


def test_lan_mode_remote_access_switch_opens_the_dashboard():
    cmds = render_commands(_base_cfg(wan_confirmed=True), "lan", LOCAL_NETS, BOX_IPS)
    assert "tcp dport 8080 ct state new" not in " | ".join(_rules(cmds))


def test_lan_guard_skipped_without_local_networks():
    """No resolvable home network => never emit a rule that could drop everyone."""
    cmds = render_commands(_base_cfg(), "lan", [], [])
    assert "tcp dport 8080 ct state new" not in " | ".join(_rules(cmds))

# ---------------------------------------------------------------------------
# 10. P0-1 — firewall fail-open (TDD red, 2026-11-29)
#
# Every test here FAILS on the base (it reproduces the bug) and passes after
# the fix. FakeNft fidelity was proved against real nft 1.0.9 first (in a
# user namespace, where the sandbox allows CAP_NET_ADMIN):
#   * `nft --check -f` accepts a valid script (rc 0) and rejects a v6 literal
#     in an `ip saddr` rule or an `ipv4_addr` set element (rc 1).
#   * `nft -f` is transactional: a script whose LAST rule is v6 fails with
#     rc 1 and the previous ruleset is byte-identical afterwards — the
#     `flush table` inside the failed script does NOT take effect.
#   * `flush table` clears rules but NOT set elements.
# The live box (`nft --version` on the owner's box) is still a Phase 5 item:
# this VM's nft is 1.0.9, the box's version was never read.
# ---------------------------------------------------------------------------

V6_CIDR = "2001:db8::/32"
V6_IP = "2001:db8::1"


def _api_app(env):
    service = QuotaService(env.db, timezone=TZ)
    return create_app(env.db, service, SnapshotHolder(), firewall=env.fw)


def _login(c):
    assert c.post("/api/login", json={"password": "admin"}).status_code == 200


def _flush_calls(fake):
    return [c for c in fake.calls
            if len(c) > 2 and c[1] == "flush" and c[2] == "table"]


def test_fake_nft_rejects_ipv6_rule_and_element():
    """The fake models real nft: v6 is rejected in rules and ipv4 sets."""
    fake = FakeNft()
    assert fake(["nft", "add", "rule", "inet quota_firewall", "fw_input",
                 "ip saddr 2001:db8::/32 drop"])[0] != 0
    assert fake(["nft", "add", "element", "inet quota_firewall", SET_ALLOW,
                 "{ 2001:db8::/32 }"])[0] != 0
    assert fake.rules == []
    assert fake.elements[SET_ALLOW] == set()
    # v4 still accepted, and v4:port is not mistaken for v6
    assert fake(["nft", "add", "rule", "inet quota_firewall", "fw_input",
                 "ip saddr 10.0.0.1 accept"])[0] == 0
    assert fake(["nft", "add", "element", "inet quota_firewall", SET_ALLOW,
                 "{ 10.0.0.0/8 }"])[0] == 0


def test_fake_nft_f_script_is_all_or_nothing(tmp_path):
    """A mid-script v6 failure mutates nothing; --check mutates nothing."""
    fake = FakeNft()
    good = tmp_path / "good.nft"
    good.write_text(
        "add table inet quota_firewall\n"
        "add chain inet quota_firewall fw_input "
        "{ type filter hook input priority -100; policy accept; }\n"
        "add set inet quota_firewall fw_allow "
        "{ type ipv4_addr; flags interval; }\n"
        "add element inet quota_firewall fw_allow { 10.0.0.0/8 }\n"
        "add rule inet quota_firewall fw_input ip saddr 10.0.0.1 accept\n")
    assert fake(["nft", "-f", str(good)])[0] == 0
    assert fake.elements[SET_ALLOW] == {"10.0.0.0/8"}
    assert fake.rules == ["ip saddr 10.0.0.1 accept"]
    before_rules, before_elems = list(fake.rules), dict(fake.elements)
    bad = tmp_path / "bad.nft"
    bad.write_text(
        "add table inet quota_firewall\n"
        "flush table inet quota_firewall\n"
        "add rule inet quota_firewall fw_input ip saddr 10.0.0.9 accept\n"
        "add element inet quota_firewall fw_allow { 2001:db8::/32 }\n")
    code, out = fake(["nft", "-f", str(bad)])
    assert code != 0 and "2001:db8" in out
    assert fake.rules == before_rules, "failed script must not flush rules"
    assert fake.elements == before_elems, "failed script must not add elements"
    # --check validates the same script without touching state, and accepts
    # the good script without touching state either.
    assert fake(["nft", "--check", "-f", str(bad)])[0] != 0
    assert fake.rules == before_rules
    assert fake(["nft", "--check", "-f", str(good)])[0] == 0
    assert fake.rules == before_rules


def test_ipv6_allow_rule_src_flushes_nothing_and_persists_nothing(env):
    _run(env.fw.safe_apply(_base_cfg()))
    good_db = _run(env.db.get_setting("firewall_config"))
    env.fake.calls.clear()
    result = _run(env.fw.safe_apply(_base_cfg(rules=[
        {"name": "v6", "chain": "forward", "action": "allow",
         "src": V6_CIDR, "protocol": "tcp", "dst_port": 80}])))
    assert result["ok"] is False
    assert _flush_calls(env.fake) == [], "v6 must be rejected before any flush"
    assert _run(env.db.get_setting("firewall_config")) == good_db
    assert env.fw._config.get("rules") == []


def test_ipv6_allow_cidr_rejected_before_flush(env):
    _run(env.fw.safe_apply(_base_cfg()))
    good_db = _run(env.db.get_setting("firewall_config"))
    env.fake.calls.clear()
    result = _run(env.fw.safe_apply(_base_cfg(allow_cidrs=[V6_CIDR])))
    assert result["ok"] is False
    assert _flush_calls(env.fake) == [], "v6 allow-list must fail at validation"
    assert _run(env.db.get_setting("firewall_config")) == good_db
    assert V6_CIDR not in json.dumps(env.fw._config)


def test_ipv6_deny_cidr_returns_422_not_500(env):
    # The base crashes sanitize() with an uncaught TypeError here (500);
    # the fix is a clean 422 naming the field and the value (AC1.6).
    with TestClient(_api_app(env), raise_server_exceptions=False) as c:
        _login(c)
        r = c.post("/api/firewall", json=_base_cfg(deny_cidrs=[V6_CIDR]))
        assert r.status_code == 422, r.text
        assert "deny_cidrs" in r.text and "2001:db8" in r.text


@pytest.mark.parametrize("payload", [
    {"services": [{"name": "s", "protocol": "tcp", "port": 80,
                   "source": V6_CIDR}]},
    {"port_forwards": [{"name": "f", "protocol": "tcp", "source_port": 2222,
                        "target_ip": V6_IP, "target_port": 22}]},
    {"dmz": V6_IP},
    {"probe_ip": V6_IP},
    {"rules": [{"name": "r", "chain": "forward", "action": "allow",
                "dst": V6_CIDR}]},
])
def test_ipv6_service_source_forward_target_dmz_probe_rejected(env, payload):
    with TestClient(_api_app(env)) as c:
        _login(c)
        r = c.post("/api/firewall", json={**_base_cfg(), **payload})
        assert r.status_code == 422, r.text
        assert "2001:db8" in r.text


def test_atomic_apply_mid_script_failure_keeps_previous_ruleset(env):
    """A failure nft rejects mid-script (that validation cannot foresee)
    leaves the previous ruleset byte-identical: rules, sets, bans, counters.

    The plan names this test for a v6 element; after the §1.2 boundary no v6
    value can reach render at all, so the unvalidatable failure is simulated
    with FakeNft.fail_substring instead. V6-mid-script atomicity is proved
    at the fake level by test_fake_nft_f_script_is_all_or_nothing.
    """
    _run(env.fw.safe_apply(_base_cfg(
        allow_cidrs=["10.0.0.0/8"],
        rules=[{"name": "torrent", "chain": "forward", "action": "deny",
                "protocol": "tcp", "dst_port": 6881}])))
    _run(env.fw.ban_ip("203.0.113.9", 1800, "manual"))
    before_rules = list(env.fake.rules)
    before_elems = {k: set(v) for k, v in env.fake.elements.items()}
    before_bans = dict(env.fake.bans)
    # Counters (AC1.2 names them alongside rules, sets and bans): seed
    # nonzero kernel counters and let the manager read them once, so the
    # baselines it keeps (_counters_last / _counter_stats) are populated.
    for name in list(env.fake.counters):
        env.fake.counters[name] = 137
    env.fw.drain_counters()
    before_counters = dict(env.fake.counters)
    before_last = dict(env.fw._counters_last)
    before_stats = list(env.fw._counter_stats)
    assert before_counters and before_last and before_stats, \
        "the seed must actually populate counters + baselines"
    env.fake.fail_substring = "203.0.113.99"
    assert env.fw.apply(_base_cfg(deny_cidrs=["203.0.113.99"])) is False
    assert env.fake.rules == before_rules
    assert env.fake.elements == before_elems
    assert env.fake.bans == before_bans
    assert env.fake.counters == before_counters, \
        "a failed apply must not reset kernel counters"
    assert env.fw._counters_last == before_last, \
        "a failed apply must not reset the counter baselines"
    assert env.fw._counter_stats == before_stats


def test_apply_serializes_to_single_nft_script(env, tmp_path):
    """apply() programs via one `nft -f` script (0600, deleted after)."""
    _run(env.fw.safe_apply(_base_cfg(
        rules=[{"name": "torrent", "chain": "forward", "action": "deny",
                "protocol": "tcp", "dst_port": 6881}])))
    script_calls = [c for c in env.fake.calls if "-f" in c]
    assert script_calls, "apply must go through nft -f"
    assert any(c[1] == "-f" for c in script_calls), "real apply, not just --check"
    assert any(c[1] == "--check" for c in script_calls), "dry run first"
    assert env.fake.script_modes and all(m == 0o600
                                          for m in env.fake.script_modes)
    assert "tcp dport 6881" in env.fake.last_script
    assert "flush table inet quota_firewall" in env.fake.last_script
    script_path = next(c[c.index("-f") + 1] for c in script_calls
                       if c[1] == "-f")
    assert not Path(script_path).exists(), "temp script must be deleted"


def test_failed_apply_never_persists_config(env, tmp_path):
    env.fw._state_dir = tmp_path / "state"
    _run(env.fw.safe_apply(_base_cfg(deny_cidrs=["198.51.100.0/24"])))
    good_db = _run(env.db.get_setting("firewall_config"))
    good_mirror = (tmp_path / "state" / "firewall_config.json").read_text(
        encoding="utf-8")
    good_last = _run(env.db.get_setting("firewall_last_good"))
    good_cfg = json.loads(json.dumps(env.fw._config))
    env.fake.reject_writes = True
    result = _run(env.fw.safe_apply(
        _base_cfg(deny_cidrs=["203.0.113.0/24"])))
    assert result["ok"] is False
    assert _run(env.db.get_setting("firewall_config")) == good_db
    assert (tmp_path / "state" / "firewall_config.json").read_text(
        encoding="utf-8") == good_mirror
    assert _run(env.db.get_setting("firewall_last_good")) == good_last
    assert env.fw._config == good_cfg


def _seed_poisoned(env, tmp_path):
    """Seed DB + mirror with a v6-poisoned config; returns the last-good."""
    env.fw._state_dir = tmp_path / "state"
    _run(env.fw.safe_apply(_base_cfg(deny_cidrs=["198.51.100.0/24"])))
    poison = _base_cfg(allow_cidrs=[V6_CIDR])
    _run(env.db.set_setting("firewall_config",
                            json.dumps(poison, sort_keys=True)))
    (tmp_path / "state" / "firewall_config.json").write_text(
        json.dumps(poison, sort_keys=True), encoding="utf-8")
    return poison


def test_poisoned_config_on_boot_is_quarantined(env, tmp_path):
    _seed_poisoned(env, tmp_path)
    cfg = _run(env.fw.load_config())
    assert V6_CIDR not in json.dumps(cfg)
    q = env.fw.quarantine_info
    assert q is not None
    assert q["source"] == "last_good", \
        "a stored last-good exists here, so that is what runs"
    assert V6_CIDR in " ".join(q["fields"]) or "allow_cidrs" in " ".join(q["fields"])
    assert _run(env.db.get_setting(q["backup"])) != "", "poison kept in DB backup"
    assert V6_CIDR in _run(env.db.get_setting(q["backup"]))
    assert Path(q["backup_file"]).exists(), "poison kept in mirror backup"
    assert V6_CIDR in Path(q["backup_file"]).read_text(encoding="utf-8")
    # INTENTIONAL BEHAVIOUR CHANGE (M-88-1, review fix on PR #88):
    # the replacement good config is firewall_last_good, which is now the
    # config that JUST applied — not the one before it. The just-applied
    # deny entry therefore SURVIVES the quarantine boot: the box comes up
    # with the admin's last working rules, not permissive-but-safe
    # factory defaults. The poison itself survives only in the backups.
    assert "198.51.100.0/24" in _run(env.db.get_setting("firewall_config"))
    assert V6_CIDR not in _run(env.db.get_setting("firewall_config"))
    assert json.loads(_run(env.db.get_setting("firewall_config")))["deny_cidrs"] == ["198.51.100.0/24"]
    assert "198.51.100.0/24" in (tmp_path / "state" /
                                  "firewall_config.json").read_text(encoding="utf-8")
    # Quarantine is idempotent: a second load does not rename again.
    q2 = _run(env.fw.load_config())
    assert env.fw.quarantine_info["backup"] == q["backup"]
    assert q2 == cfg
    # Reconcile applies last-good (the just-applied config WITH the deny
    # entry, per M-88-1), never the poison. What matters here is that the
    # POISON added nothing: kernel elements are byte-identical to before.
    before_elems = {k: set(v) for k, v in env.fake.elements.items()}
    _run(env.fw.reconcile())
    assert env.fake.elements == before_elems
    assert V6_CIDR not in str(env.fake.elements)
    assert not any("2001:" in r for r in env.fake.rules)
    # And GET /api/firewall surfaces the quarantine.
    with TestClient(_api_app(env)) as c:
        _login(c)
        data = c.get("/api/firewall").json()
        assert data["quarantined"] is not None
        assert "backup" in data["quarantined"]


def test_quarantine_without_last_good_runs_factory_defaults(env, tmp_path):
    """Quarantine notice distinguishes the fallback: with no last-good
    stored the box runs factory defaults, and the record says so."""
    env.fw._state_dir = tmp_path / "state"
    poison = _base_cfg(allow_cidrs=[V6_CIDR])
    raw = json.dumps(poison, sort_keys=True)
    _run(env.db.set_setting("firewall_config", raw))
    (tmp_path / "state").mkdir(parents=True, exist_ok=True)
    (tmp_path / "state" / "firewall_config.json").write_text(
        raw, encoding="utf-8")
    cfg = _run(env.fw.load_config())
    assert V6_CIDR not in json.dumps(cfg)
    q = env.fw.quarantine_info
    assert q is not None
    assert q["source"] == "factory_defaults"
    assert q["backup_file"] and Path(q["backup_file"]).exists()
    assert cfg["allow_cidrs"] == [] and cfg["deny_cidrs"] == []


def test_reconcile_does_not_reflush_poisoned_config(env, tmp_path):
    _seed_poisoned(env, tmp_path)
    _run(env.fw.reconcile())
    assert env.fw.quarantine_info is not None, \
        "reconcile must quarantine the poison, not just drop it silently"
    n = len(_flush_calls(env.fake))
    assert n >= 1, "the last-good apply flushes once"
    env.fw._fail_mono -= 61  # force the retry window open (base retries poison)
    _run(env.fw.reconcile())
    _run(env.fw.reconcile())
    assert len(_flush_calls(env.fake)) == n, \
        "a quarantined config must never be re-flushed"


def test_ban_ipv6_reports_failure(env):
    assert _run(env.fw.ban_ip(V6_IP, 1800, "manual")) is False
    assert env.fake.bans == {}
    with TestClient(_api_app(env)) as c:
        _login(c)
        r = c.post("/api/firewall/ban",
                   json={"ip": V6_IP, "seconds": 1800, "reason": "manual"})
        assert r.status_code == 400, r.text


def test_ban_while_nft_down_reports_failure(env):
    _run(env.fw.reconcile())
    env.fake.reject_writes = True
    assert _run(env.fw.ban_ip("203.0.113.9", 1800, "manual")) is False
    assert "203.0.113.9" not in env.fw.list_bans()
    with TestClient(_api_app(env)) as c:
        _login(c)
        r = c.post("/api/firewall/ban",
                   json={"ip": "203.0.113.9", "seconds": 1800,
                         "reason": "manual"})
        assert r.status_code == 400, r.text


def test_unban_of_already_expired_ban_is_success_and_keeps_firewall_up(env):
    """A ban that expired through its kernel timeout is already gone: nft
    answers "No such file or directory" to the delete. That is success, and
    it must not flip the firewall to unavailable (regression for #88 review)."""
    _run(env.fw.reconcile())
    _run(env.fw.ban_ip("203.0.113.9", 1800, "manual"))
    real = env.fw._run_command

    def gone(argv):
        if argv[:3] == ["nft", "delete", "element"]:
            return 1, "Error: Could not process rule: No such file or directory"
        return real(argv)

    env.fw._run_command = gone
    assert _run(env.fw.unban_ip("203.0.113.9")) is True
    assert env.fw.available is True
    assert env.fw.list_bans() == []


def test_unban_while_nft_down_reports_failure(env):
    _run(env.fw.reconcile())
    _run(env.fw.ban_ip("203.0.113.9", 1800, "manual"))
    env.fake.reject_writes = True
    assert _run(env.fw.unban_ip("203.0.113.9")) is False
    assert "203.0.113.9" in env.fake.bans


def test_unban_api_returns_500_on_kernel_delete_failure(env):
    """P1-10 at the API level: a valid v4 IP whose kernel delete fails
    is a 500 (manager level alone was already covered)."""
    _run(env.fw.reconcile())
    _run(env.fw.ban_ip("203.0.113.9", 1800, "manual"))
    env.fake.reject_writes = True
    with TestClient(_api_app(env), raise_server_exceptions=False) as c:
        _login(c)
        r = c.post("/api/firewall/unban", json={"ip": "203.0.113.9"})
        assert r.status_code == 500, r.text
        assert "unban" in r.text.lower()


def test_revert_failed_apply_reports_failure(env):
    _run(env.fw.safe_apply(_base_cfg()))
    env.fake.reject_writes = True
    result = _run(env.fw.revert_last_good())
    assert result["ok"] is False
    with TestClient(_api_app(env)) as c:
        _login(c)
        r = c.post("/api/firewall/revert")
        assert r.status_code == 500, r.text


def test_revert_with_poisoned_stored_target_fails_naming_fields(env):
    """L-88-2: a poisoned stored rollback target must make Revert FAIL
    naming the bad fields — it must never be applied unvalidated (the
    old code read the ``firewall_last_good`` DB setting directly and
    called ``apply()`` on it)."""
    _run(env.fw.safe_apply(_base_cfg(rules=[
        {"name": "keep", "chain": "forward", "action": "deny",
         "protocol": "tcp", "dst_port": 443}])))
    assert any("fw_custom_0" in r for r in env.fake.rules)
    poison = _base_cfg(allow_cidrs=[V6_CIDR])
    _run(env.db.set_setting("firewall_prev_good",
                            json.dumps(poison, sort_keys=True)))
    _run(env.db.set_setting("firewall_last_good",
                            json.dumps(poison, sort_keys=True)))
    env.fw._prev_good = dict(poison)
    env.fw._last_good = dict(poison)
    before = list(env.fake.rules)
    result = _run(env.fw.revert_last_good())
    assert result["ok"] is False
    assert "allow_cidrs" in result["error"]
    assert any(e["field"] == "allow_cidrs[0]"
               for e in result.get("errors", [])), result
    assert env.fake.rules == before, "nothing may be applied on a failed revert"
    with TestClient(_api_app(env)) as c:
        _login(c)
        r = c.post("/api/firewall/revert")
        assert r.status_code == 500, r.text
        assert "allow_cidrs" in r.text


def test_safe_apply_disabled_reports_apply_failure(env):
    env.fake.reject_writes = True
    result = _run(env.fw.safe_apply(_base_cfg(enabled=False)))
    assert result["ok"] is False


@pytest.mark.parametrize("payload", [
    {"syn_flood": {"rate": -5, "burst": 20}},
    {"syn_flood": {"rate": 0, "burst": 20}},
    {"syn_flood": {"rate": "fast", "burst": 20}},
    {"brute_force": {"threshold": 0, "ban_seconds": 1800}},
    {"scan_detect": {"enabled": True, "syn_threshold": -1,
                     "ban_seconds": 3600}},
])
def test_bad_syn_flood_rate_rejected_and_not_persisted(env, payload):
    _run(env.fw.safe_apply(_base_cfg()))
    good_db = _run(env.db.get_setting("firewall_config"))
    with TestClient(_api_app(env)) as c:
        _login(c)
        r = c.post("/api/firewall", json={**_base_cfg(), **payload})
        assert r.status_code == 422, r.text
    assert _run(env.db.get_setting("firewall_config")) == good_db


def test_legacy_garbage_config_sanitized_on_load_and_get(env, tmp_path):
    """AC1.5 (legacy-load gap): a pre-fix stored config with garbage CIDRs
    must not be displayed as enforced. ``load_config`` sanitizes on the
    display path (the stored JSON is left untouched — no silent rewrite)
    and GET names every dropped entry in ``warnings``; the kernel only
    ever sees the valid entries. Garbage is NOT poison: no quarantine."""
    env.fw._state_dir = tmp_path / "state"
    legacy = _base_cfg(
        allow_cidrs=["garbage", "10.0.0.0/8"],
        deny_cidrs=["also-bad", "192.0.2.0/24"],
        services=[{"name": "s", "protocol": "tcp", "port": 80,
                   "source": "junk"}],
        port_forwards=[{"name": "f", "protocol": "tcp", "source_port": 2222,
                        "target_ip": "junk", "target_port": 22}])
    raw = json.dumps(legacy, sort_keys=True)
    _run(env.db.set_setting("firewall_config", raw))
    (tmp_path / "state").mkdir(parents=True, exist_ok=True)
    (tmp_path / "state" / "firewall_config.json").write_text(
        raw, encoding="utf-8")
    cfg = _run(env.fw.load_config())
    assert cfg["allow_cidrs"] == ["10.0.0.0/8"]
    assert cfg["deny_cidrs"] == ["192.0.2.0/24"]
    assert cfg["services"] == [{"name": "s", "protocol": "tcp", "port": 80,
                                "source": "0.0.0.0/0"}]
    assert cfg["port_forwards"] == []
    assert env.fw.quarantine_info is None, \
        "garbage is not poison — nothing is quarantined"
    warnings = env.fw.load_warnings
    assert any("garbage" in w for w in warnings), warnings
    assert any("also-bad" in w for w in warnings), warnings
    assert any("junk" in w for w in warnings), warnings
    # Display-only: the stored JSON is untouched (no silent rewrite).
    assert _run(env.db.get_setting("firewall_config")) == raw
    assert (tmp_path / "state" / "firewall_config.json").read_text(
        encoding="utf-8") == raw
    # GET shows the sanitized config + warnings, never the garbage.
    with TestClient(_api_app(env)) as c:
        _login(c)
        data = c.get("/api/firewall").json()
    assert "garbage" not in json.dumps(data["config"])
    assert "also-bad" not in json.dumps(data["config"])
    assert any("garbage" in w for w in data["warnings"]), data
    assert any("also-bad" in w for w in data["warnings"]), data
    # And the kernel only ever sees the valid entries.
    _run(env.fw.reconcile())
    assert env.fake.elements[SET_ALLOW] == {"10.0.0.0/8"}
    assert env.fake.elements[SET_DENY] == {"192.0.2.0/24"}


def test_invalid_allow_cidr_warns_and_is_not_shown_as_enforced(env):
    clean = env.fw.sanitize(_base_cfg(
        allow_cidrs=["garbage", "10.0.0.0/8", V6_CIDR],
        deny_cidrs=["192.168.2.0/24"]))
    assert clean["allow_cidrs"] == ["10.0.0.0/8"]
    warnings = clean.pop("_warnings", [])
    assert any("garbage" in w for w in warnings), warnings
    assert any(V6_CIDR in w for w in warnings), warnings
    assert any("192.168.2.0/24" in w for w in warnings), warnings
    # API: a garbage allow entry is a 422 (strict boundary), and a deny
    # covering a protected IP is warned about by name, never enforced.
    with TestClient(_api_app(env)) as c:
        _login(c)
        r = c.post("/api/firewall",
                   json=_base_cfg(allow_cidrs=["garbage"]))
        assert r.status_code == 422, r.text
        r = c.post("/api/firewall",
                   json=_base_cfg(deny_cidrs=["192.168.2.0/24"]))
        assert r.status_code == 200, r.text
        assert any("192.168.2.0/24" in w for w in r.json()["warnings"])
        assert c.get("/api/firewall").json()["config"]["deny_cidrs"] == []


def test_post_firewall_ipv6_rule_returns_422(env):
    with TestClient(_api_app(env)) as c:
        _login(c)
        r = c.post("/api/firewall", json=_base_cfg(rules=[
            {"name": "v6", "chain": "forward", "action": "allow",
             "src": V6_CIDR, "protocol": "tcp", "dst_port": 80}]))
        assert r.status_code == 422, r.text
        assert "rules[0].src" in r.text and "2001:db8" in r.text


def test_set_firewall_manager_gate_failure_returns_422(env):
    """L-88-1: when the manager gate (safe_apply's own validation) rejects
    a config, the route must return its structured 422 — not turn it into
    a 500 with the error as a plain string. The Pydantic layer catches
    every direct input first (same bounds, same validators), so the gate
    only fires for direct callers / future fields — the route mapping is
    the unit under test here, hence the stubbed safe_apply (the manager's
    own gate is covered at manager level)."""
    async def _gate_fail(data, reason="dashboard"):
        return {"ok": False, "applied": False,
                "error": "allow_cidrs[0]: '2001:db8::/32' is not an IPv4 "
                         "address/CIDR",
                "code": "ipv6_not_supported", "field": "allow_cidrs[0]",
                "value": "2001:db8::/32",
                "errors": [{"field": "allow_cidrs[0]",
                            "value": "2001:db8::/32",
                            "reason": "ipv6_not_supported"}]}

    env.fw.safe_apply = _gate_fail  # type: ignore[method-assign]
    with TestClient(_api_app(env)) as c:
        _login(c)
        r = c.post("/api/firewall", json=_base_cfg())
        assert r.status_code == 422, r.text
        assert r.json()["detail"] == {"code": "ipv6_not_supported",
                                       "field": "allow_cidrs[0]",
                                       "value": "2001:db8::/32"}


def test_set_firewall_apply_failure_stays_500(env):
    """L-88-1, other side: a manager failure WITHOUT a validation code
    (nft down, apply error) is still a 500, not a 422."""
    async def _apply_fail(data, reason="dashboard"):
        return {"ok": False, "applied": False, "error": "nft failed"}

    env.fw.safe_apply = _apply_fail  # type: ignore[method-assign]
    with TestClient(_api_app(env)) as c:
        _login(c)
        r = c.post("/api/firewall", json=_base_cfg())
        assert r.status_code == 500, r.text
