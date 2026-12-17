"""Maintenance-tick performance + log-noise fixes.

Covers: the ARP latency sweep no longer waits out a full receive
timeout per round when every target already answered (and its ping
fallback fans out instead of serializing), the sweep runs off the
tick, the DNS-rule sync skips its fetch+render while the DB version
is unchanged, repeated identical log records collapse into a counted
summary, slow-tick warnings are rate-limited, and the System logs
tab auto-refreshes while visible.
"""

import asyncio
import logging
import socket
import time
from pathlib import Path

from core.logging_setup import RepeatSuppressor
from quota.latency_probe import ArpRttProbe

ROOT = Path(__file__).resolve().parent.parent


def _cfg():
    from core.config import Config, DhcpConfig
    cfg = Config()
    cfg.dhcp = DhcpConfig(gateway_ip="192.168.2.1", subnet="255.255.255.0",
                          router_ip="192.168.1.1", uplink_ip="192.168.1.110")
    return cfg


def _fake_run(argv):
    if "addr" in argv:
        return 0, ("2: eth0    inet 192.168.2.1/24 brd 192.168.2.255 "
                   "scope global eth0\\\n")
    if "link" in argv:
        return 0, "2: eth0    link/ether 11:22:33:44:55:66 brd ff:ff:ff:ff:ff:ff\n"
    return 0, ""


# ---------------------------------------------------------- latency sweep

def test_raw_sweep_exits_drain_early_when_all_answered():
    """Every target answers at once: the drain must stop as soon as the
    round is answered instead of waiting out timeout_s per round (the
    old ~samples*timeout_s floor)."""
    from quota.arp_scan import arp_reply_frame

    class FastSock:
        def __init__(self):
            self.sent = 0
            self.recvs = 0
            self.timeouts = 0

        def bind(self, _a):
            pass

        def send(self, _frame):
            self.sent += 1

        def settimeout(self, _t):
            pass

        def recv(self, _n):
            self.recvs += 1
            # one reply per request sent so far, alternating targets
            if self.recvs <= self.sent:
                ip = "192.168.2.2" if self.recvs % 2 else "192.168.2.3"
                return arp_reply_frame("aa:bb:cc:dd:ee:01", ip,
                                       "11:22:33:44:55:66", "192.168.2.1")
            self.timeouts += 1
            raise socket.timeout

        def close(self):
            pass

    sock = FastSock()
    probe = ArpRttProbe(_cfg(), run_command=_fake_run, samples=6,
                        timeout_s=5.0, inter_round_s=0.0,
                        socket_factory=lambda: sock)
    started = time.monotonic()
    rtts = probe.probe(["192.168.2.2", "192.168.2.3"])
    elapsed = time.monotonic() - started
    assert elapsed < 1.0  # was >= 6 rounds * 5 s timeout before
    assert sock.timeouts == 0  # never waited for a reply that already came
    assert len(rtts["192.168.2.2"]) == 6
    assert len(rtts["192.168.2.3"]) == 6


def test_raw_sweep_still_waits_for_silent_target():
    """A target that never answers keeps the old behaviour: each round
    waits out the receive timeout (a waking device gets its chance)."""
    class SilentSock:
        def __init__(self):
            self.timeouts = 0

        def bind(self, _a):
            pass

        def send(self, _frame):
            pass

        def settimeout(self, _t):
            pass

        def recv(self, _n):
            self.timeouts += 1
            raise socket.timeout

        def close(self):
            pass

    sock = SilentSock()
    probe = ArpRttProbe(_cfg(), run_command=_fake_run, samples=3,
                        timeout_s=0.01, inter_round_s=0.0,
                        socket_factory=lambda: sock)
    assert probe.probe(["192.168.2.9"]) == {}
    assert sock.timeouts == 3  # one full wait per round, as before


def test_ping_fallback_parallel_and_capped():
    """The ping fallback pings targets in parallel with a short sample
    spacing, so a household sweep is not samples*targets seconds."""
    calls = []

    def no_raw_socket():
        raise OSError("raw sockets unavailable")

    def slow_run(argv):
        if argv[0] == "ping":
            calls.append(argv)
            time.sleep(0.2)
            return 0, "64 bytes: icmp_seq=1 ttl=64 time=1.50 ms\n"
        return _fake_run(argv)

    probe = ArpRttProbe(_cfg(), run_command=slow_run, samples=6,
                        socket_factory=no_raw_socket)
    targets = [f"192.168.2.{n}" for n in range(10, 18)]  # 8 targets
    started = time.monotonic()
    rtts = probe.probe(targets)
    elapsed = time.monotonic() - started
    assert elapsed < 1.0  # serial would be 8 * 0.2 = 1.6 s
    assert set(rtts) == set(targets)
    assert all(v == [1.50] for v in rtts.values())
    assert len(calls) == 8
    for argv in calls:  # short spacing + bounded last-reply wait
        assert argv[argv.index("-i") + 1] == "0.2"
        assert argv[argv.index("-W") + 1] == "1"


def _mk_gw(tmp_path, name="gw.db"):
    from core.config import Config, DhcpConfig
    from run import Gateway
    cfg = Config()
    cfg.db_path = str(tmp_path / name)
    cfg.dhcp = DhcpConfig(gateway_ip="192.168.2.1", subnet="255.255.255.0")
    cfg.network.latency_probe.interval_s = 0.0
    return Gateway(cfg)


def test_latency_sweep_runs_off_the_tick(tmp_path):
    """Spawning returns at once even while the probe is slow; the
    responder map is populated when the background sweep lands, and a
    second spawn while one is running does not start another."""
    gw = _mk_gw(tmp_path)
    started = []

    def slow_probe(targets):
        started.append(list(targets))
        time.sleep(0.3)
        return {ip: [0.3] for ip in targets}

    gw.latency_probe = type("P", (), {"probe": staticmethod(slow_probe)})()
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(gw.database.connect())
        loop.run_until_complete(gw.service.ensure_period())
        loop.run_until_complete(
            gw.database.upsert_device("aa:bb:cc:dd:ee:01", name="a"))
        loop.run_until_complete(
            gw.database.set_lease("aa:bb:cc:dd:ee:01", "192.168.2.2"))

        async def scenario():
            t0 = time.monotonic()
            gw._spawn_latency_sweep()
            gw._spawn_latency_sweep()  # already running: no second sweep
            assert time.monotonic() - t0 < 0.1  # tick is not held
            assert gw._latency_task is not None
            await gw._latency_task

        loop.run_until_complete(scenario())
        assert len(started) == 1
        assert gw._latency_active_ips() == {"192.168.2.2"}
    finally:
        loop.run_until_complete(gw.database.close())
        loop.close()


# ------------------------------------------------------------- DNS sync gate

def test_dns_sync_skips_fetch_and_render_when_unchanged(tmp_path):
    gw = _mk_gw(tmp_path, "dns.db")
    applies = []

    class FakeManager:
        def apply(self, devices, rules, dns_servers, by_user, static_map,
                  schedule_sites, external):
            applies.append(len(rules))
            return False

    gw.dns_manager = FakeManager()
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(gw.database.connect())
        loop.run_until_complete(gw.database.create_domain_rules_bulk(
            "global", "block", [f"ads{n}.example.com" for n in range(2000)],
            source="preset:test"))
        fetches = []
        real_list = gw.database.list_domain_rules

        async def counting_list(**kw):
            fetches.append(1)
            return await real_list(**kw)

        gw.database.list_domain_rules = counting_list

        loop.run_until_complete(gw._sync_dns_rules())
        assert applies == [2000] and len(fetches) == 1

        # Unchanged version: no fetch, no render, near-zero time.
        t0 = time.monotonic()
        loop.run_until_complete(gw._sync_dns_rules())
        assert time.monotonic() - t0 < 0.1
        assert applies == [2000] and len(fetches) == 1

        # A rule edit bumps the version: the next tick syncs again.
        loop.run_until_complete(gw.database.create_domain_rule(
            "global", "block", "new.example.com"))
        loop.run_until_complete(gw._sync_dns_rules())
        assert applies == [2000, 2001] and len(fetches) == 2

        # The periodic full check re-renders even with no version move.
        gw._dns_last_full_sync -= gw.DNS_FULL_SYNC_INTERVAL_S + 1
        loop.run_until_complete(gw._sync_dns_rules())
        assert len(applies) == 3

        # The API's immediate apply always renders.
        loop.run_until_complete(gw._sync_dns_rules(force=True))
        assert len(applies) == 4
    finally:
        loop.run_until_complete(gw.database.close())
        loop.close()


def test_dns_version_bumped_by_every_render_input(tmp_path):
    """Rule edits, imports, preset toggles, per-device DNS tags,
    schedule sites and new devices all move the version; unrelated
    writes (usage, quota fields) do not."""
    from quota.db import Database
    db = Database(tmp_path / "v.db")
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(db.connect())

        def version():
            return db.dns_rules_version

        async def scenario():
            dev = await db.upsert_device("aa:bb:cc:dd:ee:01", name="a")
            v = version()
            await db.update_device(dev.id, dns_server="1.1.1.1")
            assert version() > v
            v = version()
            await db.update_device(dev.id, name="renamed")  # not rendered
            assert version() == v
            await db.set_preset_state("porn", True)
            assert version() > v
            v = version()
            await db.set_setting("schedule_sites", '["example.com"]')
            assert version() > v
            v = version()
            await db.set_setting("unrelated", "1")
            assert version() == v
            await db.set_static_lease("aa:bb:cc:dd:ee:01", "192.168.2.50")
            assert version() > v
            v = version()
            rule = await db.create_domain_rule("global", "block",
                                               "x.example.com")
            assert version() > v
            v = version()
            await db.update_domain_rule(rule.id, enabled=False)
            assert version() > v
            v = version()
            await db.delete_domain_rule(rule.id)
            assert version() > v

        loop.run_until_complete(scenario())
    finally:
        loop.run_until_complete(db.close())
        loop.close()


# ---------------------------------------------------------------- log dedup

def _record(msg, args=(), level=logging.WARNING, name="quota.test",
            exc_info=None):
    return logging.LogRecord(name, level, __file__, 1, msg, args, exc_info)


def test_repeat_suppressor_collapses_identical_records():
    now = [1000.0]
    sup = RepeatSuppressor(window_s=60.0, clock=lambda: now[0])
    first = _record("write failed")
    assert sup.process(first) == [first]  # first occurrence immediate
    for _ in range(3):
        assert sup.process(_record("write failed")) == []
    # Distinct records are never suppressed.
    other = _record("something else broke")
    assert sup.process(other) == [other]
    # Same template, different argument: distinct.
    a = _record("could not write %s", ("a.conf",))
    b = _record("could not write %s", ("b.conf",))
    assert sup.process(a) == [a]
    assert sup.process(b) == [b]
    # After the window, the next occurrence carries the repeat count.
    now[0] += 61
    nxt = _record("write failed")
    out = sup.process(nxt)
    assert len(out) == 2
    assert "repeated 3 more time(s)" in out[0].getMessage()
    assert out[1] is nxt


def test_repeat_suppressor_flush_summarizes_without_next_occurrence():
    now = [0.0]
    sup = RepeatSuppressor(window_s=60.0, clock=lambda: now[0])
    sup.process(_record("helper is down"))
    sup.process(_record("helper is down"))
    sup.process(_record("helper is down"))
    assert sup.flush() == []  # window still open
    now[0] += 61
    out = sup.flush()
    assert len(out) == 1
    assert "helper is down" in out[0].getMessage()
    assert "repeated 2 more time(s)" in out[0].getMessage()
    assert sup.flush() == []  # reported once only


def test_repeat_suppressor_distinguishes_exceptions():
    sup = RepeatSuppressor(window_s=60.0, clock=lambda: 0.0)
    try:
        raise ValueError("one")
    except ValueError:
        import sys
        rec1 = _record("failed", exc_info=sys.exc_info())
    try:
        raise KeyError("two")
    except KeyError:
        import sys
        rec2 = _record("failed", exc_info=sys.exc_info())
    assert sup.process(rec1) == [rec1]
    assert sup.process(rec2) == [rec2]  # different exception: not a repeat


def test_slow_tick_warning_rate_limited(caplog):
    from run import Gateway
    gw = object.__new__(Gateway)
    gw._slow_warn_state = {}
    with caplog.at_level(logging.WARNING, logger="quota.run"):
        gw._warn_slow("tick", "maintenance tick took %.2fs (>1.0s)", 2.5)
        gw._warn_slow("tick", "maintenance tick took %.2fs (>1.0s)", 3.5)
        gw._warn_slow("tick", "maintenance tick took %.2fs (>1.0s)", 4.5)
        # A different step warns on its own window.
        gw._warn_slow("step:_sync_dns_rules",
                      "maintenance step %s took %.1fs", "_sync_dns_rules", 1.3)
    messages = [r.getMessage() for r in caplog.records]
    assert len(messages) == 2
    assert "2.50s" in messages[0]
    # After the window the next warning summarizes the suppressed ones.
    gw._slow_warn_state["tick"][0] -= Gateway.SLOW_WARN_WINDOW_S + 1
    with caplog.at_level(logging.WARNING, logger="quota.run"):
        gw._warn_slow("tick", "maintenance tick took %.2fs (>1.0s)", 2.0)
    assert "repeated 2 more time(s)" in caplog.records[-1].getMessage()


# ------------------------------------------------------------ logs tab (UI)

def test_logs_tab_auto_refresh_wiring():
    js = (ROOT / "web/js/pages/systemTabs.js").read_text(encoding="utf-8")
    assert "pollLogs" in js and "setInterval" in js
    assert "document.hidden" in js  # pauses in a hidden browser tab
    assert "document.contains(lg.view)" in js  # stops off the logs tab
    assert "scrollTop" in js  # reading position preserved across refresh
    assert 't("logs.auto")' in js
    for lang in ("en", "ar"):
        text = (ROOT / f"web/js/i18n/{lang}.js").read_text(encoding="utf-8")
        assert '"logs.auto"' in text and '"logs.auto.d"' in text
