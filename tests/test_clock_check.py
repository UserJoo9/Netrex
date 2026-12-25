"""Gateway clock-skew detection (quota/clock_check.py) + its API/UI wiring.

All references are faked: no test here touches NTP, HTTP or timedatectl on
the host. The one invariant under test throughout: detection/display only -
stored schedules and user settings are never reinterpreted or rewritten.
"""
from __future__ import annotations

import asyncio
import logging
import shutil
import socket
import subprocess
import urllib.error
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient

from api.app import create_app
from quota import clock_check as cc
from quota import db as _db
from quota.engine import SnapshotHolder
from quota.service import QuotaService

ROOT = Path(__file__).resolve().parents[1]
NOW = 1_800_000_000.0  # a fixed plausible epoch (2027-01-15 UTC)


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


class FakeClock:
    def __init__(self, now=NOW, mono=1000.0):
        self.now = now
        self.mono = mono

    def time(self):
        return self.now

    def monotonic(self):
        return self.mono


def _monitor(clock, fetchers, **kw):
    kw.setdefault("timedatectl_fn", lambda: {
        "timezone": "Africa/Cairo", "ntp_enabled": False,
        "ntp_synchronized": False})
    return cc.ClockMonitor(fetchers=fetchers, now_fn=clock.time,
                           monotonic_fn=clock.monotonic, **kw)


# -- NTP packet handling --------------------------------------------------------

def _ntp_reply(request, receive, transmit, *, stratum=2, mode=4, leap=0):
    pkt = bytearray(48)
    pkt[0] = (leap << 6) | (4 << 3) | mode
    pkt[1] = stratum
    pkt[24:32] = request[40:48]              # originate = our transmit
    pkt[32:40] = cc._ntp_timestamp(receive)
    pkt[40:48] = cc._ntp_timestamp(transmit)
    return bytes(pkt)


def test_ntp_request_and_reply_round_trip():
    req = cc.build_ntp_request(NOW)
    assert len(req) == 48 and req[0] == 0x23
    receive, transmit = cc.parse_ntp_response(
        _ntp_reply(req, NOW + 0.05, NOW + 0.06), req)
    assert receive == pytest.approx(NOW + 0.05, abs=0.01)
    assert transmit == pytest.approx(NOW + 0.06, abs=0.01)


@pytest.mark.parametrize("mutate", [
    lambda r: r[:20],                                            # short
    lambda r: _ntp_reply(r, NOW, NOW, stratum=0),                # unsynced
    lambda r: _ntp_reply(r, NOW, NOW, stratum=16),               # unsynced
    lambda r: _ntp_reply(r, NOW, NOW, mode=3),                   # client echo
    lambda r: _ntp_reply(r, NOW, NOW, leap=3),                   # LI alarm
    lambda r: _ntp_reply(cc.build_ntp_request(NOW + 9), NOW, NOW),  # not ours
])
def test_ntp_reply_validation_rejects(mutate):
    req = cc.build_ntp_request(NOW)
    with pytest.raises(ValueError):
        cc.parse_ntp_response(mutate(req), req)


class FakeNtpSocket:
    """Answers with a server clock offset from the box by ``server_delta``."""

    def __init__(self, clock, server_delta, rtt=0.1):
        self.clock, self.delta, self.rtt = clock, server_delta, rtt
        self.request = b""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def settimeout(self, timeout):
        self.timeout = timeout

    def sendto(self, data, addr):
        self.request = data

    def recvfrom(self, size):
        self.clock.mono += self.rtt
        self.clock.now += self.rtt
        server_now = self.clock.now + self.delta
        return _ntp_reply(self.request, server_now - 0.01, server_now), None


def _fake_resolver(server, port, type=None):
    return [(socket.AF_INET, socket.SOCK_DGRAM, 0, "", ("192.0.2.1", port))]


def test_query_ntp_recovers_reference_despite_box_skew():
    # Box is 7 hours BEHIND true time; the four-timestamp offset must still
    # recover the true epoch (both client stamps carry the same skew).
    clock = FakeClock()
    sock = FakeNtpSocket(clock, server_delta=7 * 3600)
    ref = cc.query_ntp("ntp.example", socket_factory=lambda *a: sock,
                       resolver=_fake_resolver, now_fn=clock.time,
                       monotonic_fn=clock.monotonic)
    assert ref == pytest.approx(clock.now + 7 * 3600, abs=0.05)


def test_query_ntp_servers_falls_through_failures():
    clock = FakeClock()
    calls = []

    def factory(*args):
        calls.append(1)
        if len(calls) == 1:
            raise OSError("network unreachable")
        return FakeNtpSocket(clock, server_delta=0)

    ref = cc.query_ntp_servers(("bad.example", "good.example"),
                               socket_factory=factory, resolver=_fake_resolver,
                               now_fn=clock.time, monotonic_fn=clock.monotonic)
    assert ref == pytest.approx(clock.now, abs=0.05)
    assert cc.query_ntp_servers(
        ("bad.example",), socket_factory=lambda *a: (_ for _ in ()).throw(OSError()),
        resolver=_fake_resolver) is None


# -- HTTP Date fallback -----------------------------------------------------------

class _Resp:
    def __init__(self, date):
        self.headers = {"Date": date} if date else {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_http_date_parse_and_fetch():
    assert cc.parse_http_date("Fri, 15 Jan 2027 08:00:00 GMT") == \
        pytest.approx(datetime(2027, 1, 15, 8, tzinfo=ZoneInfo("UTC")).timestamp())
    with pytest.raises((ValueError, TypeError)):
        cc.parse_http_date("not a date")

    clock = FakeClock()
    date = "Fri, 15 Jan 2027 08:00:00 GMT"
    ref = cc.fetch_http_date(opener=lambda req, timeout: _Resp(date),
                             monotonic_fn=clock.monotonic)
    assert ref == pytest.approx(cc.parse_http_date(date) + 0.5, abs=0.01)
    # An error status still carries a truthful Date.
    def forbidden(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 403, "no", {"Date": date}, None)
    assert cc.fetch_http_date(opener=forbidden,
                              monotonic_fn=clock.monotonic) is not None
    # Network/TLS failure and a missing header are fail-soft None.
    def down(req, timeout):
        raise urllib.error.URLError("down")
    assert cc.fetch_http_date(opener=down) is None
    assert cc.fetch_http_date(opener=lambda req, timeout: _Resp(None)) is None


# -- timedatectl (read-only, fail-soft) --------------------------------------------

def test_read_timedatectl_parses_and_degrades():
    def runner(cmd, **kw):
        assert cmd[1] == "show"  # read-only, never set-*
        class P:
            returncode = 0
            stdout = "Timezone=Africa/Cairo\nNTP=yes\nNTPSynchronized=no\n"
        return P()
    info = cc.read_timedatectl(runner=runner, which=lambda _: "/usr/bin/timedatectl")
    assert info == {"timezone": "Africa/Cairo", "ntp_enabled": True,
                    "ntp_synchronized": False}
    unknown = {"timezone": "", "ntp_enabled": None, "ntp_synchronized": None}
    assert cc.read_timedatectl(which=lambda _: None) == unknown

    def boom(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 3)
    assert cc.read_timedatectl(runner=boom,
                               which=lambda _: "/usr/bin/timedatectl") == unknown


# -- monitor verdicts ---------------------------------------------------------------

@pytest.mark.parametrize("skew,warning", [
    (0, False), (119, False), (120, False), (-120, False),
    (121, True), (-121, True), (7 * 3600, True), (-7 * 3600, True),
])
def test_skew_threshold_edge(skew, warning):
    clock = FakeClock()
    mon = _monitor(clock, [("ntp", lambda: clock.now - skew)])
    state = mon.check_once()
    assert state["warning"] is warning
    assert state["known"] is True and state["source"] == "ntp"
    assert state["skew_seconds"] == pytest.approx(skew)
    assert state["reference_ts"] == pytest.approx(clock.now - skew)
    assert state["timezone"] == "Africa/Cairo"
    assert state["ntp_enabled"] is False


def test_no_reference_is_unknown_never_a_false_alarm():
    clock = FakeClock()
    mon = _monitor(clock, [("ntp", lambda: None),
                           ("http", lambda: (_ for _ in ()).throw(OSError()))])
    state = mon.check_once()
    assert state["known"] is False and state["warning"] is False
    assert state["skew_seconds"] is None and state["reference_ts"] is None


def test_fetcher_order_ntp_then_http():
    clock = FakeClock()
    tried = []
    mon = _monitor(clock, [
        ("ntp", lambda: tried.append("ntp") or None),
        ("http", lambda: tried.append("http") or clock.now - 3600)])
    assert mon.check_once()["source"] == "http"
    assert tried == ["ntp", "http"]


def test_last_verdict_survives_a_failed_check():
    clock = FakeClock()
    refs = [clock.now + 7 * 3600, None]  # skewed, then WAN drops
    mon = _monitor(clock, [("ntp", lambda: refs.pop(0))])
    assert mon.check_once()["warning"] is True
    state = mon.check_once()
    assert state["warning"] is True and state["known"] is True


def test_log_once_per_state_change(caplog):
    clock = FakeClock()
    skews = iter([7 * 3600, 7 * 3600 + 60, 10, 5, -7 * 3600])
    mon = _monitor(clock, [("ntp", lambda: clock.now - next(skews))])
    with caplog.at_level(logging.INFO, logger="quota.clock"):
        for _ in range(5):
            mon.check_once()
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    infos = [r for r in caplog.records if r.levelno == logging.INFO]
    assert len(warnings) == 2   # enter warn, recover, enter warn again
    assert len(infos) == 1      # the one recovery


def test_browser_reference_only_without_fresh_server_verdict():
    clock = FakeClock()
    # No server reference yet: browser is accepted (WAN-down case).
    mon = _monitor(clock, [("ntp", lambda: None)])
    mon.check_once()
    assert mon.record_browser_time(clock.now + 7 * 3600) is True
    state = mon.state()
    assert state["warning"] is True and state["source"] == "browser"
    # A later NTP verdict overrules the browser.
    mon2 = _monitor(clock, [("ntp", lambda: clock.now)])
    mon2.check_once()
    assert mon2.record_browser_time(clock.now + 7 * 3600) is False
    assert mon2.state()["warning"] is False
    # ...until that server verdict goes stale.
    clock.mono += cc.CHECK_INTERVAL_SECONDS * 2
    assert mon2.record_browser_time(clock.now + 7 * 3600) is True
    # Absurd browser epochs are refused outright.
    assert mon.record_browser_time(12345) is False
    assert mon.record_browser_time(float("nan")) is False


def test_run_forever_checks_at_startup_then_on_interval():
    clock = FakeClock()
    calls = []
    mon = _monitor(clock, [("ntp", lambda: calls.append(1) or clock.now)],
                   interval_seconds=0.01, retry_seconds=0.01)

    async def main():
        task = asyncio.create_task(mon.run_forever())
        await asyncio.sleep(0.055)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    _run(main())
    assert len(calls) >= 3  # immediate startup check + repeats


# -- API wiring -----------------------------------------------------------------------

def _api(tmp_path, monitor, service_clock=None):
    database = _db.Database(tmp_path / "api.db")
    tz = ZoneInfo("Africa/Cairo")
    service = QuotaService(
        database, timezone="Africa/Cairo",
        clock=service_clock or (lambda: datetime(2027, 1, 15, 10, 0, tzinfo=tz)))
    _run(database.connect())
    app = create_app(database, service, SnapshotHolder(), clock_monitor=monitor)
    return database, service, app


def test_api_clock_banner_state_and_schedule_payload(tmp_path):
    clock = FakeClock(now=datetime(2027, 1, 15, 10, 0,
                                   tzinfo=ZoneInfo("Africa/Cairo")).timestamp())
    # Box 7h behind true time.
    mon = _monitor(clock, [("ntp", lambda: clock.now + 7 * 3600)])
    mon.check_once()
    database, service, app = _api(tmp_path, mon)

    async def seed():
        dev = await database.upsert_device("aa:bb:cc:00:00:01", name="phone")
        await service.save_schedule({
            "name": "Bedtime", "users": [dev.user_id],
            "windows": [{"days": [0, 1, 2], "start": "23:00", "end": "07:00"}]})
    _run(seed())

    with TestClient(app) as c:
        assert c.post("/api/clock/client-time",
                      json={"client_ts": clock.now}).status_code == 401
        assert c.post("/api/login", json={"password": "admin"}).status_code == 200

        dash = c.get("/api/dashboard").json()
        assert dash["clock"]["warning"] is True
        assert dash["clock"]["source"] == "ntp"
        assert dash["clock"]["skew_seconds"] == pytest.approx(-7 * 3600)
        assert dash["clock"]["timezone"] == "Africa/Cairo"
        assert dash["clock"]["utc_offset_min"] == 120

        sched = c.get("/api/schedules").json()
        assert sched["timezone"] == "Africa/Cairo"
        assert sched["clock"]["warning"] is True
        assert sched["now_ts"] == pytest.approx(clock.now)
        # Stored window returned exactly as configured - never reinterpreted.
        assert sched["schedules"][0]["windows"] == [
            {"days": [0, 1, 2], "start": "23:00", "end": "07:00"}]

        # A browser sample must not overrule the fresh NTP verdict.
        r = c.post("/api/clock/client-time", json={"client_ts": clock.now})
        assert r.status_code == 200 and r.json()["accepted"] is False
        assert r.json()["clock"]["warning"] is True
    _run(database.close())


def test_api_browser_only_fallback_without_wired_monitor(tmp_path):
    # No monitor passed (tests/degraded boot): no network reference is
    # contacted, but an authenticated browser epoch still flags skew.
    database = _db.Database(tmp_path / "api.db")
    tz = ZoneInfo("Africa/Cairo")
    box = datetime(2027, 1, 15, 10, 0, tzinfo=tz)
    service = QuotaService(database, timezone="Africa/Cairo",
                           clock=lambda: box)
    _run(database.connect())
    app = create_app(database, service, SnapshotHolder())
    with TestClient(app) as c:
        c.post("/api/login", json={"password": "admin"})
        assert c.get("/api/dashboard").json()["clock"]["known"] is False
        r = c.post("/api/clock/client-time",
                   json={"client_ts": box.timestamp() + 7 * 3600})
        assert r.json()["accepted"] is True
        assert r.json()["clock"]["warning"] is True
        assert r.json()["clock"]["source"] == "browser"
        assert c.get("/api/dashboard").json()["clock"]["warning"] is True
    _run(database.close())


def test_lifespan_runs_startup_clock_check(tmp_path):
    clock = FakeClock()
    calls = []
    mon = _monitor(clock, [("ntp", lambda: calls.append(1) or clock.now)],
                   interval_seconds=3600)
    database, _service, app = _api(tmp_path, mon)
    with TestClient(app):
        for _ in range(100):
            if calls:
                break
            import time as _time
            _time.sleep(0.02)
    assert calls, "startup clock check did not run"
    _run(database.close())


# -- frontend conversion helper ---------------------------------------------------------

@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_clock_time_js_helper():
    out = subprocess.run(
        ["node", "--test", str(ROOT / "web/js/core/clockTime.test.mjs")],
        capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stdout + out.stderr
