"""Gateway clock-skew detection: is the box clock telling the truth?

Schedules, quota periods and bonus time all run on the gateway's own clock.
If that clock is hours off (dead RTC battery, NTP never enabled, a VM host
with the wrong time), a 23:00-07:00 bedtime silently runs at the wrong real
hours and nothing anywhere says why. This module only DETECTS and REPORTS:
it never sets the clock, never changes a timezone and never reinterprets a
stored schedule. The admin gets a banner with the exact fix command.

Reference sources, in order of trust:

1. **NTP** (UDP 123, stdlib only): two well-known servers, short timeout,
   the reply must echo our transmit timestamp (originate field) and carry a
   sane stratum/mode, so a stray or spoofed packet is not believed. Works
   even when the skew is so large that TLS would refuse every certificate.
2. **HTTP ``Date`` header** from ``api.github.com`` — an endpoint the update
   check already contacts. Only used when NTP fails, and only wired up when
   update checks are enabled in config, so opting out of updates also opts
   out of this. One-second resolution is plenty against a 2-minute threshold.
3. **The admin's browser** (epoch sent with an authenticated dashboard
   request): the only reference that works with the WAN down. It is the
   least trusted — a wrong browser clock would blame a healthy gateway — so
   a browser sample is accepted only while no fresh NTP/HTTP reference
   exists, and the banner names the source when it is the browser.

No reference at all (offline, UDP blocked, no dashboard visit yet) means
"unknown": no warning, no false alarm. A previously measured skew is kept
when a later check cannot reach a reference — the clock did not fix itself
just because the network went away.

``timedatectl`` is read (never written) for the system timezone and NTP
sync state, fail-soft on non-systemd boxes.
"""
from __future__ import annotations

import asyncio
import datetime as _dt
import email.utils
import logging
import math
import shutil
import socket
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Optional

log = logging.getLogger("quota.clock")

#: Warn when |box - reference| exceeds this. Two minutes is far above NTP /
#: HTTP-Date measurement noise and far below anything a schedule cares about.
SKEW_WARN_SECONDS = 120.0
#: Steady-state cadence: startup, then hourly.
CHECK_INTERVAL_SECONDS = 3600.0
#: Until the first reference is ever reached (WAN still coming up at boot),
#: retry sooner instead of waiting a full hour with no verdict.
RETRY_INTERVAL_SECONDS = 300.0

NTP_SERVERS = ("pool.ntp.org", "time.cloudflare.com")
NTP_TIMEOUT_SECONDS = 2.0
#: Seconds between the NTP epoch (1900) and the Unix epoch (1970).
_NTP_EPOCH_DELTA = 2_208_988_800
#: Era 0 ends in 2036; a transmit time before 2020 in era 0 is era 1.
_ERA1_FLOOR = 1_577_836_800  # 2020-01-01 UTC

HTTP_DATE_URL = "https://api.github.com/"
HTTP_DATE_TIMEOUT_SECONDS = 4.0

#: A browser epoch outside this range is a broken client, not a reference.
_BROWSER_TS_MIN = 946_684_800.0    # 2000-01-01 UTC
_BROWSER_TS_MAX = 4_102_444_800.0  # 2100-01-01 UTC

SERVER_SOURCES = ("ntp", "http")


# -- NTP (RFC 5905, client subset) ---------------------------------------------

def _ntp_timestamp(epoch: float) -> bytes:
    total = epoch + _NTP_EPOCH_DELTA
    sec = int(total)
    frac = int((total - sec) * 2**32)
    return struct.pack("!II", sec % 2**32, frac)


def _parse_ntp_timestamp(data: bytes) -> float:
    sec, frac = struct.unpack("!II", data[:8])
    epoch = sec - _NTP_EPOCH_DELTA + frac / 2**32
    if epoch < _ERA1_FLOOR:
        epoch += 2**32  # era 1 (post-2036 rollover)
    return epoch


def build_ntp_request(transmit_epoch: float) -> bytes:
    """48-byte client request: LI=0, version=4, mode=3 (client)."""
    pkt = bytearray(48)
    pkt[0] = 0x23
    pkt[40:48] = _ntp_timestamp(transmit_epoch)
    return bytes(pkt)


def parse_ntp_response(data: bytes, request: bytes) -> tuple[float, float]:
    """Validate a server reply; return (server receive, server transmit)
    as Unix epochs. Raises ValueError on anything that is not a plausible
    answer to OUR request."""
    if len(data) < 48:
        raise ValueError("short NTP reply")
    leap = data[0] >> 6
    mode = data[0] & 0x07
    stratum = data[1]
    if leap == 3:
        raise ValueError("NTP server clock is not synchronized (LI=3)")
    if mode not in (4, 5):  # server / broadcast
        raise ValueError(f"not an NTP server reply (mode {mode})")
    if not 1 <= stratum <= 15:
        raise ValueError(f"unsynchronized NTP stratum {stratum}")
    if data[24:32] != request[40:48]:
        raise ValueError("NTP reply does not echo our transmit timestamp")
    receive = _parse_ntp_timestamp(data[32:40])
    transmit = _parse_ntp_timestamp(data[40:48])
    if transmit <= 0:
        raise ValueError("NTP reply has no transmit timestamp")
    return receive, transmit


def query_ntp(server: str, timeout: float = NTP_TIMEOUT_SECONDS, *,
              socket_factory: Callable = socket.socket,
              resolver: Callable = socket.getaddrinfo,
              now_fn: Callable[[], float] = time.time,
              monotonic_fn: Callable[[], float] = time.monotonic) -> float:
    """Reference epoch (estimated at the moment of return) from one server.

    Uses the classic four-timestamp offset, which stays correct however far
    the box clock is off: both client stamps carry the same skew, so it
    cancels. Raises OSError/ValueError on any failure.
    """
    infos = resolver(server, 123, type=socket.SOCK_DGRAM)
    if not infos:
        raise OSError(f"cannot resolve {server}")
    family, socktype, proto, _canon, addr = infos[0]
    request = build_ntp_request(now_fn())
    with socket_factory(family, socktype, proto) as sock:
        sock.settimeout(timeout)
        sent_mono = monotonic_fn()
        sent_box = now_fn()
        sock.sendto(request, addr)
        data, _peer = sock.recvfrom(512)
        recv_mono = monotonic_fn()
        recv_box = now_fn()
    receive, transmit = parse_ntp_response(data, request)
    # offset = reference - box, averaged over the two legs; the monotonic
    # round trip bounds how stale the answer can be.
    offset = ((receive - sent_box) + (transmit - recv_box)) / 2.0
    rtt = max(0.0, recv_mono - sent_mono)
    if rtt > timeout * 2:
        raise ValueError("NTP reply arrived too late to trust")
    return recv_box + offset


def query_ntp_servers(servers: tuple[str, ...] = NTP_SERVERS,
                      timeout: float = NTP_TIMEOUT_SECONDS,
                      **kw: Any) -> Optional[float]:
    """First server that answers wins; None when none does."""
    for server in servers:
        try:
            return query_ntp(server, timeout, **kw)
        except Exception as exc:  # noqa: BLE001 - next server / next source
            log.debug("clock: NTP %s failed: %s", server, exc)
    return None


# -- HTTP Date fallback ---------------------------------------------------------

def parse_http_date(value: str) -> float:
    """An HTTP ``Date`` header value -> Unix epoch. Raises ValueError."""
    parsed = email.utils.parsedate_to_datetime(str(value).strip())
    if parsed is None:
        raise ValueError(f"unparsable Date header: {value!r}")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=_dt.timezone.utc)
    return parsed.timestamp()


def fetch_http_date(url: str = HTTP_DATE_URL,
                    timeout: float = HTTP_DATE_TIMEOUT_SECONDS, *,
                    opener: Callable = urllib.request.urlopen,
                    monotonic_fn: Callable[[], float] = time.monotonic
                    ) -> Optional[float]:
    """Reference epoch from an HTTPS ``Date`` header, or None.

    Any status counts (even a 403 carries a truthful Date); a network or
    TLS failure — including a clock so wrong the certificate looks invalid —
    returns None and the caller falls through to the next source.
    """
    req = urllib.request.Request(url, method="HEAD",
                                 headers={"User-Agent": "Netrex"})
    started = monotonic_fn()
    try:
        with opener(req, timeout=timeout) as resp:
            header = resp.headers.get("Date")
    except urllib.error.HTTPError as exc:
        header = exc.headers.get("Date") if exc.headers else None
    except Exception as exc:  # noqa: BLE001 - fail-soft, next source
        log.debug("clock: HTTP Date %s failed: %s", url, exc)
        return None
    if not header:
        return None
    try:
        epoch = parse_http_date(header)
    except (ValueError, TypeError):
        return None
    # Date is truncated to whole seconds (+0.5 centres it) and was stamped
    # somewhere inside the round trip (+rtt/2).
    return epoch + 0.5 + max(0.0, monotonic_fn() - started) / 2.0


# -- timedatectl (read-only, fail-soft) -----------------------------------------

def read_timedatectl(*, runner: Callable = subprocess.run,
                     which: Callable = shutil.which) -> dict[str, Any]:
    """{timezone, ntp_enabled, ntp_synchronized}; None = unknown.

    Never raises: no systemd, no timedatectl, a timeout or garbage output
    all degrade to unknowns the banner renders as "unknown".
    """
    out: dict[str, Any] = {"timezone": "", "ntp_enabled": None,
                           "ntp_synchronized": None}
    exe = which("timedatectl")
    if not exe:
        return out
    try:
        proc = runner(
            [exe, "show", "--property=Timezone", "--property=NTP",
             "--property=NTPSynchronized"],
            capture_output=True, text=True, timeout=3)
    except Exception:  # noqa: BLE001 - fail-soft by design
        return out
    if getattr(proc, "returncode", 1) != 0:
        return out
    for line in (proc.stdout or "").splitlines():
        key, sep, value = line.partition("=")
        if not sep:
            continue
        value = value.strip()
        if key == "Timezone":
            out["timezone"] = value
        elif key == "NTP":
            out["ntp_enabled"] = {"yes": True, "no": False}.get(value)
        elif key == "NTPSynchronized":
            out["ntp_synchronized"] = {"yes": True, "no": False}.get(value)
    return out


# -- the monitor ------------------------------------------------------------------

class ClockMonitor:
    """Holds the latest clock verdict and refreshes it on a schedule.

    ``fetchers`` is an ordered list of ``(source, callable -> epoch|None)``
    tried by :meth:`check_once` (run it in a thread; it blocks on UDP/HTTP).
    ``timezone_name`` is the configured schedule timezone (config.yaml
    ``timezone:``; empty = the system timezone, read via timedatectl).
    """

    def __init__(self, *,
                 fetchers: Optional[list[tuple[str, Callable[[], Optional[float]]]]] = None,
                 allow_http_date: bool = True,
                 timezone_name: str = "",
                 warn_seconds: float = SKEW_WARN_SECONDS,
                 interval_seconds: float = CHECK_INTERVAL_SECONDS,
                 retry_seconds: float = RETRY_INTERVAL_SECONDS,
                 now_fn: Callable[[], float] = time.time,
                 monotonic_fn: Callable[[], float] = time.monotonic,
                 timedatectl_fn: Callable[[], dict[str, Any]] = read_timedatectl,
                 ) -> None:
        if fetchers is None:
            fetchers = [("ntp", query_ntp_servers)]
            if allow_http_date:
                fetchers.append(("http", fetch_http_date))
        self._fetchers = list(fetchers)
        self._configured_tz = (timezone_name or "").strip()
        self._warn = float(warn_seconds)
        self._interval = float(interval_seconds)
        self._retry = float(retry_seconds)
        self._now = now_fn
        self._mono = monotonic_fn
        self._timedatectl = timedatectl_fn
        self._lock = threading.Lock()
        self._skew: Optional[float] = None      # box - reference, seconds
        self._source: Optional[str] = None      # ntp | http | browser
        self._checked_mono: Optional[float] = None
        self._checked_box_ts: Optional[float] = None
        self._sys: dict[str, Any] = {"timezone": "", "ntp_enabled": None,
                                     "ntp_synchronized": None}
        self._logged_warning: Optional[bool] = None

    # -- verdict bookkeeping ---------------------------------------------------

    def _record(self, skew: float, source: str) -> None:
        """Store a fresh verdict; log once per warning-state change."""
        with self._lock:
            self._skew = skew
            self._source = source
            self._checked_mono = self._mono()
            self._checked_box_ts = self._now()
            warning = abs(skew) > self._warn
            logged = self._logged_warning
            if warning and logged is not True:
                self._logged_warning = True
                log.warning(
                    "clock: gateway clock is %s by %.0f s (reference: %s); "
                    "schedules run on gateway time - fix with "
                    "'sudo timedatectl set-ntp true' and a correct "
                    "'sudo timedatectl set-timezone <Zone>'",
                    "ahead" if skew > 0 else "behind", abs(skew), source)
            elif not warning and logged is True:
                self._logged_warning = False
                log.info("clock: gateway clock is back within %.0f s of "
                         "the %s reference", self._warn, source)
            elif not warning and logged is None:
                self._logged_warning = False

    def _refresh_system_info(self) -> None:
        try:
            info = self._timedatectl() or {}
        except Exception:  # noqa: BLE001 - fail-soft by design
            return
        with self._lock:
            self._sys = {
                "timezone": str(info.get("timezone") or ""),
                "ntp_enabled": info.get("ntp_enabled"),
                "ntp_synchronized": info.get("ntp_synchronized"),
            }

    # -- checks ------------------------------------------------------------------

    def check_once(self) -> dict[str, Any]:
        """One server-side check (NTP, then HTTP Date). Blocking: thread it.

        No reference reachable keeps the previous verdict (or "unknown" if
        there never was one) — never a false alarm.
        """
        self._refresh_system_info()
        for source, fetch in self._fetchers:
            try:
                reference = fetch()
            except Exception as exc:  # noqa: BLE001 - next source
                log.debug("clock: %s reference failed: %s", source, exc)
                continue
            if reference is None or not math.isfinite(reference) \
                    or reference <= 0:
                continue
            self._record(self._now() - float(reference), source)
            break
        return self.state()

    def _server_reference_fresh(self) -> bool:
        with self._lock:
            if self._source not in SERVER_SOURCES \
                    or self._checked_mono is None:
                return False
            age = self._mono() - self._checked_mono
            return age <= max(self._interval * 1.5, self._interval + 300.0)

    def record_browser_time(self, client_ts: float) -> bool:
        """Accept an authenticated browser's epoch as the reference.

        Returns False (ignored) when a fresh NTP/HTTP verdict exists — the
        browser must never overrule a trusted reference — or when the value
        is not a plausible epoch. Blocking only on the first timedatectl
        read; callers thread it.
        """
        try:
            client = float(client_ts)
        except (TypeError, ValueError):
            return False
        if not math.isfinite(client) \
                or not _BROWSER_TS_MIN <= client <= _BROWSER_TS_MAX:
            return False
        if self._server_reference_fresh():
            return False
        with self._lock:
            have_sys = bool(self._sys.get("timezone")) \
                or self._sys.get("ntp_enabled") is not None
        if not have_sys:
            self._refresh_system_info()
        self._record(self._now() - client, "browser")
        return True

    async def run_forever(self) -> None:
        """Startup check, then hourly (5-minute retries until the first
        reference is reached, so a slow WAN at boot still gets a verdict)."""
        while True:
            try:
                await asyncio.to_thread(self.check_once)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 - the loop must survive
                log.exception("clock: check failed")
            with self._lock:
                known = self._skew is not None
            delay = self._interval if known \
                else min(self._retry, self._interval)
            await asyncio.sleep(delay)

    # -- reporting -----------------------------------------------------------------

    def state(self, box_now: Optional[float] = None) -> dict[str, Any]:
        """JSON-ready verdict for the dashboard / schedule payloads.

        ``reference_ts`` is the estimated true epoch right now (box minus
        skew), so the UI can show both clocks side by side in gateway time.
        """
        box = self._now() if box_now is None else float(box_now)
        with self._lock:
            skew, source = self._skew, self._source
            checked_mono, checked_box = self._checked_mono, self._checked_box_ts
            sys_info = dict(self._sys)
        return {
            "warning": bool(skew is not None and abs(skew) > self._warn),
            "known": skew is not None,
            "skew_seconds": round(skew, 1) if skew is not None else None,
            "source": source,
            "threshold_seconds": self._warn,
            "box_ts": box,
            "reference_ts": (box - skew) if skew is not None else None,
            "checked_at_ts": checked_box,
            "checked_age_seconds": (
                round(max(0.0, self._mono() - checked_mono), 1)
                if checked_mono is not None else None),
            # Schedules execute in the configured timezone when one is set,
            # else the system timezone; report both so a mismatch is visible.
            "timezone": self._configured_tz or sys_info.get("timezone") or "",
            "system_timezone": sys_info.get("timezone") or "",
            "ntp_enabled": sys_info.get("ntp_enabled"),
            "ntp_synchronized": sys_info.get("ntp_synchronized"),
        }
