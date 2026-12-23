"""WiFi/LAN classification by round-trip latency (any hardware, any router).

Monitor-mode sniffing (quota/wifi_probe.py) needs a card whose driver supports
monitor mode — many (especially Windows-era or vendor-locked WiFi modules) do
not. This module answers the same question ("is this device on the ROUTER's
WiFi or wired") with plain ARP round-trip times, which work on ANY NIC and ANY
router firmware:

  * a wired device's ARP reply crosses the router's bridge — sub-millisecond;
  * a WiFi device's reply additionally pays airtime (802.11 frame exchange +
    contention), typically 1 ms and up, and the radio has no reliable way to
    look faster.

So the fastest observed RTT (the least affected by local scheduling noise) is
a reliable WiFi/LAN discriminant: ``min(rtts) >= threshold_ms`` => WiFi.

Probing backend (mirrors quota/arp_scan.py):
  1. raw AF_PACKET ARP requests with per-request timestamps (default);
  2. ``ping -c N`` output parsing (``time=...``) when raw sockets are absent
     (no root / non-Linux) — ICMP-blocking clients then go unclassified;
  3. empty result when probing is impossible — the box keeps the previous
     label (graceful degradation, same as the engine).

The classifier is deliberately simple (min over N samples, both limits
configurable) so a misclassification is one knob to turn, and run.py wraps it
in a consecutive-sweep guard to prevent flapping. The monitor-mode probe, when
present, still takes precedence and adds the exact SSID.
"""

from __future__ import annotations

import logging
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from quota.arp_scan import (RunCommand, _default_run_command,
                            arp_request_frame, parse_arp_reply, resolve_nic)
from quota.nftables import resolve_local_networks

log = logging.getLogger("quota.latency_probe")

ETH_P_ARP = 0x0806

#: classification result
WIFI = "wifi"
LAN = "lan"
UNKNOWN = "unknown"


def classify_rtts(rtts: list[float], threshold_ms: float,
                  min_samples: int = 3) -> str:
    """Classify a device as WiFi/LAN from its round-trip samples.

    Uses the MINIMUM sample: local scheduling noise only ever inflates RTTs,
    so the best-case delivery is the true path latency. Fewer than
    ``min_samples`` replies => UNKNOWN (the caller keeps the previous label).
    """
    if len(rtts) < min_samples:
        return UNKNOWN
    return WIFI if min(rtts) >= threshold_ms else LAN


class ArpRttProbe:
    """Measure per-target ARP round-trip times on the LAN wire.

    Constructed once at startup (no sockets opened yet). :meth:`probe` is
    blocking and must be called off the event loop (``asyncio.to_thread``);
    it degrades to a ping parse when raw sockets are unavailable and to an
    empty map when probing is impossible.
    """

    def __init__(self, cfg, run_command: RunCommand | None = None,
                 socket_factory: Callable[[], socket.socket] | None = None,
                 samples: int = 6, timeout_s: float = 0.5,
                 inter_round_s: float = 0.02) -> None:
        self._run = run_command or _default_run_command
        self._socket_factory = socket_factory
        self.samples = max(1, int(samples))
        self.timeout_s = timeout_s
        self.inter_round_s = inter_round_s
        dhcp = getattr(cfg, "dhcp", None)
        self._client_ip = getattr(dhcp, "gateway_ip", "") if dhcp else ""
        self._router_ip = getattr(dhcp, "router_ip", "") if dhcp else ""
        # Client subnets only (wan_client_only mirrors the rogue scanner; the
        # box's own addresses and the router are never probed).
        self._networks = resolve_local_networks(
            getattr(cfg, "engine", None), dhcp, wan_client_only=True)

    @property
    def enabled(self) -> bool:
        return bool(self._networks) and bool(self._client_ip)

    def _open_raw_socket(self) -> socket.socket | None:
        """Open the raw AF_PACKET socket (injected factory or real). None =>
        raw sockets unavailable (no root / non-Linux / a refused factory) and
        the caller falls back to ping parsing."""
        if self._socket_factory is not None:
            return self._socket_factory()
        try:
            return socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                 socket.htons(ETH_P_ARP))
        except (AttributeError, OSError):
            return None

    def _raw_probe(self, targets: list[str], iface: str, box_mac: str,
                   box_ips: set[str]) -> dict[str, list[float]] | None:
        """Burst ARP requests per target; time the replies. None => no raw
        sockets (caller falls back)."""
        try:
            sock = self._open_raw_socket()
        except (AttributeError, OSError):
            sock = None
        if sock is None:
            log.warning("cannot open a raw ARP socket (root?) — latency "
                        "probe falls back to ping parsing")
            return None
        rtts: dict[str, list[float]] = {ip: [] for ip in targets}
        try:
            sock.bind((iface, 0))
            pending: dict[str, list[float]] = {}
            # The box answers all ARPs with the NIC MAC regardless — the
            # sender IP just needs to be one of the box's own addresses.
            src = next(iter(box_ips), self._client_ip)
            sock.settimeout(self.timeout_s)
            # Interleaved send/drain rounds: a power-save device (sleeping
            # phone, NIC-sleeping PC) wakes on the FIRST request but its
            # replies land seconds later — a send-everything-then-listen sweep
            # closes its receive window before the device wakes. Round-robin
            # gives every target a fresh reply window across the whole sweep,
            # and the device's post-wake replies are its true path latency.
            for _ in range(self.samples):
                sent = 0
                for ip in targets:
                    try:
                        sock.send(arp_request_frame(box_mac, src, ip))
                    except OSError:
                        continue
                    pending.setdefault(ip, []).append(time.monotonic())
                    sent += 1
                # Drain BEFORE sleeping: fast (wired) devices reply in
                # <1 ms — reading them now gives an honest sub-ms RTT.
                # Sleeping first would inflate every sample by inter_round_s,
                # making all devices appear WiFi regardless of medium.
                # Power-save devices that wake late are still caught by
                # subsequent rounds (interleaved send/drain).
                self._drain(sock, pending, rtts, expected=sent)
                time.sleep(self.inter_round_s)
        finally:
            sock.close()
        return {ip: ts for ip, ts in rtts.items() if ts}

    def _drain(self, sock: socket.socket, pending: dict[str, list[float]],
               rtts: dict[str, list[float]], expected: int = 0) -> bool:
        """Read replies until this round is answered or one timeout passes.

        ``expected`` is how many requests went out this round: once that
        many replies are in, every target that was going to answer promptly
        has answered, so waiting out the full receive timeout would only
        pad the sweep (it used to add ``timeout_s`` to EVERY round — a
        ~3 s floor at the defaults even when all devices reply in <1 ms).
        A target that has not answered yet (offline, still waking) keeps
        the drain waiting for the timeout exactly as before, and its late
        reply is still picked up by a later round. True when anything was
        received."""
        got = 0
        while True:
            if expected and got >= expected:
                return True
            try:
                frame = sock.recv(2048)
            except socket.timeout:
                return got > 0
            except OSError:
                return got > 0
            parsed = parse_arp_reply(frame)
            if parsed and parsed[0] in pending and pending[parsed[0]]:
                sent_at = pending[parsed[0]].pop(0)
                rtts[parsed[0]].append(
                    (time.monotonic() - sent_at) * 1000.0)
                got += 1

    #: ping fallback fan-out cap — enough to keep a household sweep short
    #: without forking a ping per leased address at once.
    _PING_WORKERS = 8

    def _ping_one(self, ip: str) -> tuple[str, list[float]]:
        # -i 0.2: the default 1 s spacing made one target cost ~samples
        # seconds; 0.2 s is the smallest interval unprivileged ping allows
        # and still spaces the samples out. -W 1 caps the wait for the
        # last reply, so one dead target costs about a second, not more.
        code, out = self._run(
            ["ping", "-c", str(self.samples), "-i", "0.2", "-W", "1",
             "-n", ip])
        if code != 0:
            return ip, []
        return ip, [float(m)
                    for m in re.findall(r"time=([0-9.]+)\s*ms", out)]

    def _ping_probe(self, targets: list[str]) -> dict[str, list[float]]:
        """Parse ``time=`` values out of ``ping`` — the no-raw-socket
        fallback (ICMP-blocking clients are simply not classified).

        Targets are pinged in parallel (capped): serially, a household of
        leased addresses at ~1 s of ping spacing per sample took tens of
        seconds per sweep."""
        rtts: dict[str, list[float]] = {}
        if not targets:
            return rtts
        workers = min(self._PING_WORKERS, len(targets))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for ip, values in pool.map(self._ping_one, targets):
                if values:
                    rtts[ip] = values
        return rtts

    def probe(self, targets: list[str]) -> dict[str, list[float]]:
        """Return ``{ip: [rtt_ms...]}`` for every probed, replying target."""
        if not targets or not self.enabled:
            return {}
        nic = resolve_nic(self._client_ip, self._run)
        if nic is None:
            return {}
        iface, box_mac, box_ips = nic
        found = self._raw_probe(targets, iface, box_mac, box_ips)
        if found is None:
            return self._ping_probe(targets)
        return found