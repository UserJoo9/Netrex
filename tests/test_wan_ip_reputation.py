"""Avoid-IP-reputation: the storage, the bounded hunt, and the give-up.

Reported need: when the switch is on, a renewal must land on an address the
box has never held, and every address it has held is remembered. The obvious
failure mode is an unbounded re-dial loop leaving the box offline, so the hunt
is capped and keeps the working connection at the cap.
"""
from __future__ import annotations

import asyncio

import pytest

import run as run_mod
from core import config as cfg_mod
from quota import db as _db
from quota.service import QuotaService
from run import Gateway


def _cfg(tmp_path) -> cfg_mod.Config:
    cfg = cfg_mod.Config()
    cfg.db_path = str(tmp_path / "data" / "rep.db")
    cfg.log_file = str(tmp_path / "logs" / "rep.log")
    cfg.dhcp.enable = False
    cfg.engine.enabled = False
    cfg.history.enabled = False
    cfg.updates.enabled = False
    return cfg


# -- storage -----------------------------------------------------------------

def test_history_remembers_each_address_once(tmp_path):
    database = _db.Database(tmp_path / "hist.db")
    service = QuotaService(database, timezone="Africa/Cairo")

    async def _run():
        await database.connect()
        assert await service.get_wan_ip_history() == []
        assert await service.remember_wan_ip("41.1.1.1") is True
        assert await service.remember_wan_ip("41.1.1.2") is True
        # the provider handing the same address back is not "new"
        assert await service.remember_wan_ip("41.1.1.1") is False
        assert await service.get_wan_ip_history() == ["41.1.1.1", "41.1.1.2"]
        # the switch itself
        assert (await service.get_ip_reputation_config())["enabled"] is False
        assert (await service.set_ip_reputation_config(True))["enabled"] is True
        assert (await service.get_ip_reputation_config())["stored"] == 2
        # "Clear stored base"
        assert await service.clear_wan_ip_history() == 2
        assert await service.get_wan_ip_history() == []
        assert (await service.get_ip_reputation_config())["stored"] == 0
        # and it starts over: the old address counts as new again
        assert await service.remember_wan_ip("41.1.1.1") is True
        await database.close()

    asyncio.new_event_loop().run_until_complete(_run())


def test_history_is_bounded(tmp_path):
    database = _db.Database(tmp_path / "ring.db")
    service = QuotaService(database, timezone="Africa/Cairo")

    async def _run():
        await database.connect()
        for i in range(service.WAN_IP_HISTORY_MAX + 25):
            await service.remember_wan_ip(f"10.0.{i // 250}.{i % 250}")
        history = await service.get_wan_ip_history()
        assert len(history) == service.WAN_IP_HISTORY_MAX, "the blob must not grow forever"
        assert history[-1] == f"10.0.{(service.WAN_IP_HISTORY_MAX + 24) // 250}.{(service.WAN_IP_HISTORY_MAX + 24) % 250}"
        await database.close()

    asyncio.new_event_loop().run_until_complete(_run())


# -- the hunt ----------------------------------------------------------------

def _gw(tmp_path):
    gw = Gateway(_cfg(tmp_path))
    loop = asyncio.new_event_loop()
    loop.run_until_complete(gw.startup())
    return gw, loop


def test_hunt_keeps_dialling_until_the_address_is_new(tmp_path, monkeypatch):
    """Two dials: the first hands back a seen address, the second a new one —
    the hunt stops as soon as it has an address it has never held."""
    gw, loop = _gw(tmp_path)
    try:
        loop.run_until_complete(gw.service.set_ip_reputation_config(True))
        loop.run_until_complete(gw.service.remember_wan_ip("41.9.9.9"))  # seen
        seen = iter(["41.9.9.9", "41.9.9.20"])
        dials = []

        def _dial():
            dials.append(1)
            return {"restarted": True, "state": "active", "detail": "dialed"}

        def _ppp(name="ppp0"):
            try:
                return {"state": "up", "local": next(seen), "peer": ""}
            except StopIteration:
                return {"state": "up", "local": "41.9.9.20", "peer": ""}

        gw._pppoe_restart = _dial
        monkeypatch.setattr(run_mod, "detect_ppp", _ppp)
        result = loop.run_until_complete(gw._renew_wan_ip())

        assert len(dials) == 2, "it must re-dial once the first address is known"
        assert result["ip"] == "41.9.9.20"
        assert result["attempts"] == 2
        assert gw._last_ip_search["gave_up"] is False
        assert loop.run_until_complete(gw.service.get_wan_ip_history())[-1] == "41.9.9.20"
    finally:
        loop.run_until_complete(gw.shutdown())
        loop.close()


def test_hunt_gives_up_at_the_cap_and_keeps_the_line_up(tmp_path, monkeypatch):
    """The provider keeps handing back the same address: the hunt must stop at
    the cap instead of re-dialling forever, and the working connection stays."""
    gw, loop = _gw(tmp_path)
    try:
        loop.run_until_complete(gw.service.set_ip_reputation_config(True))
        loop.run_until_complete(gw.service.remember_wan_ip("41.7.7.7"))
        dials = []

        def _dial():
            dials.append(1)
            return {"restarted": True, "state": "active", "detail": "dialed"}

        gw._pppoe_restart = _dial
        monkeypatch.setattr(
            run_mod, "detect_ppp",
            lambda name="ppp0": {"state": "up", "local": "41.7.7.7", "peer": ""})
        # the WAN tab reads this block from the live snapshot
        from quota.engine import EngineSnapshot
        gw.holder.swap(EngineSnapshot(wan_status={
            "topology": "wan", "configured": "wan", "ppp0": "up",
            "ip_reputation": {"enabled": True, "stored": 1, "max_attempts": 6,
                              "attempts": 0, "last_ip": "", "fresh": False,
                              "searching": False, "gave_up": False}}))
        result = loop.run_until_complete(gw._renew_wan_ip())

        cap = QuotaService.WAN_AVOID_MAX_ATTEMPTS
        assert len(dials) == cap, f"must stop at the cap ({cap}), not loop"
        assert result["attempts"] == cap
        assert gw._last_ip_search["gave_up"] is True
        assert gw._last_ip_search["searching"] is False
        # the line is still up on a working address, not left dialling
        assert result["ip"] == "41.7.7.7"
        live = gw.holder.get().wan_status["ip_reputation"]
        assert live["gave_up"] is True and live["searching"] is False
        assert live["attempts"] == cap and live["last_ip"] == "41.7.7.7", \
            "the tab must see the outcome without waiting for the next tick"
        assert loop.run_until_complete(
            gw.database.get_setting("wan_ip_renew_last", "")), "still recorded"
    finally:
        loop.run_until_complete(gw.shutdown())
        loop.close()


def test_switch_off_dials_once_and_still_records_the_address(tmp_path, monkeypatch):
    """With the feature off nothing changes: one dial, and the address is
    recorded so turning the feature on later already knows it."""
    gw, loop = _gw(tmp_path)
    try:
        dials = []
        gw._pppoe_restart = lambda: (dials.append(1) or
                                     {"restarted": True, "state": "active",
                                      "detail": "dialed"})
        monkeypatch.setattr(
            run_mod, "detect_ppp",
            lambda name="ppp0": {"state": "up", "local": "41.3.3.3", "peer": ""})
        result = loop.run_until_complete(gw._renew_wan_ip())
        assert len(dials) == 1
        assert result["attempts"] == 1
        assert loop.run_until_complete(gw.service.get_wan_ip_history()) == ["41.3.3.3"]
    finally:
        loop.run_until_complete(gw.shutdown())
        loop.close()


def test_api_toggle_and_clear_are_visible_immediately(tmp_path):
    """The WAN tab's two controls over the real API: arming the switch and
    wiping the stored base must show up in the payload the page reloads,
    without waiting for the next maintenance tick."""
    from fastapi.testclient import TestClient
    from api.app import create_app
    from quota.engine import EngineSnapshot, SnapshotHolder

    database = _db.Database(tmp_path / "rep-api.db")
    service = QuotaService(database, timezone="Africa/Cairo")
    holder = SnapshotHolder()
    loop = asyncio.new_event_loop()
    loop.run_until_complete(database.connect())
    loop.run_until_complete(service.remember_wan_ip("41.5.5.5"))
    holder.swap(EngineSnapshot(wan_status={
        "topology": "wan", "configured": "wan", "ppp0": "up", "ppp_ip": "41.5.5.5",
        "renew_enabled": False, "renew_minutes": 15, "renew_last": "",
        "ip_reputation": {"enabled": False, "stored": 1, "max_attempts": 6,
                          "attempts": 0, "last_ip": "", "fresh": False,
                          "searching": False, "gave_up": False}}))
    app = create_app(database, service, holder)
    try:
        with TestClient(app) as c:
            c.post("/api/login", json={"password": "admin"})
            before = c.get("/api/wan").json()["ip_reputation"]
            assert before["enabled"] is False and before["stored"] == 1

            r = c.post("/api/wan/ip-reputation", json={"enabled": True})
            assert r.status_code == 200, r.text
            assert r.json()["enabled"] is True
            live = c.get("/api/wan").json()["ip_reputation"]
            assert live["enabled"] is True, "the toggle must stay on after saving"
            assert c.get("/api/dashboard").json()["wan"]["ip_reputation"]["enabled"] is True

            r = c.post("/api/wan/ip-reputation/clear", json={})
            assert r.status_code == 200, r.text
            assert r.json()["cleared"] == 1
            live = c.get("/api/wan").json()["ip_reputation"]
            assert live["stored"] == 0, "the stored base must be empty again"
            assert live["enabled"] is True, "clearing history must not disarm the switch"
    finally:
        loop.run_until_complete(database.close())


def test_a_hunt_that_dies_midway_stops_saying_searching(tmp_path, monkeypatch):
    """A hunt cut short must not leave the WAN card saying "searching…".

    REGRESSION: the ``searching`` flag is written into the live snapshot while
    the box re-dials, and only the happy path cleared it. Anything that raised
    mid-hunt (a restart wrapper, a cancelled task) left the card on
    "searching for a new address…" until the NEXT renewal — hours away on a
    schedule, and the tab looked stuck.
    """
    gw, loop = _gw(tmp_path)
    try:
        loop.run_until_complete(gw.service.set_ip_reputation_config(True))
        loop.run_until_complete(gw.service.remember_wan_ip("41.8.8.8"))
        calls = []

        def _dial():
            calls.append(1)
            if len(calls) > 1:
                raise RuntimeError("systemctl restart quota-wan-ppp failed")
            return {"restarted": True, "state": "active", "detail": "dialed"}

        gw._pppoe_restart = _dial
        monkeypatch.setattr(
            run_mod, "detect_ppp",
            lambda name="ppp0": {"state": "up", "local": "41.8.8.8", "peer": ""})
        from quota.engine import EngineSnapshot
        gw.holder.swap(EngineSnapshot(wan_status={
            "topology": "wan", "configured": "wan", "ppp0": "up",
            "ip_reputation": {"enabled": True, "stored": 1, "max_attempts": 6,
                              "attempts": 0, "last_ip": "", "fresh": False,
                              "searching": False, "gave_up": False}}))
        with pytest.raises(RuntimeError):
            loop.run_until_complete(gw._renew_wan_ip())

        assert gw._last_ip_search["searching"] is False, \
            "a dead hunt must not leave the tab on 'searching'"
        live = gw.holder.get().wan_status["ip_reputation"]
        assert live["searching"] is False and live["gave_up"] is True
    finally:
        loop.run_until_complete(gw.shutdown())
        loop.close()


def test_manual_renew_shows_the_new_time_immediately(tmp_path, monkeypatch):
    """The "Last: …" line reads the snapshot, so a renewal publishes its time.

    REGRESSION (same class as the schedule snap-back): the renewal time is
    written to the DB, and the snapshot only re-read it on the next 15 s tick,
    so the card kept showing the previous renewal right after a manual renew.
    """
    gw, loop = _gw(tmp_path)
    try:
        gw._pppoe_restart = lambda: {"restarted": True, "state": "active",
                                     "detail": "dialed"}
        monkeypatch.setattr(
            run_mod, "detect_ppp",
            lambda name="ppp0": {"state": "up", "local": "41.4.4.4", "peer": ""})
        from quota.engine import EngineSnapshot
        gw.holder.swap(EngineSnapshot(wan_status={
            "topology": "wan", "configured": "wan", "ppp0": "up",
            "renew_enabled": True, "renew_minutes": 30, "renew_last": "",
            "ip_reputation": {"enabled": False, "stored": 0, "max_attempts": 6,
                              "attempts": 0, "last_ip": "", "fresh": False,
                              "searching": False, "gave_up": False}}))
        loop.run_until_complete(gw._renew_wan_ip())

        stored = loop.run_until_complete(
            gw.database.get_setting("wan_ip_renew_last", ""))
        assert stored, "the renewal time is still persisted"
        assert gw.holder.get().wan_status["renew_last"] == stored, \
            "the card must show the new time without waiting for the tick"
    finally:
        loop.run_until_complete(gw.shutdown())
        loop.close()


# -- the automatic LAN fall-back switch (issue #185) -------------------------

def test_auto_fallback_switch_is_reported_in_the_wan_snapshot(tmp_path):
    """The WAN tab reads this snapshot: a switch that is not carried there
    redraws from its default after every save."""
    gw, loop = _gw(tmp_path)
    try:
        loop.run_until_complete(
            gw.database.set_setting("wan_auto_fallback", "0"))
        status = loop.run_until_complete(gw._wan_status())
        assert status["auto_fallback"] is False

        loop.run_until_complete(
            gw.database.set_setting("wan_auto_fallback", "1"))
        status = loop.run_until_complete(gw._wan_status())
        assert status["auto_fallback"] is True

        loop.run_until_complete(
            gw.database.set_setting("wan_auto_fallback", ""))
        assert loop.run_until_complete(gw._wan_status())["auto_fallback"] is True
    finally:
        loop.run_until_complete(gw.shutdown())
        loop.close()


def test_auto_fallback_off_stops_the_switch_to_lan(tmp_path):
    """With the switch off the box must never leave WAN mode on its own, even
    after a long line drop with the router proven online."""
    gw, loop = _gw(tmp_path)
    switched = []
    try:
        loop.run_until_complete(
            gw.database.set_setting("wan_auto_fallback", "0"))
        gw.topology_manager = object()
        gw._router_online_streak = 99
        gw._router_online = True

        async def _probe(*_a, **_k):
            return True

        gw._router_probe = _probe

        class _Mgr:
            async def apply(self, *_a, **_k):
                switched.append(1)
        gw.topology_manager = _Mgr()
        status = {"topology": "wan", "ppp0": "down", "internet": False}
        loop.run_until_complete(gw._wan_fallback_tick(status, now=1000.0))
        loop.run_until_complete(gw._wan_fallback_tick(status, now=1400.0))
        assert switched == [], "the switch is off: it must not change mode"
    finally:
        loop.run_until_complete(gw.shutdown())
        loop.close()
