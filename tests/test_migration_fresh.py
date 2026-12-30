"""A fresh box must not claim the network, and must still be able to take it.

A box installed before its cable was plugged in finds no conflict on the first
run, makes itself active, and then: the page says it is serving the network,
`connect()` refuses ("this box is already serving the network"), and the UI
hides the handoff button — so there is no way to hand over at all.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

import run as runmod
from quota.migration import manager as M
from quota.migration.identity import ROLE_ACTIVE, ROLE_STANDBY, IdentityStore


class FakeHostNet:
    """Records the standby call; nothing touches the host."""

    def __init__(self) -> None:
        self.standby_calls = 0
        self.lan_iface = "lan0"
        self.gateway_ip = "192.168.2.1"

    def ensure_standby(self) -> None:
        self.standby_calls += 1

    def has_gateway_ip(self) -> bool:
        return True


def _manager(tmp_path, *, active: bool, people: int, devices: int = 0):
    store = IdentityStore(tmp_path, tmp_path / "quota.db")
    store.load(default_role=ROLE_ACTIVE if active else ROLE_STANDBY)
    hostnet = FakeHostNet()
    mgr = M.MigrationManager(
        SimpleNamespace(db_path=str(tmp_path / "quota.db"),
                        dhcp=SimpleNamespace(interface="lan0", router_ip="")),
        config_path=str(tmp_path / "config.yaml"), store=store, hostnet=hostnet,
        version="0.7.4", pair_port=47821, disco_port=47820, health_cmd="true",
        on_restart=lambda: None)
    mgr.cached_counts = {"users": people, "devices": devices}
    # the identity file is new in tmp_path, so load() marks it fresh; these
    # tests are about a box that already owns (or claimed) its network
    mgr.store.identity.fresh = False
    mgr.store.identity.role_choice = "serve"
    return mgr, hostnet


def test_a_box_with_nothing_of_its_own_is_empty(tmp_path):
    mgr, _ = _manager(tmp_path, active=True, people=0)
    assert mgr.empty() is True
    mgr.cached_counts = {"users": 1, "devices": 0}
    assert mgr.empty() is False


def test_status_reports_whether_the_box_is_empty(tmp_path):
    mgr, _ = _manager(tmp_path, active=True, people=0)
    assert mgr.status()["empty"] is True


def test_a_serving_box_with_data_still_refuses_to_receive(tmp_path):
    mgr, hostnet = _manager(tmp_path, active=True, people=1)
    with pytest.raises(M.MigrationError):
        asyncio.run(mgr.connect(addr="192.168.2.9"))
    assert hostnet.standby_calls == 0


def test_a_fresh_box_may_receive_even_when_active(tmp_path, monkeypatch):
    mgr, hostnet = _manager(tmp_path, active=True, people=0)

    async def no_run(*args, **kwargs):        # the network part is not under test
        return None

    monkeypatch.setattr(mgr, "_run_new", no_run)
    session = asyncio.run(mgr.connect(addr="192.168.2.9"))
    assert session["side"] == "new"
    # it stops serving first, so the two boxes never hand out addresses at once
    assert mgr.identity.role == ROLE_STANDBY
    assert hostnet.standby_calls == 1


# -- when the conflict check runs ---------------------------------------------------------------

def test_a_first_run_always_checks():
    assert runmod.migration_needs_conflict_check(fresh=True, role=ROLE_STANDBY,
                                                 has_data=False)


def test_an_active_box_with_no_data_checks_again():
    # the box that made itself active before its cable was in
    assert runmod.migration_needs_conflict_check(fresh=False, role=ROLE_ACTIVE,
                                                 has_data=False)


def test_a_standby_box_with_no_data_does_not_need_it():
    assert not runmod.migration_needs_conflict_check(fresh=False, role=ROLE_STANDBY,
                                                     has_data=False)


def test_a_serving_box_with_data_never_re_checks():
    assert not runmod.migration_needs_conflict_check(fresh=False, role=ROLE_ACTIVE,
                                                     has_data=True)


# -- "fresh" is an explicit install state, not "has no device rows" ----------------------------
#
# The old box's DHCP lease creates a device row on the new box within seconds of
# the cable going in, so a box that has never served anything looks busy and
# claims the network. The flag below is set when the identity is created on a box
# with no data, and cleared only when the box really owns the network.

def test_a_new_identity_on_a_box_with_no_data_is_fresh(tmp_path):
    store = IdentityStore(tmp_path, tmp_path / "quota.db")
    store.load(default_role=ROLE_STANDBY)
    assert store.identity.fresh is True


def test_an_identity_on_a_box_that_already_has_data_is_not_fresh(tmp_path):
    import sqlite3
    con = sqlite3.connect(tmp_path / "quota.db")
    con.execute("CREATE TABLE devices (mac TEXT)")
    con.execute("INSERT INTO devices VALUES ('aa:bb:cc:dd:ee:ff')")
    con.commit()
    con.close()
    store = IdentityStore(tmp_path, tmp_path / "quota.db")
    store.load(default_role=ROLE_ACTIVE)
    assert store.identity.fresh is False


def test_the_flag_survives_a_reload_and_clears_when_the_box_claims(tmp_path):
    store = IdentityStore(tmp_path, tmp_path / "quota.db")
    store.load(default_role=ROLE_STANDBY)
    again = IdentityStore(tmp_path, tmp_path / "quota.db")
    again.load(default_role=ROLE_STANDBY)
    assert again.identity.fresh is True          # a reload is not a claim
    again.mark_serving("test")
    assert again.identity.fresh is False
    third = IdentityStore(tmp_path, tmp_path / "quota.db")
    third.load(default_role=ROLE_STANDBY)
    assert third.identity.fresh is False


def test_a_leased_device_row_does_not_make_a_fresh_box_unclaimable(tmp_path):
    # the real field bug: empty() saw the old box's lease and refused the handoff
    mgr, hostnet = _manager(tmp_path, active=True, people=0, devices=1)
    mgr.store.identity.fresh = True
    mgr.store.identity.role_choice = "takeover"
    assert mgr.empty() is False and mgr.fresh() is True
    assert mgr.status()["fresh"] is True

    async def no_run(*args, **kwargs):
        return None

    import unittest.mock as mock
    with mock.patch.object(mgr, "_run_new", no_run):
        session = asyncio.run(mgr.connect(addr="192.168.2.9"))
    assert session["side"] == "new"
    assert hostnet.standby_calls == 1


def test_a_claimed_box_with_nothing_to_lose_may_still_receive(tmp_path):
    # finished setup, added nobody yet: refusing here would strand the admin
    mgr, hostnet = _manager(tmp_path, active=True, people=0)
    mgr.store.identity.fresh = False

    async def no_run(*args, **kwargs):
        return None

    import unittest.mock as mock
    with mock.patch.object(mgr, "_run_new", no_run):
        session = asyncio.run(mgr.connect(addr="192.168.2.9"))
    assert session["side"] == "new"
    assert hostnet.standby_calls == 1


def test_a_fresh_box_that_finds_a_serving_peer_stands_by(tmp_path, monkeypatch):
    mgr, hostnet = _manager(tmp_path, active=True, people=0)
    mgr.store.identity.fresh = True
    mgr.store.identity.role_choice = "takeover"
    mgr.store.set_role(ROLE_ACTIVE)
    events: list[tuple[str, str]] = []

    async def on_event(text, level):
        events.append((text, level))

    mgr._on_event = on_event
    from quota.migration import preflight as P

    async def conflict(*a, **k):
        return SimpleNamespace(conflict=True)

    monkeypatch.setattr(P, "run_preflight", conflict)
    asyncio.run(mgr.fresh_link_check())
    assert mgr.identity.role == ROLE_STANDBY
    assert hostnet.standby_calls == 1
    assert events and events[0][1] == "warning"


def test_a_fresh_box_with_no_peer_keeps_serving(tmp_path, monkeypatch):
    mgr, hostnet = _manager(tmp_path, active=True, people=0)
    mgr.store.identity.fresh = True
    from quota.migration import preflight as P

    async def no_conflict(*a, **k):
        return SimpleNamespace(conflict=False)

    monkeypatch.setattr(P, "run_preflight", no_conflict)
    asyncio.run(mgr.fresh_link_check())
    assert mgr.identity.role == ROLE_ACTIVE
    assert hostnet.standby_calls == 0


def test_a_claimed_box_does_not_re_check(tmp_path, monkeypatch):
    mgr, _ = _manager(tmp_path, active=True, people=1)
    mgr.store.identity.fresh = False
    from quota.migration import preflight as P
    called = []
    async def record(*a, **k):
        called.append(1)

    monkeypatch.setattr(P, "run_preflight", record)
    asyncio.run(mgr.fresh_link_check())
    assert called == []


# -- an unanswered box does nothing to the network ----------------------------------------------

def test_an_unanswered_box_never_presents_itself_as_the_server(tmp_path):
    mgr, _ = _manager(tmp_path, active=True, people=0)
    mgr.store.identity.role_choice = ""
    assert mgr.may_serve() is False
    st = mgr.status()
    assert st["serving"] is False and st["needs_setup"] is True


def test_answering_serve_lets_the_box_serve(tmp_path):
    mgr, _ = _manager(tmp_path, active=True, people=0)
    mgr.store.identity.role_choice = "serve"
    assert mgr.may_serve() is True
    assert mgr.status()["needs_setup"] is False


def test_an_unanswered_box_does_not_even_re_check_the_network(tmp_path, monkeypatch):
    mgr, hostnet = _manager(tmp_path, active=True, people=0)
    mgr.store.identity.role_choice = ""
    from quota.migration import preflight as P
    called = []

    async def probe(*a, **k):
        called.append(1)

    monkeypatch.setattr(P, "run_preflight", probe)
    asyncio.run(mgr.fresh_link_check())
    assert called == [] and hostnet.standby_calls == 0
