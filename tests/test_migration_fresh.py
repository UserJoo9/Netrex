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

    def ensure_standby(self) -> None:
        self.standby_calls += 1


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
