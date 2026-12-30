"""The gateway address must live on the LAN card and nowhere else.

A box that took the network on the card it auto-picked, and was then pointed at
another card, kept 192.168.2.1 on both. Two cards with the same address send the
box's own traffic to itself, so the panel stops answering at that address.
"""

from __future__ import annotations

from quota.migration.hostnet import HostNetwork


def _host(calls: list[list[str]], table: str):
    def run(argv: list[str]):
        calls.append(argv)
        if argv[:3] == ["ip", "-o", "-4"]:
            return 0, table
        return 0, ""

    return HostNetwork(lan_iface="ens3", gateway_ip="192.168.2.1", run=run,
                       standby_fragment="/tmp/none-fragment")


TABLE = """\
1: lo    inet 127.0.0.1/8 scope host lo
2: ens2    inet 192.168.1.110/24 brd 192.168.1.255 scope global ens2
2: ens2    inet 192.168.2.1/24 scope global ens2
3: ens3    inet 192.168.2.1/24 scope global ens3
"""


def test_the_gateway_address_is_removed_from_other_cards():
    calls: list[list[str]] = []
    steps = _host(calls, TABLE).scrub_gateway_elsewhere()
    assert ["ip", "addr", "del", "192.168.2.1/24", "dev", "ens2"] in calls
    assert steps == ["removed a stale 192.168.2.1 from ens2"]


def test_the_lan_card_keeps_its_address():
    calls: list[list[str]] = []
    _host(calls, TABLE).scrub_gateway_elsewhere()
    assert not any(c[:3] == ["ip", "addr", "del"] and c[-1] == "ens3" for c in calls)


def test_nothing_to_do_when_only_the_lan_card_has_it():
    calls: list[list[str]] = []
    table = "3: ens3    inet 192.168.2.1/24 scope global ens3\n"
    assert _host(calls, table).scrub_gateway_elsewhere() == []
    assert not any(c[:2] == ["ip", "addr"] for c in calls)


def test_take_clears_a_stale_address_before_it_adds_its_own():
    calls: list[list[str]] = []
    host = _host(calls, TABLE)

    def run(argv: list[str]):
        calls.append(argv)
        if argv[:3] == ["ip", "-o", "-4"]:
            return 0, TABLE
        return 0, ""

    host.run = run
    host.take()
    dels = [c for c in calls if c[:3] == ["ip", "addr", "del"]]
    adds = [c for c in calls if c[:3] == ["ip", "addr", "add"]]
    assert dels and dels[0][-1] == "ens2"
    assert not adds, "ens3 already has the address, nothing to add"
