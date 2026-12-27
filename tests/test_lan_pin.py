"""The configured LAN card is honoured, with auto-pick as the fallback.

`dhcp.interface` / `shaping.interface` used to be ignored entirely: the card
was always auto-picked, so on a box with two wired cards the box served DHCP
on whichever card it liked, not the one configured.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import run as gateway_module
from quota.lan_interface import LanRequest


class FakeNetwork:
    """A fake /sys/class/net plus the `ip` output resolve_lan reads."""

    def __init__(self, root: Path, links: dict, addresses: dict | None = None,
                 default_route: str = "") -> None:
        self.root = root
        self.addresses = addresses or {}
        self.default_route = default_route
        for name, (ifindex, carrier, operstate) in links.items():
            directory = root / name
            directory.mkdir(parents=True)
            (directory / "ifindex").write_text(f"{ifindex}\n")
            (directory / "type").write_text("1\n")
            (directory / "carrier").write_text(f"{carrier}\n")
            (directory / "operstate").write_text(f"{operstate}\n")
            (directory / "device").mkdir()

    def run(self, argv):
        if argv[:4] == ["ip", "-j", "-4", "addr"]:
            rows = [{"ifname": name, "addr_info": [
                {"family": "inet", "local": ip} for ip in ips]}
                for name, ips in self.addresses.items()]
            return 0, json.dumps(rows)
        if argv[:5] == ["ip", "-j", "route", "show", "default"]:
            return 0, json.dumps([{"dev": self.default_route}]
                                 if self.default_route else [])
        return 1, "unsupported command"


def _request(**kwargs) -> LanRequest:
    return LanRequest(
        gateway_ip=kwargs.pop("gateway_ip", "192.168.2.1"),
        uplink_ip=kwargs.pop("uplink_ip", "192.168.1.110"),
        last_applied=kwargs.pop("last_applied", ""),
        requested=kwargs.pop("requested", ""),
        wan_interface=kwargs.pop("wan_interface", ""),
    )


@pytest.fixture()
def net(tmp_path):
    """Two cabled cards: eth1 (uplink side) and eth2 (the LAN the admin pinned)."""
    return FakeNetwork(tmp_path,
                       links={"eth1": (2, 1, "up"), "eth2": (3, 1, "up")},
                       addresses={"eth1": ["192.168.1.20"],
                                  "eth2": ["192.168.2.1"]},
                       default_route="eth1")


def _cfg(dhcp_iface="", shaping_iface=""):
    return SimpleNamespace(dhcp=SimpleNamespace(interface=dhcp_iface),
                           shaping=SimpleNamespace(interface=shaping_iface))


def test_the_configured_card_wins_over_auto_pick(net):
    selection = gateway_module.resolve_lan_pinned(
        _cfg(dhcp_iface="eth2"), _request(), run=net.run, sysfs_net=net.root)
    assert selection.name == "eth2"
    assert selection.reason == "explicit"


def test_shaping_interface_is_honoured_too(net):
    selection = gateway_module.resolve_lan_pinned(
        _cfg(shaping_iface="eth2"), _request(), run=net.run, sysfs_net=net.root)
    assert selection.name == "eth2"


def test_a_stale_pin_falls_back_to_auto_pick(net):
    # The admin pinned a card that is no longer there: the box must still
    # find its LAN instead of stranding the network.
    selection = gateway_module.resolve_lan_pinned(
        _cfg(dhcp_iface="eth9"), _request(), run=net.run, sysfs_net=net.root)
    assert selection.name in {"eth1", "eth2"}
    assert selection.reason != "explicit"


def test_a_pinned_card_without_carrier_falls_back(tmp_path):
    net = FakeNetwork(tmp_path,
                      links={"eth1": (2, 1, "up"), "eth2": (3, 0, "down")},
                      addresses={"eth1": ["192.168.1.20"]},
                      default_route="eth1")
    selection = gateway_module.resolve_lan_pinned(
        _cfg(dhcp_iface="eth2"), _request(), run=net.run, sysfs_net=net.root)
    assert selection.name == "eth1"


def test_the_uplink_is_never_accepted_as_the_lan_card(net):
    # Pinning the WAN card would point DHCP at the internet side.
    selection = gateway_module.resolve_lan_pinned(
        _cfg(dhcp_iface="eth1"), _request(), wan_interface="eth1",
        run=net.run, sysfs_net=net.root)
    assert selection.name != "eth1"


def test_no_pin_keeps_the_old_behaviour(net):
    selection = gateway_module.resolve_lan_pinned(
        _cfg(), _request(), run=net.run, sysfs_net=net.root)
    assert selection.reason != "explicit"
