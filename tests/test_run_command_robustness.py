"""Every shell-out helper must degrade when the binary cannot be executed.

``subprocess.run(["nmcli", ...])`` raises ``PermissionError``, not
``FileNotFoundError``, when a directory on PATH cannot be searched (an
unreadable home directory in PATH is enough). The helpers caught only
``FileNotFoundError``, so a box in that state aborted instead of reporting
the command missing: on a sandbox with a restricted PATH, gateway startup
died inside ``TcShaper.__init__`` and took the whole wiring test file with it.
"""

from __future__ import annotations

import subprocess

import pytest

from quota import (backup, dhcp_pool, disk_share, guest_vlan, nftables, power,
                   power_policy, shaping, tailscale, tun2socks, upnp, vpnshare)

# (module, name of its run-command helper)
HELPERS = [
    (shaping, "_default_run_command"),
    (nftables, "_default_run_command"),
    (tun2socks, "_default_run_command"),
    (vpnshare, "_default_run_command"),
    (tailscale, "_default_run_command"),
    (upnp, "_default_run"),
    (dhcp_pool, "_default_run"),
    (guest_vlan, "_default_run"),
    (power, "_default_run"),
    (power_policy, "_default_run"),
    (disk_share, "_default_run"),
    (backup, "_default_run"),
]
IDS = [f"{m.__name__.split('.')[-1]}.{n}" for m, n in HELPERS]


@pytest.mark.parametrize("mod,name", HELPERS, ids=IDS)
def test_unexecutable_binary_degrades_instead_of_raising(mod, name, monkeypatch):
    def boom(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(subprocess, "run", boom)
    code, out = getattr(mod, name)(["definitely-not-installed"])
    assert code == 127
    assert "not found" in out


@pytest.mark.parametrize("mod,name", HELPERS, ids=IDS)
def test_timeout_still_reports_124(mod, name, monkeypatch):
    def slow(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="x", timeout=15)

    monkeypatch.setattr(subprocess, "run", slow)
    code, out = getattr(mod, name)(["definitely-not-installed"])
    assert code == 124
    assert "timed out" in out


def test_a_real_missing_binary_still_returns_127():
    """The behaviour that already worked must keep working."""
    code, out = shaping._default_run_command(["definitely-not-a-real-binary-xyz"])
    assert code == 127
    assert "not found" in out
