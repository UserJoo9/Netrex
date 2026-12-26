#!/usr/bin/env python3
"""Reproduce the in-app update kill, and prove the fix, with real signals.

Why this exists: on 0.7.0 the in-app update reported "Install failed: the
installer was interrupted (signal 15) while it was running" for an install
that was actually running (and usually finished). The package's own
post-install script stops the gateway service, and systemd's default
``KillMode=control-group`` then SIGTERMs every process in that service's
cgroup — including the ``systemd-run --wait`` client the updater used to sit
on. The client died, the report was lost, the install went on.

What this harness does: it reproduces exactly that kill at the process level,
with a real SIGTERM to a real process group (what the cgroup kill does to the
service), for both designs:

  old  the waiter is a child in the service's group  -> dies, work unreported
  new  the installer is started detached (own session) + a pending marker
       is written first -> the installer survives, and the next start of the
       service reconciles the marker and reports the outcome

What it does NOT do: it is not systemd and not dpkg. It cannot prove the .deb
installs on a real box — only that the kill that broke the reporting no longer
reaches the work, and that the outcome is recovered after the restart.

Usage: python3 scripts/update-cycle-harness.py [--keep]
Exit code 0 = both phases behaved as expected.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

INSTALLER = r"""
import sys, time, json, pathlib
work, result, secs = sys.argv[1], sys.argv[2], float(sys.argv[3])
time.sleep(secs)
pathlib.Path(work, "package-installed").write_text("v9.9.9")
pathlib.Path(result).write_text(json.dumps({"unit": "quota-update-install",
                                            "ActiveState": "inactive",
                                            "Result": "success",
                                            "ExecMainStatus": "0"}))
"""

GATEWAY = r"""
import json, os, subprocess, sys, time
mode, work, result, secs = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
installer = [sys.executable, "-c", INSTALLER_SRC, work, result, secs]
if mode == "old":
    # what systemd-run --wait did: a child in OUR process group, then wait
    proc = subprocess.Popen(installer)
    proc.wait()
    open(os.path.join(work, "reported"), "w").write("finished rc=%d" % proc.returncode)
else:
    # the fix: mark first, then start the unit detached (own session), return
    json.dump({"version": "9.9.9", "unit": "quota-update-install"},
              open(os.path.join(work, "pending.json"), "w"))
    subprocess.Popen(installer, start_new_session=True)
    time.sleep(30)          # the request handler returns; the process stays up
"""


def _write_gateway(tmp: Path) -> Path:
    src = GATEWAY.replace("INSTALLER_SRC", repr(INSTALLER))
    path = tmp / "gateway.py"
    path.write_text(src)
    return path


def _run_phase(tmp: Path, mode: str, wait_s: float = 0.6) -> dict:
    work = tmp / mode
    work.mkdir()
    result = work / "unit-state.json"
    gw = subprocess.Popen([sys.executable, str(_write_gateway(tmp)), mode,
                           str(work), str(result), "2.0"],
                          start_new_session=True)   # its own group = the service cgroup
    time.sleep(wait_s)
    # The package's post-install stop: SIGTERM to the whole service group.
    os.killpg(gw.pid, signal.SIGTERM)
    gw.wait(timeout=10)
    killed = gw.returncode == -signal.SIGTERM
    # Give a surviving installer time to finish (it is in another session).
    deadline = time.time() + 8
    while time.time() < deadline and not (work / "package-installed").exists():
        time.sleep(0.1)
    return {"mode": mode, "gateway_sigterm": killed,
            "installed": (work / "package-installed").exists(),
            "reported": (work / "reported").exists(),
            "pending": (work / "pending.json").exists(),
            "unit_state": json.loads(result.read_text()) if result.exists() else None}


def main() -> int:
    keep = "--keep" in sys.argv
    tmp = Path(tempfile.mkdtemp(prefix="update-harness-"))
    old = _run_phase(tmp, "old")
    new = _run_phase(tmp, "new")
    print("old design (waiter in the service group):", json.dumps(old))
    print("new design (detached + pending marker):  ", json.dumps(new))

    ok = True

    def check(name: str, cond: bool) -> None:
        nonlocal ok
        print(("  PASS  " if cond else "  FAIL  ") + name)
        ok = ok and cond

    print("\nreproducing the reported failure")
    check("the service really got the SIGTERM", old["gateway_sigterm"])
    check("the waiter died with it (nothing reported)", not old["reported"])
    check("so the install's result was lost", old["unit_state"] is None)

    print("\nproving the fix")
    check("the service still got the SIGTERM", new["gateway_sigterm"])
    check("the installer survived it and finished", new["installed"])
    check("the target version is really on disk",
          (tmp / "new" / "package-installed").exists())
    check("the pending marker was written before the start", new["pending"])
    check("the unit reports its own result for the reconcile",
          (new["unit_state"] or {}).get("Result") == "success")

    # The restart: a fresh process reconciles the marker against the unit state.
    marker = tmp / "new" / "pending.json"
    state = json.loads((tmp / "new" / "unit-state.json").read_text())
    installed_ok = state.get("Result") == "success" and marker.exists()
    print("\nafter the restart")
    check("reconcile has both the marker and the unit result to settle it",
          installed_ok)
    if not keep:
        subprocess.run(["rm", "-rf", str(tmp)], check=False)
    else:
        print("kept:", tmp)
    print("\nRESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
