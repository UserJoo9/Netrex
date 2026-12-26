"""``python3 -m quota.migration preflight --iface IF --gateway-ip IP --state-dir DIR``

Used by the setup script before it turns DHCP on. Exit code 0 = the network is
free (this box may serve), 3 = something is already serving (box goes standby;
the reasons are printed), 2 = usage error.
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from quota.migration.identity import ROLE_ACTIVE, ROLE_STANDBY, IdentityStore, db_has_data
from quota.migration.preflight import run_preflight


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m quota.migration")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("preflight")
    p.add_argument("--iface", default="")
    p.add_argument("--gateway-ip", default="")
    p.add_argument("--state-dir", required=True)
    p.add_argument("--db", default="")
    p.add_argument("--seconds", type=float, default=6.0)
    args = ap.parse_args(argv)
    store = IdentityStore(args.state_dir, args.db or None)
    if store.path.exists():
        ident = store.load()
        print(f"identity exists: role {ident.role} - preflight skipped")
        return 0 if ident.role == ROLE_ACTIVE else 3
    if db_has_data(store.db_path):
        store.load(default_role=ROLE_ACTIVE)
        print("existing install (database has data): stays active")
        return 0
    store.load(default_role=ROLE_STANDBY)        # placeholder while probing
    res = asyncio.run(run_preflight(store, lan_iface=args.iface, gateway_ip=args.gateway_ip,
                                    seconds=args.seconds))
    if res.conflict:
        store.set_role(ROLE_STANDBY)
        print("ANOTHER SERVER IS ALREADY RUNNING ON THIS NETWORK:")
        for line in res.lines():
            print("  - " + line)
        print("This box was installed in STANDBY: DHCP stays off and it does not take the "
              "gateway address. Open its dashboard to move the server here.")
        return 3
    store.set_role(ROLE_ACTIVE)
    print("no other server found: this box will serve the network")
    return 0


if __name__ == "__main__":
    sys.exit(main())
