"""Per-box identity (instance id, install date, Ed25519 key) and the role.

Stored next to the database (``<db dir>/identity.json`` + ``identity_key.pem``,
both 0600). The identity is per MACHINE: a migration never copies it. The role
and the epoch decide which box may serve the network:

* ``active``  — serves DHCP, owns the client gateway IP, NAT, PPPoE.
* ``standby`` — installed but passive: nothing is applied on the LAN.

Every take-over gives the new active box ``epoch + 1``.
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import logging
import os
import sqlite3
import tempfile
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)

log = logging.getLogger("quota.migration")

ROLE_ACTIVE = "active"
ROLE_STANDBY = "standby"
ROLES = (ROLE_ACTIVE, ROLE_STANDBY)

#: a fresh box's clock may be wrong; dates before this are shown as unknown.
_SANE_YEAR = 2024


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def key_fingerprint(public_raw: bytes) -> str:
    """Short, human-comparable fingerprint of an Ed25519 public key."""
    digest = hashlib.sha256(public_raw).digest()
    b32 = base64.b32encode(digest).decode().rstrip("=")[:16]
    return "-".join(b32[i:i + 4] for i in range(0, 16, 4))


def public_raw(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw,
                                         serialization.PublicFormat.Raw)


def load_public(raw: bytes) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(raw)


@dataclass
class Identity:
    instance_id: str
    installed_at: str
    role: str = ROLE_ACTIVE
    epoch: int = 1
    network_id: str = ""
    #: set while a take-over is half done (survives the self-restart).
    takeover: dict = field(default_factory=dict)
    #: where the network went / came from (shown on the dashboard).
    last_handover: dict = field(default_factory=dict)
    #: A box that has never served this network. Set when the identity is
    #: created on a box with no data, cleared only by a completed take-over or
    #: by the admin claiming the box (finishing setup / building their own
    #: users). While it is set the box must not present itself as serving:
    #: a DHCP lease from the old box creates a device row within seconds, so
    #: "has no devices" cannot stand in for this.
    fresh: bool = False
    #: what the person said this box is for, on the first-run screen:
    #: "serve" (this box serves the network) or "takeover" (another box serves
    #: it and this one will take over). Empty means nobody has answered yet -
    #: and an unanswered box touches nothing on the network.
    role_choice: str = ""

    def public(self) -> dict:
        d = asdict(self)
        d.pop("takeover", None)
        return d


def _atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _backfill_installed_at(db_path: Path) -> str:
    """Oldest trace of an install that predates the identity file."""
    candidates: list[str] = []
    try:
        st = db_path.stat()
        ts = getattr(st, "st_birthtime", None) or st.st_mtime
        candidates.append(_dt.datetime.fromtimestamp(
            ts, _dt.timezone.utc).replace(microsecond=0).isoformat())
    except OSError:
        pass
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2)
        try:
            for sql in ("SELECT MIN(ts) FROM events", "SELECT MIN(date) FROM usage_daily"):
                try:
                    row = con.execute(sql).fetchone()
                except sqlite3.Error:
                    continue
                if row and row[0]:
                    v = row[0]
                    if isinstance(v, (int, float)):
                        v = _dt.datetime.fromtimestamp(v, _dt.timezone.utc).isoformat()
                    candidates.append(str(v))
        finally:
            con.close()
    except sqlite3.Error:
        pass
    sane = [c for c in candidates if c[:4].isdigit() and int(c[:4]) >= _SANE_YEAR]
    return min(sane) if sane else _now()


def db_has_data(db_path: Path) -> bool:
    """True when the DB already holds a real install (people or leases)."""
    if not db_path.exists():
        return False
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2)
        try:
            for sql in ("SELECT COUNT(*) FROM devices WHERE mac <> '00:00:00:00:00:00'",
                        "SELECT COUNT(*) FROM usage_daily"):
                try:
                    if (con.execute(sql).fetchone() or [0])[0]:
                        return True
                except sqlite3.Error:
                    continue
        finally:
            con.close()
    except sqlite3.Error:
        return False
    return False


class IdentityStore:
    """Loads/saves the identity file and the private key."""

    def __init__(self, state_dir: str | Path, db_path: str | Path | None = None):
        self.dir = Path(state_dir)
        self.path = self.dir / "identity.json"
        self.key_path = self.dir / "identity_key.pem"
        self.db_path = Path(db_path) if db_path else self.dir / "quota.db"
        self._key: Ed25519PrivateKey | None = None
        self.identity: Identity | None = None
        self.created_now = False

    # -- key -----------------------------------------------------------------
    def key(self) -> Ed25519PrivateKey:
        if self._key is None:
            if self.key_path.exists():
                k = serialization.load_pem_private_key(self.key_path.read_bytes(), None)
                assert isinstance(k, Ed25519PrivateKey)
                self._key = k
            else:
                self._key = Ed25519PrivateKey.generate()
                _atomic_write(self.key_path, self._key.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption()))
        return self._key

    def fingerprint(self) -> str:
        return key_fingerprint(public_raw(self.key()))

    # -- identity -------------------------------------------------------------
    def load(self, *, default_role: str = ROLE_ACTIVE) -> Identity:
        """Load, or create on first start (``created_now`` tells which)."""
        if self.path.exists():
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            ident = Identity(
                instance_id=str(raw["instance_id"]),
                installed_at=str(raw["installed_at"]),
                role=raw.get("role") if raw.get("role") in ROLES else ROLE_STANDBY,
                epoch=int(raw.get("epoch", 1) or 1),
                network_id=str(raw.get("network_id") or ""),
                takeover=dict(raw.get("takeover") or {}),
                last_handover=dict(raw.get("last_handover") or {}),
                fresh=bool(raw.get("fresh", False)),
                role_choice=str(raw.get("role_choice") or
                                ("" if raw.get("fresh", False) else "serve")),
            )
            self.created_now = False
        else:
            existing = db_has_data(self.db_path)
            ident = Identity(
                instance_id=str(uuid.uuid4()),
                installed_at=_backfill_installed_at(self.db_path) if existing else _now(),
                # an upgrade of a running install stays active; only a FRESH
                # install defaults to what the caller decided (probe result)
                role=ROLE_ACTIVE if existing else default_role,
                network_id=str(uuid.uuid4()),
                fresh=not existing,
            )
            self.created_now = True
            self.identity = ident
            self.save()
        self.key()
        self.identity = ident
        return ident

    def save(self) -> None:
        assert self.identity is not None
        _atomic_write(self.path, json.dumps(asdict(self.identity), indent=2,
                                            sort_keys=True).encode())

    def mark_serving(self, why: str = "") -> None:
        """This box now owns the network: it is no longer a fresh install."""
        assert self.identity is not None
        if self.identity.fresh:
            self.identity.fresh = False
            self.save()
            log.info("migration: this box claims the network%s",
                     f" ({why})" if why else "")

    def set_role(self, role: str, *, epoch: int | None = None) -> None:
        assert self.identity is not None and role in ROLES
        self.identity.role = role
        if epoch is not None:
            self.identity.epoch = int(epoch)
        self.save()
        log.info("migration: role is now %s (epoch %d)", role, self.identity.epoch)


def installed_at_display(value: str) -> str:
    """'' when the stored date is not believable (box clock was wrong)."""
    try:
        year = int(value[:4])
    except (TypeError, ValueError):
        return ""
    now_year = _dt.datetime.now(_dt.timezone.utc).year
    return value if _SANE_YEAR <= year <= now_year + 1 else ""
