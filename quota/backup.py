"""Scheduled config + data backups, export and restore (System > Backup).

Before this, the only copies of the box's state were the update guard's
single-generation rollback snapshot (``scripts/update_guard.sh`` pending /
last-good — untouched by this module, its semantics are sacred) and the
factory-reset database copy. There was no dated history, no way to download
a copy, and no way to put one back.

What a backup archive holds (``netrex-backup/1``, a ``.tar.gz`` with a
sha256 manifest, reusing the migration bundle's consistent sqlite snapshot
and config merge — see ``quota/migration/bundle.py``):

- ``db`` — consistent copy of the database (people, devices, usage, every
  dashboard setting). Only ``session_token`` is stripped, so a leaked
  archive cannot hijack a live dashboard session; everything else, the
  admin password hash and the PPPoE login included, is in there.
- ``config`` — ``config.yaml`` as-is (it can hold secrets too).
- ``leases``, ``tls_cert``, ``tls_key``, ``smb_credentials`` when those
  files exist — the same extra state a server take-over carries.

Archives therefore CONTAIN SECRETS: every endpoint is admin-authenticated,
files are written 0600 in a 0700 folder, and the UI says so plainly.

Restore safety, in order: the archive is fully validated first (manifest
hashes, ``PRAGMA integrity_check``, row counts, MAC/IP identifiers that
reach the kernel, config parses) — a bad archive changes nothing. The
admin must type RESTORE to confirm. The actual swap runs OUTSIDE the app
(``python -m quota.backup restore``, started via ``systemd-run`` like the
factory reset): stop the service, snapshot the CURRENT state as a dated
``pre-restore`` archive, install atomically (temp file + ``os.replace``
per file, rolled back on any error), start the service again. Entry
targets are never taken from the archive — only fixed entry names are
accepted and each lands at the path this box's own config names, with
``merge_config`` keeping this box's paths / NIC names / web address and
the current ``wan_if`` preserved, so restoring another box's backup
cannot rewire this one.

Scheduling runs on its own asyncio loop (never on the 15 s maintenance
tick) and the archive build runs in a thread, so a backup cannot stall
accounting. Defaults: ON, daily, keep 7, folder capped at 1 GB total
(the newest archive is always kept, even over the cap).
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as _dt
import hashlib
import io
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

import yaml

from quota.migration import bundle as _bundle
from quota.service_name import service_name
from quota.version import __version__

log = logging.getLogger("quota.backup")

BACKUP_FORMAT = "netrex-backup/1"
#: fixed entry names -> the only things an archive may contain
ENTRIES = ("db", "config", "leases", "tls_cert", "tls_key", "smb_credentials")
_ENTRY_CAPS = {
    "db": 2 * 1024 ** 3, "config": 5 * 1024 ** 2, "leases": 50 * 1024 ** 2,
    "tls_cert": 5 * 1024 ** 2, "tls_key": 5 * 1024 ** 2,
    "smb_credentials": 5 * 1024 ** 2,
}
MAX_ARCHIVE = 1024 ** 3           # 1 GB compressed, streamed to disk on upload
MAX_UNCOMPRESSED = 2 * 1024 ** 3
REASONS = ("scheduled", "manual", "export", "pre-restore")
_NAME_RE = re.compile(
    r"^netrex-backup-\d{8}-\d{6}-(" + "|".join(REASONS) + r")(-\d+)?\.tar\.gz$")
SMB_CREDENTIALS = "/etc/quota-gateway/smb-credentials"
APP_ROOT = Path(__file__).resolve().parent.parent

RunCommand = Callable[[list[str]], tuple[int, str]]


class BackupError(RuntimeError):
    pass


def _default_run(argv: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=30)
    except FileNotFoundError:
        return 127, f"{argv[0]}: command not found"
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    return proc.returncode, (proc.stdout or proc.stderr or "").strip()


def backups_dir(db_path: str | Path) -> Path:
    return Path(db_path).parent / "backups"


def _ensure_dir(folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(folder, 0o700)
    except OSError:
        pass
    return folder


def archive_name(reason: str, now: _dt.datetime | None = None) -> str:
    if reason not in REASONS:
        raise BackupError(f"unknown backup reason {reason!r}")
    now = now or _dt.datetime.now()
    return f"netrex-backup-{now:%Y%m%d-%H%M%S}-{reason}.tar.gz"


def list_backups(folder: str | Path) -> list[dict[str, Any]]:
    """Dated archives in ``folder``, newest first (other files ignored)."""
    folder = Path(folder)
    out: list[dict[str, Any]] = []
    if not folder.is_dir():
        return out
    for p in folder.iterdir():
        m = _NAME_RE.match(p.name)
        if not m or not p.is_file():
            continue
        st = p.stat()
        out.append({"name": p.name, "reason": m.group(1), "size": st.st_size,
                    "created_at": _dt.datetime.fromtimestamp(
                        st.st_mtime, _dt.timezone.utc).isoformat(timespec="seconds")})
    out.sort(key=lambda b: (b["created_at"], b["name"]), reverse=True)
    return out


def prune_backups(folder: str | Path, *, keep: int, max_total_mb: int) -> list[str]:
    """Retention: at most ``keep`` archives and ``max_total_mb`` in total.

    The newest archive is always kept, even if it alone exceeds the cap —
    a cap that deletes the only copy would defeat the feature.
    """
    folder = Path(folder)
    items = list_backups(folder)
    keep = max(1, int(keep))
    cap = max(1, int(max_total_mb)) * 1024 ** 2
    removed: list[str] = []
    total = 0
    for i, item in enumerate(items):
        total += item["size"]
        if i == 0:
            continue
        if i >= keep or total > cap:
            try:
                (folder / item["name"]).unlink()
                removed.append(item["name"])
                total -= item["size"]
            except OSError as exc:
                log.warning("backup: could not prune %s: %s", item["name"], exc)
    return removed


def create_archive(dest: str | Path, *, db_path: str | Path, config_path: str = "",
                   lease_file: str = "", tls_certfile: str = "",
                   tls_keyfile: str = "", smb_credentials: str = SMB_CREDENTIALS,
                   reason: str = "manual") -> dict[str, Any]:
    """Write one dated archive to ``dest`` (0600, atomic rename into place)."""
    dest = Path(dest)
    _ensure_dir(dest.parent)
    sources = {"config": config_path, "leases": lease_file,
               "tls_cert": tls_certfile, "tls_key": tls_keyfile,
               "smb_credentials": smb_credentials}
    with tempfile.TemporaryDirectory(prefix="netrex-backup-",
                                     dir=str(dest.parent)) as tmp:
        tmpd = Path(tmp)
        counts = _bundle.snapshot_db(db_path, tmpd / "db",
                                     strip_settings=("session_token",))
        files: dict[str, Path] = {"db": tmpd / "db"}
        for name, path in sources.items():
            if path and os.path.isfile(path):
                files[name] = Path(path)
        entries: dict[str, dict[str, Any]] = {}
        for name, path in files.items():
            h = hashlib.sha256()
            size = 0
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1024 ** 2), b""):
                    h.update(chunk)
                    size += len(chunk)
            entries[name] = {"sha256": h.hexdigest(), "size": size}
        manifest = {
            "format": BACKUP_FORMAT,
            "created": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "version": __version__,
            "reason": reason,
            "row_counts": counts,
            "entries": entries,
        }
        tmp_out = tmpd / "archive.tar.gz"
        with tarfile.open(tmp_out, "w:gz") as tar:
            def add(name: str, data: bytes) -> None:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mtime = int(time.time())
                info.mode = 0o600
                tar.addfile(info, io.BytesIO(data))
            add("manifest.json", json.dumps(manifest, indent=2).encode())
            for name, path in files.items():
                info = tarfile.TarInfo(f"entries/{name}")
                info.size = entries[name]["size"]
                info.mtime = int(time.time())
                info.mode = 0o600
                with open(path, "rb") as fh:
                    tar.addfile(info, fh)
        os.chmod(tmp_out, 0o600)
        # Claim the final name without clobbering a same-second archive.
        final = dest
        n = 2
        while True:
            try:
                os.link(tmp_out, final)
                break
            except FileExistsError:
                final = dest.with_name(
                    dest.name.removesuffix(".tar.gz") + f"-{n}.tar.gz")
                n += 1
        return {"name": final.name, "path": str(final),
                "size": final.stat().st_size, "reason": reason,
                "created_at": manifest["created"], "row_counts": counts}


def validate_archive(archive: str | Path, staging: str | Path) -> dict[str, Any]:
    """Verify an archive and extract it into ``staging`` (0700, files 0600).

    Raises :class:`BackupError` on anything unexpected — unknown or
    duplicate entries, links, hash/size mismatch, a database that fails
    its integrity check, row counts that differ from the manifest,
    identifiers that must never reach the kernel, or unparsable config.
    Nothing outside ``staging`` is touched.
    """
    archive = Path(archive)
    if not archive.is_file():
        raise BackupError("backup file not found")
    if archive.stat().st_size > MAX_ARCHIVE:
        raise BackupError("backup file is too large")
    staging = _ensure_dir(Path(staging))
    extracted: dict[str, Path] = {}
    try:
        with tarfile.open(archive, "r:gz") as tar:
            members = tar.getmembers()
            names = [m.name for m in members]
            if len(names) != len(set(names)):
                raise BackupError("backup contains duplicate entries")
            allowed = {"manifest.json"} | {f"entries/{e}" for e in ENTRIES}
            for m in members:
                if not m.isfile() or m.name not in allowed:
                    raise BackupError(f"unexpected entry in backup: {m.name!r}")
            if "manifest.json" not in names or "entries/db" not in names:
                raise BackupError("backup is missing its manifest or database")
            raw = tar.extractfile("manifest.json")
            if raw is None or tar.getmember("manifest.json").size > 1024 ** 2:
                raise BackupError("backup manifest is unreadable")
            manifest = json.loads(raw.read())
            if not isinstance(manifest, dict) or manifest.get("format") != BACKUP_FORMAT:
                raise BackupError("this file is not a Netrex backup")
            entries = manifest.get("entries")
            if not isinstance(entries, dict) or "db" not in entries \
                    or not set(entries) <= set(ENTRIES):
                raise BackupError("backup manifest lists unknown entries")
            total = 0
            for name, meta in entries.items():
                member_name = f"entries/{name}"
                if member_name not in names or not isinstance(meta, dict):
                    raise BackupError(f"backup entry {name} is missing")
                size = meta.get("size")
                if not isinstance(size, int) or size < 0 \
                        or size > _ENTRY_CAPS[name]:
                    raise BackupError(f"backup entry {name} has a bad size")
                total += size
                if total > MAX_UNCOMPRESSED:
                    raise BackupError("backup expands to too much data")
                src = tar.extractfile(member_name)
                if src is None:
                    raise BackupError(f"backup entry {name} is unreadable")
                out = staging / name
                h = hashlib.sha256()
                written = 0
                with open(out, "wb") as fh:
                    while True:
                        chunk = src.read(1024 ** 2)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > size:
                            raise BackupError(
                                f"backup entry {name} is larger than declared")
                        h.update(chunk)
                        fh.write(chunk)
                os.chmod(out, 0o600)
                if written != size or h.hexdigest() != meta.get("sha256"):
                    raise BackupError(f"backup entry {name} failed its hash check")
                extracted[name] = out
    except BackupError:
        raise
    except (tarfile.TarError, OSError, ValueError, KeyError) as exc:
        raise BackupError(f"unreadable backup: {exc}") from exc
    con = sqlite3.connect(f"file:{extracted['db']}?mode=ro", uri=True)
    try:
        ok = con.execute("PRAGMA integrity_check").fetchone()[0]
        counts = _bundle._row_counts(con)
    except sqlite3.Error as exc:
        raise BackupError(f"backup database is unreadable: {exc}") from exc
    finally:
        con.close()
    if ok != "ok":
        raise BackupError(f"backup database failed its integrity check: {ok}")
    if counts != manifest.get("row_counts"):
        raise BackupError("backup row counts differ from its manifest")
    problems = _bundle._validate_rows(extracted["db"])
    if problems:
        raise BackupError("backup contains identifiers that cannot be "
                          "restored safely: " + "; ".join(problems[:5]))
    if "config" in extracted:
        try:
            parsed = yaml.safe_load(extracted["config"].read_text(encoding="utf-8"))
        except (yaml.YAMLError, UnicodeDecodeError) as exc:
            raise BackupError(f"backup config does not parse: {exc}") from exc
        if parsed is not None and not isinstance(parsed, dict):
            raise BackupError("backup config is not a mapping")
    rc = manifest.get("row_counts", {})
    summary = {"created": manifest.get("created", ""),
               "version": manifest.get("version", ""),
               "reason": manifest.get("reason", ""),
               "users": rc.get("users", 0), "devices": rc.get("devices", 0),
               "entries": sorted(extracted)}
    return {"manifest": manifest, "files": extracted, "summary": summary}


def _atomic_replace(src: Path, dest: Path, mode: int = 0o600) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        mode = dest.stat().st_mode & 0o777   # e.g. dnsmasq must keep writing leases
    fd, tmp = tempfile.mkstemp(prefix=f".{dest.name}.", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "wb") as out, open(src, "rb") as fh:
            shutil.copyfileobj(fh, out, 1024 ** 2)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, dest)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_setting(db_path: Path, key: str) -> str:
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
        try:
            row = con.execute("SELECT value FROM settings WHERE key = ?",
                              (key,)).fetchone()
            return str(row[0]) if row else ""
        finally:
            con.close()
    except sqlite3.Error:
        return ""


def install_archive(archive: str | Path, *, db_path: str | Path,
                    config_path: str = "", lease_file: str = "",
                    tls_certfile: str = "", tls_keyfile: str = "",
                    smb_credentials: str = SMB_CREDENTIALS) -> dict[str, Any]:
    """Install a validated archive over this box's state, atomically-ish.

    Every file lands via temp-file + ``os.replace``; on any error the
    previous files are put back. Callers must ensure the app is stopped
    (the restore CLI does) — swapping the database under a running app
    would lose writes. Targets come only from this box's own config.
    """
    db_path = Path(db_path)
    folder = _ensure_dir(backups_dir(db_path))
    with tempfile.TemporaryDirectory(prefix=".restore-stage-",
                                     dir=str(folder)) as tmp:
        staged = validate_archive(archive, Path(tmp) / "entries")
        files: dict[str, Path] = staged["files"]
        # This box keeps its WAN card; every session is invalidated.
        wan_if = _read_setting(db_path, "wan_if") if db_path.exists() else ""
        con = sqlite3.connect(str(files["db"]))
        try:
            con.execute("DELETE FROM settings WHERE key = 'session_token'")
            if wan_if:
                con.execute("INSERT OR REPLACE INTO settings (key, value) "
                            "VALUES ('wan_if', ?)", (wan_if,))
            else:
                con.execute("DELETE FROM settings WHERE key = 'wan_if'")
            con.commit()
        finally:
            con.close()
        plan: list[tuple[Path, Path]] = [(files["db"], db_path)]
        skipped: list[str] = []
        if "config" in files and config_path:
            local = Path(config_path).read_text(encoding="utf-8") \
                if os.path.isfile(config_path) else ""
            merged = _bundle.merge_config(
                files["config"].read_text(encoding="utf-8"), local)
            if not (tls_certfile and tls_keyfile):
                # The certificate files cannot land anywhere this box has
                # configured, so the restored config must not point at the
                # other box's paths (HTTPS would fail to start).
                data = yaml.safe_load(merged) or {}
                web = data.get("web")
                if isinstance(web, dict) and (web.get("tls_certfile")
                                              or web.get("tls_keyfile")):
                    web["tls_certfile"] = ""
                    web["tls_keyfile"] = ""
                    merged = yaml.safe_dump(data, sort_keys=False)
                    skipped.append("tls")
            merged_path = Path(tmp) / "config.merged"
            merged_path.write_text(merged, encoding="utf-8")
            plan.append((merged_path, Path(config_path)))
        elif "config" in files:
            skipped.append("config")
        for name, target in (("leases", lease_file), ("tls_cert", tls_certfile),
                             ("tls_key", tls_keyfile),
                             ("smb_credentials", smb_credentials)):
            if name in files:
                if target:
                    plan.append((files[name], Path(target)))
                elif name not in ("tls_cert", "tls_key") or "tls" not in skipped:
                    skipped.append(name)
        # Rollback copies of everything we are about to replace.
        rollback: list[tuple[Path, Path | None]] = []
        rb_dir = Path(tmp) / "rollback"
        rb_dir.mkdir()
        for i, (_src, dest) in enumerate(plan):
            if dest.exists():
                copy = rb_dir / str(i)
                shutil.copy2(dest, copy)
                rollback.append((dest, copy))
            else:
                rollback.append((dest, None))
        done: list[str] = []
        try:
            for src, dest in plan:
                if dest == db_path:
                    for suffix in ("-wal", "-shm"):
                        try:
                            os.unlink(str(db_path) + suffix)
                        except FileNotFoundError:
                            pass
                _atomic_replace(src, dest)
                done.append(str(dest))
        except BaseException:
            for dest, copy in reversed(rollback):
                try:
                    if copy is not None:
                        _atomic_replace(copy, dest)
                    elif dest.exists():
                        dest.unlink()
                except OSError:
                    log.exception("backup restore: rollback of %s failed", dest)
            raise
        return {"installed": done, "skipped": skipped,
                "summary": staged["summary"]}


class BackupManager:
    """Dashboard-facing state + scheduler. File work runs in threads."""

    def __init__(self, database: Any, *, config_path: str = "",
                 lease_file: str = "", tls_certfile: str = "",
                 tls_keyfile: str = "", smb_credentials: str = SMB_CREDENTIALS,
                 defaults: Any = None,
                 run_command: RunCommand | None = None) -> None:
        self.database = database
        self.db_path = str(database.path)
        self.config_path = config_path
        self.lease_file = lease_file
        self.tls_certfile = tls_certfile
        self.tls_keyfile = tls_keyfile
        self.smb_credentials = smb_credentials
        self.folder = backups_dir(self.db_path)
        self._defaults = defaults
        self._run = run_command or _default_run
        self._lock = asyncio.Lock()
        self._last_attempt = 0.0

    # -- settings (DB wins over config defaults once saved) ------------------
    async def settings(self) -> dict[str, Any]:
        d = self._defaults
        async def pick(key: str, default: Any) -> str:
            raw = await self.database.get_setting(key, "")
            return raw if raw != "" else str(default)
        enabled = await pick("backup_enabled",
                             "1" if getattr(d, "enabled", True) else "0")
        interval = await pick("backup_interval_hours",
                              getattr(d, "interval_hours", 24))
        keep = await pick("backup_keep", getattr(d, "keep", 7))
        last_at = await self.database.get_setting("backup_last_at", "")
        last_error = await self.database.get_setting("backup_last_error", "")
        def _int(raw: str, fallback: int, lo: int, hi: int) -> int:
            try:
                return min(hi, max(lo, int(float(raw))))
            except (TypeError, ValueError):
                return fallback
        return {
            "enabled": enabled not in ("0", "false", "False", ""),
            "interval_hours": _int(interval, 24, 1, 720),
            "keep": _int(keep, 7, 1, 30),
            "max_total_mb": _int(str(getattr(d, "max_total_mb", 1024)),
                                 1024, 16, 102400),
            "last_at": float(last_at) if last_at.replace(".", "", 1).isdigit()
                       else None,
            "last_error": last_error,
        }

    async def save_settings(self, *, enabled: bool | None = None,
                            interval_hours: int | None = None,
                            keep: int | None = None) -> dict[str, Any]:
        if enabled is not None:
            await self.database.set_setting("backup_enabled",
                                            "1" if enabled else "0")
        if interval_hours is not None:
            await self.database.set_setting("backup_interval_hours",
                                            str(interval_hours))
        if keep is not None:
            await self.database.set_setting("backup_keep", str(keep))
        cfg = await self.settings()
        await asyncio.to_thread(prune_backups, self.folder, keep=cfg["keep"],
                                max_total_mb=cfg["max_total_mb"])
        return await self.status()

    async def status(self) -> dict[str, Any]:
        cfg = await self.settings()
        items = await asyncio.to_thread(list_backups, self.folder)
        next_at = None
        if cfg["enabled"] and cfg["last_at"]:
            next_at = cfg["last_at"] + cfg["interval_hours"] * 3600
        return {**cfg, "next_at": next_at, "backups": items,
                "total_size": sum(i["size"] for i in items)}

    # -- creating -------------------------------------------------------------
    def _create_sync(self, reason: str, cfg: dict[str, Any]) -> dict[str, Any]:
        _ensure_dir(self.folder)
        db_size = os.path.getsize(self.db_path) \
            if os.path.isfile(self.db_path) else 0
        free = shutil.disk_usage(self.folder).free
        # the consistent DB copy and the archive exist side by side briefly
        if free < 2 * db_size + 32 * 1024 ** 2:
            raise BackupError(
                "not enough free disk space for a backup "
                f"({free // 1024 ** 2} MB free)")
        dest = self.folder / archive_name(reason)
        made = create_archive(
            dest, db_path=self.db_path, config_path=self.config_path,
            lease_file=self.lease_file, tls_certfile=self.tls_certfile,
            tls_keyfile=self.tls_keyfile, smb_credentials=self.smb_credentials,
            reason=reason)
        prune_backups(self.folder, keep=cfg["keep"],
                      max_total_mb=cfg["max_total_mb"])
        return made

    async def create_now(self, reason: str = "manual") -> dict[str, Any]:
        async with self._lock:
            cfg = await self.settings()
            try:
                made = await asyncio.to_thread(self._create_sync, reason, cfg)
            except Exception as exc:
                await self.database.set_setting("backup_last_error", str(exc))
                raise
            await self.database.set_setting("backup_last_at", str(time.time()))
            await self.database.set_setting("backup_last_error", "")
            return made

    async def maybe_run_once(self, now: float | None = None) -> bool:
        """One scheduler check: back up when due. Never raises."""
        now = time.time() if now is None else now
        try:
            cfg = await self.settings()
            if not cfg["enabled"]:
                return False
            last = cfg["last_at"] or 0.0
            if now - last < cfg["interval_hours"] * 3600:
                return False
            if now - self._last_attempt < 3600:
                return False        # a failure retries hourly, not every minute
            self._last_attempt = now
            await self.create_now("scheduled")
            log.info("backup: scheduled archive written")
            return True
        except Exception as exc:    # noqa: BLE001 - recorded, retried later
            log.warning("backup: scheduled backup failed: %s", exc)
            return False

    async def run_forever(self, *, initial_delay: float = 120.0,
                          check_interval: float = 60.0) -> None:
        """Own loop, off the maintenance tick; first check after boot settles."""
        await asyncio.sleep(initial_delay)
        while True:
            await self.maybe_run_once()
            await asyncio.sleep(check_interval)

    # -- download / restore ----------------------------------------------------
    def resolve(self, name: str) -> Path:
        if not _NAME_RE.match(name or ""):
            raise BackupError("unknown backup")
        path = self.folder / name
        if not path.is_file():
            raise BackupError("unknown backup")
        return path

    async def schedule_restore(self, archive: str | Path) -> dict[str, Any]:
        """Validate, then hand the swap to a detached restore process.

        The current state is snapshotted by that process (after it stops
        the service) before anything is replaced.
        """
        archive = Path(archive)
        _ensure_dir(self.folder)
        with tempfile.TemporaryDirectory(prefix=".restore-check-",
                                         dir=str(self.folder)) as tmp:
            checked = await asyncio.to_thread(
                validate_archive, archive, Path(tmp) / "entries")
        pending = self.folder / (
            f"restore-pending-{_dt.datetime.now():%Y%m%d-%H%M%S}"
            f"-{os.getpid()}-{time.time_ns() % 10 ** 6:06d}.tar.gz")
        await asyncio.to_thread(shutil.copy2, archive, pending)
        os.chmod(pending, 0o600)
        argv = ["systemd-run", "--unit=netrex-backup-restore", "--collect",
                "--on-active=3", f"--working-directory={APP_ROOT}",
                sys.executable, "-m", "quota.backup", "restore",
                "--archive", str(pending), "--db", self.db_path]
        for flag, value in (("--config", self.config_path),
                            ("--lease-file", self.lease_file),
                            ("--tls-certfile", self.tls_certfile),
                            ("--tls-keyfile", self.tls_keyfile),
                            ("--smb-credentials", self.smb_credentials)):
            if value:
                argv += [flag, value]
        rc, out = await asyncio.to_thread(self._run, argv)
        if rc != 0:
            pending.unlink(missing_ok=True)
            raise BackupError(f"could not schedule the restore: {out}")
        log.warning("backup: restore scheduled from %s", archive.name)
        return {"scheduled": True, "summary": checked["summary"]}


def _restore_cli(args: argparse.Namespace) -> int:
    """Stop -> snapshot current -> install -> start. Runs detached."""
    archive = Path(args.archive)
    folder = _ensure_dir(backups_dir(args.db))
    with tempfile.TemporaryDirectory(prefix=".restore-check-",
                                     dir=str(folder)) as tmp:
        validate_archive(archive, Path(tmp) / "entries")   # before stopping
    svc = service_name()
    stopped = False
    try:
        if not args.no_service:
            rc, out = _default_run(["systemctl", "stop", svc])
            if rc != 0:
                print(f"[backup-restore] could not stop {svc}: {out}",
                      file=sys.stderr)
                return 1
            stopped = True
        pre = create_archive(
            folder / archive_name("pre-restore"), db_path=args.db,
            config_path=args.config, lease_file=args.lease_file,
            tls_certfile=args.tls_certfile, tls_keyfile=args.tls_keyfile,
            smb_credentials=args.smb_credentials, reason="pre-restore")
        print(f"[backup-restore] current state saved as {pre['name']}")
        done = install_archive(
            archive, db_path=args.db, config_path=args.config,
            lease_file=args.lease_file, tls_certfile=args.tls_certfile,
            tls_keyfile=args.tls_keyfile,
            smb_credentials=args.smb_credentials)
        print(f"[backup-restore] installed {', '.join(done['installed'])}"
              + (f"; skipped {', '.join(done['skipped'])}"
                 if done["skipped"] else ""))
        keep_raw = _read_setting(Path(args.db), "backup_keep")
        prune_backups(folder,
                      keep=int(keep_raw) if keep_raw.isdigit() else 7,
                      max_total_mb=1024)
        return 0
    except Exception as exc:    # noqa: BLE001 - service must come back anyway
        print(f"[backup-restore] FAILED, previous state kept: {exc}",
              file=sys.stderr)
        return 1
    finally:
        if archive.name.startswith("restore-pending-"):
            archive.unlink(missing_ok=True)
        if stopped:
            _default_run(["systemctl", "start", svc])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("restore", help="install a backup archive (detached)")
    r.add_argument("--archive", required=True)
    r.add_argument("--db", required=True)
    r.add_argument("--config", default="")
    r.add_argument("--lease-file", default="")
    r.add_argument("--tls-certfile", default="")
    r.add_argument("--tls-keyfile", default="")
    r.add_argument("--smb-credentials", default=SMB_CREDENTIALS)
    r.add_argument("--no-service", action="store_true",
                   help="do not stop/start the service (tests, bench)")
    args = ap.parse_args(argv)
    if args.cmd == "restore":
        return _restore_cli(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
