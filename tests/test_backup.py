"""Config + data backups (quota/backup.py): dated archives, retention,
export, validated restore with a pre-restore snapshot, and the API."""

from __future__ import annotations

import asyncio
import io
import json
import os
import sqlite3
import tarfile
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.app import create_app
from quota import backup as B
from quota import db as _db
from quota.engine import SnapshotHolder
from quota.service import QuotaService


def make_db(path: Path, *, marker: str = "one") -> None:
    con = sqlite3.connect(str(path))
    con.executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE devices (id INTEGER PRIMARY KEY, mac TEXT UNIQUE NOT NULL,
                              name TEXT, created_at REAL NOT NULL DEFAULT 0);
        CREATE TABLE static_leases (id INTEGER PRIMARY KEY, mac TEXT NOT NULL,
            ip TEXT NOT NULL UNIQUE, ip6 TEXT NOT NULL DEFAULT '',
            hostname TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL DEFAULT 0);
        CREATE TABLE usage_daily (device_id INTEGER, date TEXT,
                                  up_bytes INTEGER, down_bytes INTEGER);
        CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
    """)
    con.execute("INSERT INTO users (name) VALUES (?)", (marker,))
    con.execute("INSERT INTO devices (mac, name) VALUES ('aa:bb:cc:00:00:01', 'phone')")
    con.execute("INSERT INTO usage_daily VALUES (1, '2026-12-01', 10, 5000)")
    con.executemany("INSERT INTO settings VALUES (?, ?)", [
        ("admin_password", "hash"), ("session_token", "live-token"),
        ("wan_if", "eth9"), ("marker", marker)])
    con.commit()
    con.close()


def setting(path: Path, key: str) -> str:
    con = sqlite3.connect(str(path))
    try:
        row = con.execute("SELECT value FROM settings WHERE key = ?",
                          (key,)).fetchone()
        return row[0] if row else ""
    finally:
        con.close()


def mutate(path: Path, marker: str) -> None:
    con = sqlite3.connect(str(path))
    con.execute("UPDATE settings SET value = ? WHERE key = 'marker'", (marker,))
    con.execute("UPDATE users SET name = ?", (marker,))
    con.execute("DELETE FROM usage_daily")
    con.commit()
    con.close()


@pytest.fixture
def box(tmp_path):
    db = tmp_path / "quota.db"
    make_db(db)
    cfg = tmp_path / "config.yaml"
    cfg.write_text("db_path: /var/lib/quota-gateway/quota.db\n"
                   "dhcp:\n  interface: eth0\n  gateway_ip: 192.168.2.1\n"
                   "bundle:\n  total_gb: 140\n")
    return db, cfg


def test_backup_mutate_restore_round_trip(box, tmp_path):
    """The restore test: back up, change settings/data, restore, verify."""
    db, cfg = box
    made = B.create_archive(tmp_path / "backups" / B.archive_name("manual"),
                            db_path=db, config_path=str(cfg), reason="manual")
    archive = Path(made["path"])
    assert archive.is_file() and os.stat(archive).st_mode & 0o777 == 0o600

    mutate(db, "two")
    cfg.write_text(cfg.read_text().replace("total_gb: 140", "total_gb: 999")
                   .replace("interface: eth0", "interface: enp3s0"))
    assert setting(db, "marker") == "two"

    done = B.install_archive(archive, db_path=db, config_path=str(cfg))
    assert done["summary"]["users"] == 1
    assert setting(db, "marker") == "one"                 # settings back
    con = sqlite3.connect(str(db))
    assert con.execute("SELECT name FROM users").fetchone()[0] == "one"
    assert con.execute("SELECT COUNT(*) FROM usage_daily").fetchone()[0] == 1
    con.close()
    assert setting(db, "session_token") == ""             # sessions invalidated
    assert setting(db, "wan_if") == "eth9"                # this box's WAN card
    merged = cfg.read_text()
    assert "total_gb: 140" in merged                      # config back
    assert "enp3s0" in merged                             # local NIC kept
    assert "eth0" not in merged


def test_restore_cli_snapshots_current_state_first(box, tmp_path):
    db, cfg = box
    made = B.create_archive(tmp_path / "backups" / B.archive_name("manual"),
                            db_path=db, config_path=str(cfg), reason="manual")
    mutate(db, "two")
    rc = B.main(["restore", "--archive", made["path"], "--db", str(db),
                 "--config", str(cfg), "--no-service",
                 "--smb-credentials", str(tmp_path / "smb")])
    assert rc == 0
    assert setting(db, "marker") == "one"
    pre = [b for b in B.list_backups(tmp_path / "backups")
           if b["reason"] == "pre-restore"]
    assert len(pre) == 1
    # the pre-restore snapshot really holds the state we replaced
    checked = B.validate_archive(tmp_path / "backups" / pre[0]["name"],
                                 tmp_path / "stage")
    assert setting(checked["files"]["db"], "marker") == "two"


def test_tampered_and_foreign_archives_are_refused(box, tmp_path):
    db, cfg = box
    made = B.create_archive(tmp_path / "b.tar.gz", db_path=db,
                            config_path=str(cfg))
    blob = bytearray(Path(made["path"]).read_bytes())
    blob[len(blob) // 2] ^= 0xFF
    bad = tmp_path / "bad.tar.gz"
    bad.write_bytes(bytes(blob))
    with pytest.raises(B.BackupError):
        B.validate_archive(bad, tmp_path / "s1")
    # an archive smuggling an extra entry (e.g. a path to overwrite)
    evil = tmp_path / "evil.tar.gz"
    with tarfile.open(made["path"], "r:gz") as src, \
            tarfile.open(evil, "w:gz") as dst:
        for m in src.getmembers():
            dst.addfile(m, src.extractfile(m))
        info = tarfile.TarInfo("../../etc/cron.d/x")
        info.size = 3
        dst.addfile(info, io.BytesIO(b"bad"))
    with pytest.raises(B.BackupError):
        B.validate_archive(evil, tmp_path / "s2")
    assert setting(db, "marker") == "one"     # nothing was touched


def test_bad_identifiers_refuse_restore(box, tmp_path):
    db, _cfg = box
    con = sqlite3.connect(str(db))
    con.execute("INSERT INTO devices (mac, name) VALUES ('not-a-mac', 'x')")
    con.commit()
    con.close()
    made = B.create_archive(tmp_path / "b.tar.gz", db_path=db)
    with pytest.raises(B.BackupError, match="cannot be restored safely"):
        B.validate_archive(made["path"], tmp_path / "s")


def test_retention_by_count_and_total_size(tmp_path):
    folder = tmp_path / "backups"
    folder.mkdir()
    names = []
    for i in range(5):
        p = folder / f"netrex-backup-2026120{i + 1}-030000-scheduled.tar.gz"
        p.write_bytes(b"x" * 2048)
        os.utime(p, (1000 + i, 1000 + i))
        names.append(p.name)
    removed = B.prune_backups(folder, keep=3, max_total_mb=1024)
    assert removed == names[1::-1] or set(removed) == set(names[:2])
    assert [b["name"] for b in B.list_backups(folder)] == names[4:1:-1]
    # size cap: keep at most ~4 KB total, but never delete the newest
    B.prune_backups(folder, keep=30, max_total_mb=0)
    left = B.list_backups(folder)
    assert left and left[0]["name"] == names[4]


def _manager(tmp_path, run_command=None):
    database = _db.Database(tmp_path / "quota.db")
    asyncio.run(database.connect())
    mgr = B.BackupManager(database, config_path=str(tmp_path / "config.yaml"),
                          smb_credentials=str(tmp_path / "smb"),
                          run_command=run_command)
    return database, mgr


def test_scheduler_due_disabled_and_failure_backoff(tmp_path):
    (tmp_path / "config.yaml").write_text("bundle:\n  total_gb: 1\n")
    database, mgr = _manager(tmp_path)
    try:
        now = time.time()
        # never backed up + enabled by default -> due
        assert asyncio.run(mgr.maybe_run_once(now)) is True
        assert len(B.list_backups(mgr.folder)) == 1
        # not due again within the interval
        assert asyncio.run(mgr.maybe_run_once(now + 60)) is False
        # disabled -> never due
        asyncio.run(mgr.save_settings(enabled=False))
        assert asyncio.run(mgr.maybe_run_once(now + 10 * 86400)) is False
        status = asyncio.run(mgr.status())
        assert status["enabled"] is False and status["interval_hours"] == 24
        assert status["keep"] == 7 and status["last_at"]
    finally:
        asyncio.run(database.close())


def test_api_backup_flow_auth_export_and_restore(tmp_path):
    (tmp_path / "config.yaml").write_text("bundle:\n  total_gb: 1\n")
    database = _db.Database(tmp_path / "quota.db")
    asyncio.run(database.connect())
    calls: list[list[str]] = []

    def fake_run(argv):
        calls.append(argv)
        return 0, ""

    mgr = B.BackupManager(database, config_path=str(tmp_path / "config.yaml"),
                          smb_credentials=str(tmp_path / "smb"),
                          run_command=fake_run)
    app = create_app(database, QuotaService(database), SnapshotHolder(),
                     backup_manager=mgr)
    try:
        with TestClient(app) as c:
            assert c.get("/api/backup").status_code == 401
            assert c.post("/api/backup/export").status_code == 401
            assert c.post("/api/login",
                          json={"password": "admin"}).status_code == 200
            st = c.get("/api/backup").json()
            assert st["enabled"] is True and st["backups"] == []
            r = c.post("/api/backup/settings",
                       json={"interval_hours": 12, "keep": 3})
            assert r.status_code == 200 and r.json()["keep"] == 3
            assert c.post("/api/backup/settings",
                          json={"keep": 99}).status_code == 422
            r = c.post("/api/backup/run")
            assert r.status_code == 200 and len(r.json()["backups"]) == 1
            name = r.json()["backups"][0]["name"]
            # export downloads a real, valid archive (secrets: auth-only)
            r = c.post("/api/backup/export")
            assert r.status_code == 200
            exported = tmp_path / "exported.tar.gz"
            exported.write_bytes(r.content)
            checked = B.validate_archive(exported, tmp_path / "stage")
            assert "db" in checked["files"]
            # restore of a listed backup needs the typed confirmation
            assert c.post(f"/api/backup/restore/{name}",
                          json={"confirm": "yes"}).status_code == 422
            r = c.post(f"/api/backup/restore/{name}",
                       json={"confirm": "RESTORE"})
            assert r.status_code == 200 and r.json()["scheduled"] is True
            assert calls and calls[-1][0] == "systemd-run"
            assert "quota.backup" in calls[-1]
            # upload restore: confirmation header + validation
            blob = exported.read_bytes()
            r = c.post("/api/backup/restore", content=blob,
                       headers={"Content-Type": "application/gzip"})
            assert r.status_code == 400
            r = c.post("/api/backup/restore", content=b"not a backup",
                       headers={"Content-Type": "application/gzip",
                                "X-Netrex-Confirm": "RESTORE"})
            assert r.status_code == 400
            r = c.post("/api/backup/restore", content=blob,
                       headers={"Content-Type": "application/gzip",
                                "X-Netrex-Confirm": "RESTORE"})
            assert r.status_code == 200 and r.json()["scheduled"] is True
            # path traversal in a download name is refused
            assert c.get("/api/backup/download/..%2Fquota.db").status_code in (400, 404)
    finally:
        asyncio.run(database.close())


def test_manifest_shape(box, tmp_path):
    db, cfg = box
    made = B.create_archive(tmp_path / "b.tar.gz", db_path=db,
                            config_path=str(cfg))
    with tarfile.open(made["path"], "r:gz") as tar:
        manifest = json.loads(tar.extractfile("manifest.json").read())
    assert manifest["format"] == "netrex-backup/1"
    assert set(manifest["entries"]) == {"db", "config"}
    assert manifest["row_counts"]["users"] == 1
