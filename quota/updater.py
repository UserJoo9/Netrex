"""Self-update support: check the GitHub repo for a newer release, surface the
new versions' changelog, and (optionally) install a verified release package.

The version factor is the app version in ``quota/version.py``. Every network
call is a blocking stdlib fetch that MUST be run off the event loop
(``asyncio.to_thread``) — mirroring ``quota/dns_rules.fetch_url``. Install runs
under a transient systemd unit so the package's ``prerm`` (which stops the
``quota-gateway`` service) cannot kill the install: ``systemctl stop`` kills the
service's cgroup, and a plain child ``apt-get`` would die with it mid-install.
"""

from __future__ import annotations

import asyncio
import datetime as _dt
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from quota.version import __version__

log = logging.getLogger("quota.updater")

#: GitHub repo holding the releases (owner/repo). Releases carry one asset per
#: package type (see ASSET_KINDS); the repo's ``CHANGELOG.md`` supplies the
#: per-version notes (both are the release pipeline's outputs).
DEFAULT_REPO = "UserJoo9/Netrex"

#: The project is being renamed (Netrex). The GitHub repository will move to
#: ``NEW_REPO`` and GitHub redirects the old name, but a box must not depend on
#: a redirect staying alive: it asks the new name first and falls back to the
#: legacy one, so the same build works before, during and after the rename.
NEW_REPO = "UserJoo9/Netrex"
LEGACY_REPO = "UserJoo9/QuotaManager"


def repo_candidates(configured: str) -> list[str]:
    """Release repositories to try, in order (the first that answers wins).

    A default/legacy/new name expands to ``[NEW_REPO, LEGACY_REPO]``. A custom
    value (a fork, a mirror) is used ALONE: a fork must never silently start
    pulling the upstream project's releases. The first answer wins - the
    versions of two candidates are deliberately never compared, so a stale or
    unrelated repository under the other name can never out-vote the first.
    """
    known = {NEW_REPO.lower(), LEGACY_REPO.lower()}
    name = (configured or "").strip()
    if not name or name.lower() in known:
        return [NEW_REPO, LEGACY_REPO]
    return [name]

#: package type -> deterministic asset name. The release
#: pipeline names every asset this way, so a release with an empty asset list
#: still resolves to a download URL. Assets are found by SUFFIX, never by name
#: (every updater since 0.2 does the same), which is why the files could be
#: renamed from ``quota-manager_*`` to ``netrex_*`` without breaking old boxes.
ASSET_KINDS: dict[str, tuple[str, str]] = {
    "deb": (".deb", "netrex_{v}_all.deb"),
    "rpm": (".rpm", "netrex-{v}-1.noarch.rpm"),
    "arch": (".pkg.tar.zst", "netrex-{v}-1-any.pkg.tar.zst"),
    "tarball": (".tar.gz", "netrex-{v}.tar.gz"),
}

#: written by every installer (deb postinst, rpm %post, PKGBUILD, install.sh) so
#: the updater knows which asset this box was installed from.
INSTALL_KIND_FILE = "/opt/quota-manager/.install-kind"

# Trust only the keyring shipped with the currently installed application.
# This is the BINARY keyring: gpgv cannot read the ASCII-armored
# quota-manager.gpg (apt still reads that file from the repo root).
RELEASE_KEYRING = Path(__file__).resolve().parent.parent / "release-keyring.gpg"
CHECKSUMS_NAME = "SHA256SUMS"
SIGNATURE_NAME = "SHA256SUMS.sig"


#: The update guard (scripts/update_guard.sh) saves the working version + the
#: network/config state before an update and rolls back when the gateway does
#: not come back. The INSTALLED copy is used: it is the known-good one.
INSTALLED_GUARD = "/opt/quota-manager/scripts/update_guard.sh"
GUARD_ROOT = Path("/var/lib/quota-gateway/rollback")
GUARD_RESULT = Path("/var/lib/quota-gateway/update-result.json")

#: English wording for the guard's reason codes (the dashboard translates the
#: same codes itself; this text goes into the event log).
GUARD_REASONS = {
    "service-not-running": "the Netrex service did not start",
    "dashboard-not-answering": "the dashboard did not answer",
    "dnsmasq-down": "DHCP/DNS (dnsmasq) did not start",
    "lan-down": "the LAN address was missing",
    "no-internet": "the internet did not come back",
    "manual": "a manual rollback was requested",
}


def read_guard_result(path: Path = GUARD_RESULT) -> dict[str, Any] | None:
    """The guard's verdict on the last update (``None`` when there is none or
    the file is unreadable). Values are plain strings."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not data.get("status"):
        return None
    return {k: str(v)[:300] for k, v in data.items()}


def update_pending(root: Path = GUARD_ROOT, max_age_sec: float = 45 * 60) -> bool:
    """True while the guard is still verifying an earlier update."""
    try:
        armed = Path(root) / "pending" / "armed"
        return armed.exists() and time.time() - armed.stat().st_mtime < max_age_sec
    except OSError:
        return False


def guard_snapshot(script: str = INSTALLED_GUARD, timeout: float = 240.0) -> bool:
    """Save the working version before an install (best effort, bounded).
    Returns whether a snapshot was taken; never raises."""
    if not os.path.isfile(script):
        return False
    try:
        proc = subprocess.run(["bash", script, "snapshot", "all"],
                              capture_output=True, text=True, timeout=timeout)
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


#: the transient unit the package install runs in (see _run_install_command)
INSTALL_UNIT = "quota-update-install"
#: returned by the install command when the package was started DETACHED
DETACHED = "__detached__"


class UpdateVerificationError(ValueError):
    """The release could not be authenticated."""


def detect_install_kind(marker: str = INSTALL_KIND_FILE,
                        which: Callable[[str], str | None] | None = None) -> str:
    """Which release asset fits this box: the installer's marker file first,
    then the host's package manager, else the generic tarball."""
    try:
        with open(marker, encoding="utf-8") as fh:
            kind = fh.read().strip()
        if kind in ASSET_KINDS:
            return kind
    except OSError:
        pass
    import shutil
    which = which or shutil.which
    if which("apt-get"):
        return "deb"
    if which("dnf") or which("yum"):
        return "rpm"
    if which("pacman"):
        return "arch"
    return "tarball"

#: release lookup (the GitHub API's ``/releases/latest`` endpoint)
def _releases_api(repo: str) -> str:
    return f"https://api.github.com/repos/{repo}/releases/latest"


def _raw_changelog(repo: str) -> str:
    return f"https://raw.githubusercontent.com/{repo}/main/CHANGELOG.md"


def parse_version(v: str) -> tuple[int, ...]:
    """Numeric-dotted version -> comparable tuple (``"0.2.0"`` -> ``(0,2,0)``).

    Non-numeric suffixes (``-rc1`` etc.) just extend the tuple; a version that
    carries no digits at all parses to ``()`` (never a valid release version).
    """
    return tuple(int(x) for x in re.findall(r"\d+", str(v)))


def _gt(a: str, b: str) -> bool:
    return parse_version(a) > parse_version(b)


def parse_changelog(text: str, current: str, latest: str,
                    ) -> list[dict[str, str]]:
    """All released-version sections newer than ``current`` (up to ``latest``)
    from a CHANGELOG.md, newest first.

    Sections are the ``## [<version>]`` headers (``## [Unreleased]`` is
    skipped — it is not a shipped version). A very old ``current`` yields many
    entries: the caller renders them in a scroll frame. Each entry is
    ``{version, title, body}`` with the body the raw section text (its own
    ``###`` sub-headings preserved).
    """
    # re.split with a capturing group returns [pre, hdr, body, hdr, body, ...]
    # A header may carry a " — YYYY-MM-DD" date suffix ("## [0.2.1] —
    # 2026-08-17") — the trailing group tolerates it but stays on the SAME
    # line (never eating the following section's header via \s); non-version
    # and Unreleased titles are filtered below anyway.
    parts = re.split(r"^##\s+\[([^\]]+)\](?:[ \t]+[^\n]*)?$", text, flags=re.M)
    sections: list[tuple[str, str]] = []
    for i in range(1, len(parts) - 1, 2):
        title = parts[i].strip()
        body = parts[i + 1].strip()
        if title.lower() == "unreleased":
            continue
        if not parse_version(title) or not _gt(title, current) \
                or _gt(title, latest):
            continue
        sections.append((title, body))
    sections.sort(key=lambda t: parse_version(t[0]), reverse=True)
    return [{"version": v, "title": f"v{v}", "body": b} for v, b in sections]


# -- default blocking implementations (off the event loop) -------------------

#: SSRF allowlist — the ONLY hosts the updater may fetch. Everything else
#: (an attacker-influenced repo string, a DNS-rebinding trick, a crafted
#: release asset URL) is refused before any connection is made.
_GITHUB_HOSTS = frozenset({
    "api.github.com",
    "raw.githubusercontent.com",
    "github.com",
    "objects.githubusercontent.com",
    "codeload.github.com",
})

#: Private / loopback prefixes the allowlist refuses regardless of hostname.
_PRIVATE_NETS = ("127.", "10.", "192.168.", "169.254.", "0.", "::1", "fe80:")


def _assert_safe_github_url(url: str) -> None:
    """Raise ValueError unless ``url`` is an https GitHub-host URL.

    Guards every fetch in this module against SSRF: the host must be on the
    allowlist, the scheme must be https, and the host must not resolve to a
    private/loopback address. Raises instead of fetching so a bad value is a
    loud failure, never a silent connection to an internal service.
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("https",):
        raise ValueError(f"refusing non-https update URL: {url!r}")
    if parsed.username or parsed.password:
        raise ValueError("refusing update URL with embedded credentials")
    host = (parsed.hostname or "").lower()
    if host not in _GITHUB_HOSTS:
        raise ValueError(f"update host {host!r} not in allowlist")
    if host.startswith(_PRIVATE_NETS) or host == "localhost":
        raise ValueError(f"update host {host!r} is private/loopback")


def _fetch_json(url: str, timeout: float = 30.0) -> dict[str, Any]:
    """Fetch + parse a JSON document (the GitHub API). Raises on failure."""
    _assert_safe_github_url(url)
    req = urllib.request.Request(
        url, headers={"User-Agent": "Netrex",
                      "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return json.load(resp)


def _fetch_text(url: str, timeout: float = 30.0) -> str:
    """Fetch a UTF-8 text document (raw CHANGELOG.md). Raises on failure."""
    _assert_safe_github_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": "Netrex"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return resp.read().decode("utf-8", errors="replace")


def _download(url: str, dest: str, timeout: float = 120.0) -> None:
    """Download a release asset (.deb) to ``dest``. Raises on failure."""
    _assert_safe_github_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": "Netrex"})
    with urllib.request.urlopen(req, timeout=timeout) as resp, \
            open(dest, "wb") as fh:  # noqa: S310
        while True:
            chunk = resp.read(64 * 1024)
            if not chunk:
                break
            fh.write(chunk)


#: where verified update packages are staged until the installer is done
STAGE_ROOT = Path("/var/lib/quota-gateway/updates")


def _make_stage_dir() -> str:
    try:
        STAGE_ROOT.mkdir(parents=True, exist_ok=True)
        os.chmod(STAGE_ROOT, 0o700)
        return tempfile.mkdtemp(prefix="quota-update-", dir=str(STAGE_ROOT))
    except OSError:  # no writable state dir (tests, odd boxes)
        return tempfile.mkdtemp(prefix="quota-update-")


def _purge_stage_dirs() -> None:
    """Remove staged packages left by earlier attempts (best effort)."""
    for root in (STAGE_ROOT, Path(tempfile.gettempdir())):
        try:
            for entry in root.glob("quota-update-*"):
                shutil.rmtree(entry, ignore_errors=True)
        except OSError:
            pass


def _run_command(argv: list[str], timeout: float = 15.0) -> tuple[int, str]:
    """Run a command, returning (returncode, combined output). Raises on
    subprocess-level failure (missing binary, timeout)."""
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def _classify_failure(exc: BaseException) -> str:
    """Turn an install failure into something the panel can say in a sentence.

    A dropped connection is reported to the card as ``net``, which it renders
    as "Could not reach the update source. Check the internet connection." in
    the user's language; anything else keeps its sanitized message so a real
    cause is never hidden behind a friendly line.
    """
    text = _sanitize_reason(exc) or ""
    if isinstance(exc, (urllib.error.URLError, TimeoutError, ConnectionError)) or \
            re.search(r"urlopen|timed out|connection (refused|reset)|"
                      r"name or service not known|temporary failure in name "
                      r"resolution|network is unreachable", text, re.I):
        return "net"
    return text or exc.__class__.__name__


def _sanitize_reason(text: Any, limit: int = 300) -> str:
    """A short, displayable failure summary: whitespace collapsed, links and
    credential-looking values removed. Installer / network errors can carry a
    signed download URL or an embedded password; neither may reach the
    dashboard, the persisted state, or the log."""
    out = str(text or "")
    out = re.sub(r"https?://\S+", "[link removed]", out)
    out = re.sub(r"(?i)\bBearer\s+\S+", "Bearer [removed]", out)
    out = re.sub(
        r"(?i)\b(token|password|passwd|secret|api[_-]?key|authorization)"
        r"(\s*[:=]\s*)\S+", r"\1\2[removed]", out)
    out = re.sub(r"\b[^\s/:@]+:[^\s/@]+@", "[credentials removed]@", out)
    return " ".join(out.split())[:limit]


def _normalize_attempt(raw: Any) -> dict[str, str] | None:
    """The persisted last install attempt, normalized on read: anything
    malformed (hand-edited / older state) reads as "no attempt", and the
    reason is re-sanitized so a stored link can never surface."""
    if not isinstance(raw, dict):
        return None
    at = str(raw.get("at", "") or "")[:40]
    version = str(raw.get("version", "") or "")[:32]
    result = str(raw.get("result", "") or "")
    if result not in ("success", "failure") or not parse_version(version) \
            or not re.fullmatch(r"[0-9][0-9A-Za-z.+-]*", version):
        return None
    try:
        _dt.datetime.fromisoformat(at)
    except (ValueError, TypeError):
        return None
    trigger = str(raw.get("trigger", "") or "")
    return {
        "at": at,
        "version": version,
        "result": result,
        "reason": _sanitize_reason(raw.get("reason", "")),
        "trigger": trigger if trigger in ("auto", "manual") else "",
    }


def _attempt_age_sec(attempt: dict[str, str] | None) -> float | None:
    if not attempt:
        return None
    try:
        when = _dt.datetime.fromisoformat(attempt["at"])
    except (ValueError, TypeError, KeyError):
        return None
    if when.tzinfo is None:
        when = when.astimezone()
    return time.time() - when.timestamp()


# -- the manager -------------------------------------------------------------

class Updater:
    """Version-check + optional auto-install, owned by the Gateway.

    State is persisted in the ``updates_state`` settings row (checked_at,
    latest_version, changelog, last error, and the last install attempt with
    its result/reason) so a restart neither re-fires the notification nor
    re-checks within the interval, and a failed install stays visible on the
    Updates tab instead of living only in the log. ``current_version`` is the
    running app's version from ``quota/version.py``.
    """

    #: default check cadence (a release check once a day is plenty)
    DEFAULT_INTERVAL_SEC = 24 * 3600

    def __init__(self, database: Any, repo: str = DEFAULT_REPO,
                 current_version: str = __version__,
                 interval_sec: float = DEFAULT_INTERVAL_SEC,
                 fetch_json: Callable[..., dict[str, Any]] | None = None,
                 fetch_text: Callable[..., str] | None = None,
                 download: Callable[..., None] | None = None,
                 run_command: Callable[..., tuple[int, str]] | None = None,
                 install_kind: str | None = None,
                 snapshot: Callable[[], bool] | None = None,
                 result_file: Path | None = None,
                 guard_root: Path | None = None,
                 ) -> None:
        self.database = database
        self.repos = repo_candidates(repo)
        #: the repository that answered last (releases, CHANGELOG, asset URLs
        #: all come from it); the configured one until a lookup has run
        self.repo = repo
        self.current_version = current_version
        self.interval_sec = interval_sec
        self._fetch_json = fetch_json or _fetch_json
        self._fetch_text = fetch_text or _fetch_text
        self._download = download or _download
        self._run_command = run_command or _run_command
        self._install_kind = install_kind
        self._snapshot = snapshot or guard_snapshot
        self._result_file = Path(result_file) if result_file else GUARD_RESULT
        self._guard_root = Path(guard_root) if guard_root else GUARD_ROOT
        self._checking = False
        self._installing = False
        self._install_scheduled = False
        self._install_lock = asyncio.Lock()

    # -- persisted helpers ---------------------------------------------------

    async def _get_state(self) -> dict[str, Any]:
        raw = await self.database.get_setting("updates_state", "{}")
        try:
            state = json.loads(raw) if raw else {}
        except ValueError:
            return {}
        if not isinstance(state, dict):
            return {}
        attempt = _normalize_attempt(state.get("last_attempt"))
        if attempt is None:
            state.pop("last_attempt", None)
        else:
            state["last_attempt"] = attempt
        return state

    async def _record_attempt(self, version: str, result: str, reason: str,
                              trigger: str,
                              updates: dict[str, Any] | None = None) -> None:
        """Persist the last install attempt (best effort: a settings write
        failure is logged, never allowed to mask the install's own result)."""
        try:
            s = await self._get_state()
            s["last_attempt"] = {
                "at": _now_iso(), "version": version, "result": result,
                "reason": _sanitize_reason(reason), "trigger": trigger,
            }
            if updates:
                s.update(updates)
            await self.database.set_setting("updates_state", json.dumps(s))
        except Exception:  # noqa: BLE001
            log.exception("could not persist the last update attempt")

    async def _enabled(self) -> bool:
        return await self.database.get_setting("updates_enabled", "1") == "1"

    async def _auto_install(self) -> bool:
        return await self.database.get_setting(
            "updates_auto_install", "") == "1"

    async def set_enabled(self, enabled: bool) -> None:
        """Toggle the automatic check. Turning it ON clears a stale last-error
        so the card never resurrects an old failure — the next check reports
        fresh (a disabled box that failed once would otherwise show that error
        forever) — and re-evaluates a known pending update when auto-install
        is already on."""
        await self.database.set_setting("updates_enabled",
                                        "1" if enabled else "")
        if enabled:
            s = await self._get_state()
            if s.get("error"):
                s["error"] = ""
                await self.database.set_setting("updates_state", json.dumps(s))
            if await self._auto_install():
                await self._schedule_pending(force=True)

    async def set_auto_install(self, enabled: bool) -> None:
        """Toggle auto-install. Turning it ON re-evaluates a known pending
        update at once (an explicit admin action, so it bypasses the 24 h
        retry guard) instead of waiting for the next daily check — a box
        whose last attempt failed would otherwise sit on the old version
        with nothing to show for it. The check toggle stays the master:
        with checks off, nothing is fetched or installed."""
        await self.database.set_setting("updates_auto_install",
                                        "1" if enabled else "")
        if enabled and await self._enabled():
            await self._schedule_pending(force=True)

    def _attempt_blocks_auto(self, s: dict[str, Any], latest: str) -> bool:
        """True while an automatic retry of ``latest`` must wait: the same
        version was already attempted within the interval (the retry-storm
        guard), or it already installed successfully."""
        attempt = _normalize_attempt(s.get("last_attempt"))
        if attempt is None or attempt["version"] != latest:
            return False
        if attempt["result"] == "success":
            return True
        age = _attempt_age_sec(attempt)
        return age is not None and age < self.interval_sec

    async def _schedule_pending(self, *, force: bool) -> bool:
        """Schedule an install of the known pending update, if any. Returns
        whether one was scheduled. ``force`` (a manual toggle-on) bypasses
        the retry guard; a rolled-back (blocked) version is never scheduled
        automatically either way."""
        s = await self._get_state()
        latest = str(s.get("latest_version", "") or "")
        if not latest or not _gt(latest, self.current_version):
            return False
        if s.get("blocked_version", "") == latest:
            return False
        if not force and self._attempt_blocks_auto(s, latest):
            return False
        return self._schedule_install(trigger="auto", force=force)

    def _schedule_install(self, *, trigger: str, force: bool = False) -> bool:
        """Fire-and-forget install, at most one scheduled/running at a time
        (the attempt itself is persisted, so the result stays visible)."""
        if self._installing or self._install_scheduled:
            return False
        try:
            asyncio.get_running_loop().create_task(
                self._run_scheduled_install(trigger=trigger, force=force))
        except RuntimeError:  # no running loop (sync context)
            return False
        self._install_scheduled = True
        return True

    async def _run_scheduled_install(self, *, trigger: str,
                                     force: bool) -> None:
        try:
            await self.install_latest(trigger=trigger, force=force)
        except Exception:  # noqa: BLE001 — install_latest records its result
            log.exception("scheduled update install failed")
        finally:
            self._install_scheduled = False

    async def _fetch_release(self) -> dict[str, Any]:
        """``/releases/latest`` from the first candidate repository that
        answers (404 before a rename, a network error, ...). Remembers which
        one answered in ``self.repo``; raises the last error when none do."""
        last: Exception | None = None
        for repo in self.repos:
            try:
                release = await asyncio.to_thread(
                    self._fetch_json, _releases_api(repo))
            except Exception as exc:  # noqa: BLE001 — try the next name
                last = exc
                log.info("release lookup on %s failed: %s", repo,
                         _sanitize_reason(exc, 500))
                continue
            if repo != self.repo:
                log.info("updates now come from %s", repo)
            self.repo = repo
            return release
        raise last if last is not None else RuntimeError(
            "no update repository configured")

    # -- public surface ------------------------------------------------------

    async def state(self) -> dict[str, Any]:
        """The Admin-tab / snapshot view of the updater (never raises)."""
        await self.reconcile_install()
        s = await self._get_state()
        current = self.current_version
        latest = s.get("latest_version", "")
        available = bool(latest) and _gt(latest, current)
        enabled = await self._enabled()
        # tiny file reads, kept off the event loop like every other file IO
        res, safe = await asyncio.to_thread(self._guard_info)
        return {
            "enabled": enabled,
            "auto_install": await self._auto_install(),
            "current_version": current,
            "latest_version": latest,
            "available": available,
            "checked_at": s.get("checked_at", ""),
            # a disabled box reports no error — the record stays in the DB but
            # the card must never surface a stale failure (it tells the admin
            # to enable checks instead)
            "error": "" if not enabled else s.get("error", ""),
            "changelog": s.get("changelog", []) if available else [],
            "checking": self._checking,
            "installing": bool(self._installing or self._install_scheduled
                               or s.get("install_pending")),
            #: the version a detached install is working on (empty otherwise)
            "install_pending": (s.get("install_pending") or {}
                                if isinstance(s.get("install_pending"), dict)
                                else {}),
            "last_install": s.get("last_install", ""),
            # the last install attempt (auto or manual): when, which version,
            # success/failure, and the sanitized reason — so a box that
            # silently never updates says why on the Updates tab
            "last_attempt": _normalize_attempt(s.get("last_attempt")),
            # the guard's verdict on the last update (ok / rolled_back /
            # rollback_failed + reason code); `acked` = the admin dismissed it
            "last_result": self._result_view(s, res),
            # a version the guard rolled back is not auto-installed again
            "blocked_version": s.get("blocked_version", ""),
            "safe_update": safe or bool(s.get("guard_seen")),
        }

    def _guard_info(self) -> tuple[dict[str, Any] | None, bool]:
        return read_guard_result(self._result_file), os.path.isfile(INSTALLED_GUARD)

    @staticmethod
    def _result_view(s: dict[str, Any], res: dict[str, Any] | None) -> dict[str, Any] | None:
        if res is None:
            return None
        res["acked"] = bool(res.get("at")) and res.get("at") == s.get("result_ack", "")
        return res

    async def ack_result(self) -> dict[str, Any]:
        """Dismiss the banner for the current guard verdict."""
        res = await asyncio.to_thread(read_guard_result, self._result_file)
        s = await self._get_state()
        if res is not None:
            s["result_ack"] = res.get("at", "")
            await self.database.set_setting("updates_state", json.dumps(s))
        return await self.state()

    async def absorb_result(self) -> None:
        """Turn a new guard verdict into an event-log entry (once) and, after a
        rollback, remember the failed version so auto-install skips it."""
        res = await asyncio.to_thread(read_guard_result, self._result_file)
        if res is None:
            return
        s = await self._get_state()
        if s.get("result_seen") == res.get("at"):
            return
        status, frm, to = res.get("status"), res.get("from", "?"), res.get("to", "?")
        why = GUARD_REASONS.get(res.get("reason", ""), res.get("reason", "") or "unknown")
        if status == "ok":
            await self.database.add_event(
                f"Update to v{to} verified: gateway, LAN and internet are healthy", "info")
        elif status == "rolled_back":
            await self.database.add_event(
                f"Update was rolled back to v{frm}: {why}. Your settings were kept; "
                f"the update will not be installed automatically again", "warn")
            # an outage that is still there after the rollback is not the new
            # version's fault: do not blacklist it
            if res.get("reason") == "no-internet" and res.get("internet_after") == "no":
                s["blocked_version"] = ""
            else:
                s["blocked_version"] = to if parse_version(to) else ""
        else:
            await self.database.add_event(
                f"Update failed and the automatic rollback could not restore the gateway "
                f"({why}). Open a terminal and run: sudo bash "
                f"/var/lib/quota-gateway/rollback/guard.sh status", "error")
        s["result_seen"] = res.get("at", "")
        s["guard_seen"] = True
        await self.database.set_setting("updates_state", json.dumps(s))


    async def maybe_check(self) -> None:
        """Run a check when due (interval elapsed AND enabled). Between checks,
        re-evaluate a known pending update whose last auto-install attempt
        failed long ago (or never ran — e.g. the box restarted between the
        check and the install): the 24 h attempt guard still prevents a
        retry storm. No-op otherwise — called from the maintenance tick, so
        a failure here must never disturb the loop (check_now catches
        everything)."""
        try:
            await self.absorb_result()
        except Exception:  # noqa: BLE001 — a bad result file must not stop checks
            log.exception("could not read the update guard result")
        if not await self._enabled():
            return
        s = await self._get_state()
        try:
            last = _dt.datetime.fromisoformat(
                s.get("checked_at", "")).timestamp()
        except (ValueError, TypeError):
            last = 0.0
        if time.time() - last < self.interval_sec:
            if await self._auto_install():
                await self._schedule_pending(force=False)
            return
        await self.check_now()

    async def check_now(self) -> dict[str, Any]:
        """Force a check against GitHub. Persists the result (checked_at +
        latest/changelog or the error) and returns :meth:`state`. Fires the
        auto-install when armed and a newer version is found.

        Refuses to dial GitHub when the "check automatically" toggle is OFF —
        that switch is the master; a disabled box must not fetch (or re-persist
        a failure), the card tells the admin to enable it."""
        if not await self._enabled():
            return await self.state()
        if self._checking:
            return await self.state()
        self._checking = True
        try:
            release = await self._fetch_release()
            latest = str(release.get("tag_name", "") or "").lstrip("v")
            if not parse_version(latest):
                raise ValueError(f"unexpected release tag {latest!r}")
            s = await self._get_state()
            changelog: list[dict[str, str]] = []
            if _gt(latest, self.current_version):
                try:
                    text = await asyncio.to_thread(
                        self._fetch_text, _raw_changelog(self.repo))
                    changelog = parse_changelog(
                        text, self.current_version, latest)
                except Exception:  # noqa: BLE001 — notes must not lose the flag
                    changelog = []
                if not changelog:
                    # raw.githubusercontent.com caches for a few minutes, so right
                    # after a release the file may not list the new version yet:
                    # fall back to the release's own notes.
                    notes = (release.get("body") or "").strip()
                    if notes:
                        changelog = [{"version": latest,
                                      "title": f"v{latest}", "body": notes}]
            s.update({"checked_at": _now_iso(), "latest_version": latest,
                      "error": "", "changelog": changelog})
            await self.database.set_setting("updates_state", json.dumps(s))
            if _gt(latest, self.current_version):
                await self.database.add_event(
                    f"Update available: v{self.current_version} → v{latest}",
                    "info")
                if await self._auto_install() and \
                        s.get("blocked_version", "") != latest:
                    # install_latest itself enforces the 24 h attempt guard,
                    # so repeated manual checks cannot storm the installer
                    self._schedule_install(trigger="auto")
            return await self.state()
        except Exception as exc:  # noqa: BLE001 — a network error must never 500
            log.warning("update check failed: %s",
                        _sanitize_reason(exc, 500))
            s = await self._get_state()
            s.update({"checked_at": _now_iso(),
                      "error": _sanitize_reason(exc)})  # keep last known latest
            await self.database.set_setting("updates_state", json.dumps(s))
            return await self.state()
        finally:
            self._checking = False

    # --- detached install bookkeeping ---------------------------------------
    async def _set_pending_install(self, version: str) -> None:
        """Remember which version is installing, before it starts, so the box
        can report the outcome after the restart it causes."""
        try:
            s = await self._get_state()
            s["install_pending"] = {"version": version, "unit": INSTALL_UNIT,
                                    "at": _now_iso()}
            await self.database.set_setting("updates_state", json.dumps(s))
        except Exception:  # noqa: BLE001 — never block the install itself
            log.exception("could not persist the pending install marker")

    async def _clear_pending_install(self, updates: dict[str, Any] | None = None) -> None:
        try:
            s = await self._get_state()
            if s.pop("install_pending", None) is not None or updates:
                if updates:
                    s.update(updates)
                await self.database.set_setting("updates_state", json.dumps(s))
        except Exception:  # noqa: BLE001
            log.exception("could not clear the pending install marker")

    def _install_unit_state(self) -> dict[str, str]:
        """The transient install unit's own state (empty when unreadable)."""
        try:
            rc, out = self._run_command(
                # The unit is a POSITIONAL argument: `systemctl show` has no
                # --unit option (it answers "unrecognized option" and the whole
                # reconcile silently gave up, leaving the card on "installing"
                # for ever — caught in a real guest, not by a fake).
                ["systemctl", "show", "--no-pager", INSTALL_UNIT,
                 "--property=LoadState,ActiveState,Result,ExecMainStatus"],
                timeout=15.0)
        except (OSError, subprocess.SubprocessError):
            return {}
        if rc != 0:
            return {}
        fields: dict[str, str] = {}
        for line in (out or "").splitlines():
            key, _, value = line.partition("=")
            if key.strip() and value.strip():
                fields[key.strip()] = value.strip()
        return fields

    async def _resolve_stale_failure(self, s: dict[str, Any]) -> None:
        """Correct a failure record the box has already outgrown.

        A box updated by an older version carries a failure whose cause was
        that version's own reporter dying in the post-install service stop
        ("the installer was interrupted (signal 15)") — while the install
        actually landed. Nothing revisited it, so the card kept showing a
        failure for a version the box was already running. The running version
        is the truth: when it matches or beats the recorded target, the attempt
        resolves to success. A failure for a version the box does NOT run is a
        real failure and stays exactly as it is.
        """
        attempt = _normalize_attempt(s.get("last_attempt"))
        if not attempt or attempt.get("result") != "failure":
            return
        target = str(attempt.get("version") or "")
        running = self.current_version
        if not parse_version(target) or not parse_version(running):
            return
        if parse_version(running) < parse_version(target):
            return                      # genuinely not installed: leave it
        trigger = attempt.get("trigger") or "manual"
        log.info("update %s is installed (%s): clearing the stale failure record",
                 target, running)
        await self._record_attempt(target, "success", "", trigger,
                                   updates={"last_install": attempt.get("at", ""),
                                            "latest_version": ""})
        try:
            await self.database.add_event(
                f"Update v{target} was installed after all — this box runs "
                f"{running} (the earlier failure was the old reporter dying)",
                "info")
        except Exception:  # noqa: BLE001
            log.exception("could not log the corrected update record")

    async def reconcile_install(self) -> None:
        """Settle an install that was started detached, after the restart.

        Called from :meth:`state` (so the Updates tab resolves it on the first
        load after the box comes back) and safe to call repeatedly: with no
        marker it costs nothing. The running version is the ground truth — the
        guard may restart the box before the unit reports — so a box already on
        the target version counts as installed.
        """
        try:
            s = await self._get_state()
            pending = s.get("install_pending")
            if not isinstance(pending, dict) or not pending.get("version"):
                await self._resolve_stale_failure(s)
                return
            version = str(pending["version"])
            info = await asyncio.to_thread(self._install_unit_state)
            if not info.get("ActiveState"):
                # No readable unit (no systemd, or systemctl failed): we know
                # nothing, so keep the marker and try again on the next load.
                return
            active = info.get("ActiveState", "")
            if active in ("active", "activating", "reloading", "deactivating"):
                return                      # still installing: keep the marker
            result = info.get("Result", "")
            status = info.get("ExecMainStatus", "")
            running = self.current_version
            installed = bool(parse_version(running)) and \
                parse_version(running) >= parse_version(version)
            if installed:
                await self._clear_pending_install({"last_install": _now_iso(),
                                                   "latest_version": ""})
                await self._record_attempt(version, "success", "", "manual")
                try:
                    await self.database.add_event(
                        f"Update v{version} installed — now running {running}",
                        "info")
                except Exception:  # noqa: BLE001
                    log.exception("could not log the installed update")
                log.info("update %s installed (now %s)", version, running)
                return
            reason = _sanitize_reason(
                f"install unit {result or 'gone'} (exit {status or '?'})"
                f" — check journalctl -u {INSTALL_UNIT}")
            await self._clear_pending_install()
            await self._record_attempt(version, "failure", reason, "manual")
            await self._attempt_event(version, reason)
        except Exception:  # noqa: BLE001 — the card must never break on this
            log.exception("could not reconcile the pending install")

    async def install_latest(self, trigger: str = "manual",
                             force: bool = False) -> dict[str, Any]:
        """Download, authenticate, and install the latest release package.

        Serialized (``_install_lock``) so a manual "Install now" and an
        auto-install never double-run. The install runs under a transient
        systemd unit that survives the service being stopped by the package's
        ``prerm``; the box restarts the new version via ``postinst``.

        Every real attempt (auto or manual) is persisted as ``last_attempt``
        with its result and a sanitized reason, so a failure is visible on
        the Updates tab, not only in the log. An automatic attempt of a
        version already attempted within the interval is refused without
        overwriting that record (retry-storm guard); ``force`` is the
        explicit toggle-on re-evaluation. No-op refusals (nothing available,
        a previous update still being verified) are not attempts and do not
        overwrite the record either.
        """
        trigger = trigger if trigger in ("auto", "manual") else "manual"
        async with self._install_lock:
            if self._installing:
                return {"ok": False, "reason": "already installing"}
            if update_pending(self._guard_root):
                # the previous update is still being verified (or rolled back)
                return {"ok": False, "reason": "update-in-progress"}
            latest = ""
            self._installing = True
            try:
                st = await self.state()
                latest = st["latest_version"]
                if not st["available"]:
                    return {"ok": False, "reason": "no update available"}
                if trigger == "auto" and not force and \
                        self._attempt_blocks_auto(
                            await self._get_state(), latest):
                    return {"ok": False,
                            "reason": "auto-install-recently-attempted"}
                release = await self._fetch_release()
                # save the working version + network state first (the guard
                # rolls back to it if the new version does not bring the
                # gateway back); a missing guard never blocks the update
                try:
                    await asyncio.to_thread(self._snapshot)
                except Exception:  # noqa: BLE001
                    log.exception("pre-update snapshot failed")
                ok, out = await asyncio.to_thread(
                    self._install_verified, release, latest, self.install_kind)
                if ok and (out or "").strip() == DETACHED:
                    # Started, not finished: the package restarts this service
                    # as part of installing, so the outcome is reported by
                    # reconcile_install() on the next load, never from here.
                    await self._set_pending_install(latest)
                    try:
                        await self.database.add_event(
                            f"Update to v{latest} is installing — the gateway "
                            "restarts when it finishes", "info")
                    except Exception:  # noqa: BLE001
                        log.exception("could not log the started update")
                    return {"ok": True, "started": True, "installing": True,
                            "version": latest}
                if not ok:
                    log.error("update install failed: %s",
                              _sanitize_reason((out or "")[-2000:], 2000))
                    # Say WHY on the dashboard: the last lines of the package
                    # manager's own output (sanitized; more is in the log).
                    tail = " | ".join(
                        ln.strip() for ln in (out or "").splitlines()
                        if ln.strip())[-300:]
                    reason = _sanitize_reason(
                        "install failed" + (f": {tail}" if tail else " (see logs)"))
                    await self._record_attempt(latest, "failure", reason,
                                               trigger)
                    await self._attempt_event(latest, reason)
                    return {"ok": False, "reason": reason}
                await self._record_attempt(
                    latest, "success", "", trigger,
                    updates={"last_install": _now_iso(),
                             # the running version catches up
                             "latest_version": ""})
                try:
                    await self.database.add_event(
                        f"Update v{latest} installed — gateway restarting",
                        "info")
                except Exception:  # noqa: BLE001 — the install already succeeded
                    log.exception("could not log the installed update")
                return {"ok": True, "version": latest}
            except Exception as exc:  # noqa: BLE001
                reason = _classify_failure(exc)
                log.error("update install failed: %s",
                          _sanitize_reason(exc, 500))
                if latest:
                    await self._record_attempt(latest, "failure", reason,
                                               trigger)
                    await self._attempt_event(latest, reason)
                return {"ok": False, "reason": reason}
            finally:
                self._installing = False

    async def _attempt_event(self, latest: str, reason: str) -> None:
        try:
            await self.database.add_event(
                f"Update to v{latest} could not be installed: {reason}",
                "warn")
        except Exception:  # noqa: BLE001 — visibility must not mask the result
            log.exception("could not log the failed update attempt")

    # -- install plumbing ----------------------------------------------------

    @property
    def install_kind(self) -> str:
        """deb | rpm | arch | tarball — which release asset this box installs."""
        if self._install_kind is None:
            self._install_kind = detect_install_kind()
        return self._install_kind

    def _find_named_asset_url(self, release: dict[str, Any], latest: str,
                              name: str) -> str:
        assets = release.get("assets") or []
        if assets:
            matches = [asset.get("browser_download_url") for asset in assets
                       if asset.get("name") == name]
            return matches[0] if len(matches) == 1 and matches[0] else ""
        return f"https://github.com/{self.repo}/releases/download/v{latest}/{name}"

    def _find_asset(self, release: dict[str, Any], latest: str,
                    kind: str) -> tuple[str, str]:
        """(real name, download URL) of the release asset for ``kind``.

        The asset is found by SUFFIX, so the same code verifies old
        ``quota-manager_*`` releases and new ``netrex_*`` ones: the checksum
        check binds to the real name of the asset actually downloaded, never
        to a name template. With an empty asset list, fall back to the
        deterministic name and the constructed download URL.
        """
        suffix, template = ASSET_KINDS[kind]
        assets = release.get("assets") or []
        for asset in assets:
            if (asset.get("name") or "").endswith(suffix):
                return asset["name"], asset.get("browser_download_url") or ""
        if assets:
            return "", ""
        name = template.format(v=latest)
        return name, (f"https://github.com/{self.repo}/releases/download/"
                      f"v{latest}/{name}")

    def _find_asset_url(self, release: dict[str, Any], latest: str,
                        kind: str) -> str:
        return self._find_asset(release, latest, kind)[1]

    def _install_verified(self, release: dict[str, Any], latest: str,
                          kind: str) -> tuple[bool, str]:
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", latest):
            raise UpdateVerificationError("Unexpected release version")
        if release.get("tag_name") != f"v{latest}":
            raise UpdateVerificationError("Release changed since the update check; check again")

        # The package asset is found by suffix, so the checksum check binds
        # to the real name of the asset actually downloaded (old
        # quota-manager_* releases and new netrex_* ones alike), never to a
        # name template.
        name, package_url = self._find_asset(release, latest, kind)
        if not package_url:
            raise UpdateVerificationError(
                f"Release is missing a unique *{ASSET_KINDS[kind][0]} asset")
        urls = {asset: self._find_named_asset_url(release, latest, asset)
                for asset in (CHECKSUMS_NAME, SIGNATURE_NAME)}
        urls[name] = package_url
        for asset, url in urls.items():
            if not url:
                raise UpdateVerificationError(f"Release is missing a unique {asset} asset")
        if not RELEASE_KEYRING.is_file():
            raise UpdateVerificationError("The installed release signing keyring is missing")

        # A private directory keeps the verified bytes out of shared /tmp names.
        # It is NOT removed when the install call returns: the package's own
        # prerm stops this very service, which kills the ``systemd-run`` client
        # (and returns early here) while apt/dpkg are still unpacking the file
        # in the transient unit. Deleting the deb then made dpkg fail with
        # "failed to read archive". Stale directories are purged on the next
        # attempt, and after a clean install.
        _purge_stage_dirs()
        directory = _make_stage_dir()
        root = Path(directory)
        checksums = root / CHECKSUMS_NAME
        signature = root / SIGNATURE_NAME
        for asset in (CHECKSUMS_NAME, SIGNATURE_NAME):
            self._download(urls[asset], str(root / asset))
        _verify_signature(root, checksums, signature)
        expected = _release_checksum(checksums, name)
        package = root / name
        self._download(urls[name], str(package))
        actual = hashlib.sha256()
        with package.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                actual.update(chunk)
        if actual.hexdigest() != expected:
            raise UpdateVerificationError("Downloaded package failed SHA-256 verification")
        ok, out = self._install_package(kind, str(package))
        # A detached install has only STARTED: apt/dpkg still have to read this
        # file after we return (and after this service is restarted), so the
        # staging directory stays until the next attempt purges it.
        if ok and (out or "").strip() != DETACHED:
            _purge_stage_dirs()
        return ok, out

    def _find_deb_url(self, release: dict[str, Any], latest: str) -> str:
        return self._find_asset_url(release, latest, "deb")

    def _install_package(self, kind: str, path: str) -> tuple[bool, str]:
        """Install the downloaded asset with the host's package manager.

        Everything runs under a transient systemd unit (``systemd-run``) so the
        package's pre/post scripts — which stop/start the ``quota-gateway``
        service, killing our whole cgroup — cannot kill the install midway.
        Falls back to the plain command when systemd-run is absent.
        """
        env: list[str] = []
        if kind == "deb":
            env = ["--property=Environment=DEBIAN_FRONTEND=noninteractive"]
            cmd = ["apt-get", "install", "-y", path]
        elif kind == "rpm":
            cmd = ["dnf", "install", "-y", path]
        elif kind == "arch":
            cmd = ["pacman", "-U", "--noconfirm", path]
        else:  # tarball: unpack, then run its installer in upgrade mode
            with tempfile.TemporaryDirectory(prefix="quota-unpack-") as directory:
                try:
                    root = self._unpack_tarball(path, directory)
                except (OSError, ValueError, tarfile.TarError) as exc:
                    return False, f"bad tarball: {exc}"
                cmd = ["bash", os.path.join(root, "install.sh"), "--upgrade"]
                return self._run_install_command(cmd, env)
        return self._run_install_command(cmd, env)

    def _run_install_command(self, cmd: list[str], env: list[str]) -> tuple[bool, str]:
        """Start the package install in a transient unit and return at once.

        ``--no-block`` is the point of this function. The package's own
        post-install script stops this service, and systemd's default
        ``KillMode=control-group`` then SIGTERMs every process in our cgroup —
        including the ``systemd-run --wait`` client that used to sit here. That
        client died with signal 15 while apt was still unpacking, so the panel
        reported "the installer was interrupted (signal 15)" for an install
        that was actually running (and usually finished). Starting the unit
        detached takes our process out of the kill path entirely; the outcome
        is settled after the restart by :meth:`reconcile_install`.
        """
        argv = ["systemd-run", f"--unit={INSTALL_UNIT}", "--collect",
                "--quiet", "--no-block", "--property=Type=oneshot", *env, *cmd]
        try:
            rc, out = self._run_command(argv, timeout=60.0)
        except (OSError, subprocess.SubprocessError):
            rc, out = 1, "systemd-run unavailable"
        if rc == 0:
            return True, DETACHED
        if rc < 0 or rc in (130, 143):
            # The client was killed (the package's prerm stopped this service)
            # while the installer unit may still be running: not a result.
            return False, (out or "").strip() or (
                f"the installer was interrupted (signal {abs(rc) if rc < 0 else rc - 128}) "
                "while it was running; check 'journalctl -u quota-update-install'")
        if "not found" in out or rc == 1:
            # no systemd-run — plain foreground command (tests / non-systemd)
            try:
                rc, out = self._run_command(cmd, timeout=600.0)
            except (OSError, subprocess.SubprocessError) as exc:
                return False, str(exc)
        if rc != 0 and not (out or "").strip():
            out = f"installer exited with code {rc} and printed nothing"
        return rc == 0, out

    def _install_deb(self, deb_path: str) -> tuple[bool, str]:
        return self._install_package("deb", deb_path)

    @staticmethod
    def _unpack_tarball(path: str, dest: str) -> str:
        """Extract a release tarball to a fresh temp dir and return the
        directory holding ``install.sh``. Refuses absolute/escaping members."""
        base = os.path.realpath(dest)
        with tarfile.open(path, "r:gz") as tar:
            for m in tar.getmembers():
                target = os.path.realpath(os.path.join(dest, m.name))
                if not (target == base or target.startswith(base + os.sep)):
                    raise ValueError(f"unsafe path in tarball: {m.name}")
                if m.issym() or m.islnk() or m.isdev():
                    raise ValueError(f"unsupported member: {m.name}")
            try:
                tar.extractall(dest, filter="data")  # py>=3.12 / backports
            except TypeError:  # older Python: no extraction filters
                tar.extractall(dest)  # noqa: S202 — members validated above
        for name in sorted(os.listdir(dest)):
            if os.path.isfile(os.path.join(dest, name, "install.sh")):
                return os.path.join(dest, name)
        raise ValueError("install.sh not found in the tarball")


def _verify_signature(directory: Path, checksums: Path, signature: Path) -> None:
    try:
        rc, output = _run_command([
            "gpgv", "--homedir", str(directory), "--keyring", str(RELEASE_KEYRING.resolve()),
            "--weak-digest", "SHA1", str(signature), str(checksums),
        ])
    except FileNotFoundError as exc:
        raise UpdateVerificationError("Release signature verifier gpgv is unavailable") from exc
    if rc != 0:
        log.warning("Release signature verification failed: %s",
                    _sanitize_reason(output[-1000:], 1000))
        raise UpdateVerificationError("Release checksum signature could not be verified")


def _release_checksum(checksums: Path, name: str) -> str:
    """Read the unique checksum for the exact versioned filename."""
    entries: dict[str, str] = {}
    for line in checksums.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_.-]+)", line)
        if not match or match[2] in entries:
            raise UpdateVerificationError("Invalid release checksum manifest")
        entries[match[2]] = match[1]
    if name not in entries:
        raise UpdateVerificationError(f"Signed checksums do not contain {name}")
    return entries[name]


def _now_iso() -> str:
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")
