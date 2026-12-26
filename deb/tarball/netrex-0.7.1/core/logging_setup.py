"""Non-blocking logging.

Disk I/O must never block the packet engine thread or the asyncio event loop,
so all log records are pushed onto a queue that a single writer thread drains
into a rotating file (and the console). Handlers are attached once; subsequent
calls are no-ops so module reloads don't stack duplicate writers.
"""

from __future__ import annotations

import copy
import logging
import logging.handlers
import queue
import threading
import time
from pathlib import Path
from typing import Callable

_LOGGER_WRITER_THREAD: threading.Thread | None = None

LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


class _NonBlockingQueueHandler(logging.handlers.QueueHandler):
    """QueueHandler that never blocks: drops records when the queue is full.

    A blocking ``put()`` would stall the asyncio event loop the moment a burst
    of DEBUG/INFO records filled the
    5000-record queue — the exact failure the non-blocking design exists to
    prevent. Under pressure it is better to drop a log line than to drop
    packets or freeze the dashboard.
    """

    def enqueue(self, record: logging.LogRecord) -> None:
        try:
            self.queue.put_nowait(record)
        except queue.Full:
            pass  # best-effort: drop rather than block


class RepeatSuppressor:
    """Collapse repeats of the exact same log record inside a window.

    A fault that recurs every maintenance tick (a refused write, a dead
    helper) used to write the identical line every 15 s, burying every
    distinct message around it. The first occurrence always passes
    immediately; identical repeats inside ``window_s`` are counted, not
    written, and when the window closes the count is reported on a
    summary copy of the record ("... (repeated N more time(s) in the
    last 60s)") — either attached to the next occurrence after the
    window or flushed by :meth:`flush` when no next occurrence comes.

    "Identical" means same logger, level, rendered message and
    exception: a different message, a different argument value or a
    different exception is a distinct record and is never suppressed.
    Runs in the single writer thread, so it needs no lock; the clock is
    injectable for tests.
    """

    def __init__(self, window_s: float = 60.0,
                 clock: Callable[[], float] = time.monotonic,
                 max_tracked: int = 512) -> None:
        self.window_s = window_s
        self._clock = clock
        self._max_tracked = max_tracked
        # key -> [window start, suppressed count, first record]
        self._seen: dict[tuple, list] = {}

    @staticmethod
    def _key(record: logging.LogRecord) -> tuple:
        exc = ""
        if record.exc_info and record.exc_info[0] is not None:
            exc = f"{record.exc_info[0].__name__}: {record.exc_info[1]}"
        try:
            message = record.getMessage()
        except Exception:  # noqa: BLE001 - a broken % format still dedups
            message = str(record.msg)
        return (record.name, record.levelno, message, exc)

    def _summary(self, entry: list) -> logging.LogRecord:
        record = copy.copy(entry[2])
        record.msg = (f"{record.getMessage()} (repeated {entry[1]} more "
                      f"time(s) in the last {self.window_s:.0f}s)")
        record.args = ()
        # The summary is written now, not when the first occurrence was;
        # and the traceback already printed with that first occurrence —
        # repeating it would defeat the dedup.
        record.created = time.time()
        record.msecs = (record.created - int(record.created)) * 1000
        record.exc_info = None
        record.exc_text = None
        return record

    def process(self, record: logging.LogRecord) -> list[logging.LogRecord]:
        """Records to write for this incoming record (0 or 1)."""
        now = self._clock()
        key = self._key(record)
        entry = self._seen.get(key)
        if entry is not None and now - entry[0] < self.window_s:
            entry[1] += 1
            return []
        out = []
        if entry is not None and entry[1]:
            out.append(self._summary(entry))
        if entry is None and len(self._seen) >= self._max_tracked:
            # Bound memory under a flood of distinct messages: forget
            # the oldest window (its repeats may log once more).
            self._seen.pop(next(iter(self._seen)))
        self._seen[key] = [now, 0, record]
        out.append(record)
        return out

    def flush(self) -> list[logging.LogRecord]:
        """Summaries for windows that closed with repeats pending."""
        now = self._clock()
        out = []
        for key, entry in list(self._seen.items()):
            if now - entry[0] >= self.window_s:
                if entry[1]:
                    out.append(self._summary(entry))
                del self._seen[key]
        return out


def setup_logging(
    level: int = logging.INFO,
    log_file: str | Path | None = "logs/quota.log",
    console_level: int = logging.INFO,
) -> queue.Queue[logging.LogRecord]:
    """Install a queue-based, non-blocking root logger.

    Returns the queue. Call once at startup.
    """
    global _LOGGER_WRITER_THREAD
    root = logging.getLogger()
    # Idempotent: if we already installed a queue handler, don't stack a second.
    if any(isinstance(h, logging.handlers.QueueHandler) for h in root.handlers):
        for h in root.handlers:
            if isinstance(h, logging.handlers.QueueHandler):
                return h.queue  # type: ignore[no-any-return]

    log_q: queue.Queue[logging.LogRecord] = queue.Queue(maxsize=5000)
    qh = _NonBlockingQueueHandler(log_q)
    root.addHandler(qh)
    root.setLevel(level)

    if _LOGGER_WRITER_THREAD is None or not _LOGGER_WRITER_THREAD.is_alive():
        target = _writer_loop
        _LOGGER_WRITER_THREAD = threading.Thread(
            target=target, args=(log_q, log_file, console_level), name="quota-log", daemon=True
        )
        _LOGGER_WRITER_THREAD.start()

    return log_q


def _writer_loop(
    log_q: queue.Queue[logging.LogRecord],
    log_file: str | Path | None,
    console_level: int,
) -> None:
    """Drain the queue into rotating file + console handlers."""
    console = logging.StreamHandler()
    console.setLevel(console_level)
    console.setFormatter(logging.Formatter(LOG_FORMAT))
    console_errors = logging.StreamHandler()
    console_errors.setLevel(logging.ERROR)
    console_errors.setFormatter(logging.Formatter(LOG_FORMAT))

    # Simpler: one rotating file handler (if configured) + one console handler.
    file_handler = None
    if log_file:
        try:
            path = Path(log_file)
            path.parent.mkdir(parents=True, exist_ok=True)
            file_handler = logging.handlers.RotatingFileHandler(
                path, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
            )
            file_handler.setLevel(logging.DEBUG)
            file_handler.setFormatter(logging.Formatter(LOG_FORMAT))
        except OSError as exc:
            # An unwritable log dir (run as non-root while logs/ is owned by
            # root, or a read-only FS) must NOT kill the writer thread — that
            # would silently stop ALL logging. Fall back to console-only and
            # say so. Emit straight to the console handler to avoid re-queuing
            # this record (the root QueueHandler would loop it back here).
            console.emit(logging.LogRecord(
                "quota.logging", logging.ERROR, __file__, 0,
                f"cannot open log file {log_file}: {exc} — logging to console "
                "only", (), None))

    suppressor = RepeatSuppressor()

    def emit(record: logging.LogRecord) -> None:
        # Route the record to the writer's own handlers (the queue handler on
        # the root is intentionally skipped to avoid recursion).
        if file_handler is not None and record.levelno >= file_handler.level:
            file_handler.emit(record)
        if record.levelno >= console.level:
            console.emit(record)
        if record.levelno >= console_errors.level:
            console_errors.emit(record)

    while True:
        try:
            record = log_q.get(timeout=0.5)
        except queue.Empty:
            # Idle moment: report any repeat counts whose window closed
            # without a next occurrence to carry the summary.
            for summary in suppressor.flush():
                emit(summary)
            continue
        for out in suppressor.process(record):
            emit(out)
