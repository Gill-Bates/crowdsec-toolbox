#!/usr/bin/env python3
#
# crowdsec-abuse-reporter/app/outbox.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Durable spool for metrics points the backend has not accepted yet.

Binds the opaque-record queue of ``gillbates-tsdb-sqlite`` to its own database
file next to the main one. The points are control data: each line is exactly what
was or will be sent to the backend, and replaying a line is idempotent because
its timestamp is part of the backend's dedup keys.
"""

import sqlite3
import threading
import time

from gillbates_sqlite_toolkit import SqliteToolkitError
from gillbates_tsdb_sqlite import StoreOptions, TsdbError, TsdbStore, open_store

from app import database

from .logger import TAGS, print_database_error, print_log

__all__ = [
    "OutboxError",
    "ack_metric_points",
    "average_metric_point_bytes",
    "close_outbox",
    "count_metric_points",
    "import_legacy_points",
    "load_metric_points",
    "outbox_path",
    "prune_metric_outbox",
    "spool_metric_points",
]

OUTBOX_FILENAME = "metrics-outbox.db"
_US_PER_DAY = 86_400_000_000
_IMPORT_CHUNK = 10_000
_ERRORS = (TsdbError, SqliteToolkitError, sqlite3.Error, OSError)

_lock = threading.Lock()
_store: TsdbStore | None = None
_store_path: str | None = None


class OutboxError(Exception):
    """The metrics outbox could not be read or written."""


def outbox_path() -> str:
    """Return the outbox file, a sibling of the main database."""
    return str(database.DB_PATH.with_name(OUTBOX_FILENAME))


def _now_us() -> int:
    return time.time_ns() // 1000


def _store_clock_us() -> int:
    # Looks _now_us up per call, so a patched clock also reaches an already open store.
    return _now_us()


def _get_store() -> TsdbStore:
    """Return the open store, reopening it when the database path changed."""
    global _store, _store_path
    path = outbox_path()
    with _lock:
        if _store is not None and _store_path != path:
            _close_locked()
        if _store is None:
            # The store lives for the whole process; sync FULL keeps spooled points crash-safe.
            _store = open_store(path, options=StoreOptions(clock_us=_store_clock_us))
            _store_path = path
        return _store


def _close_locked() -> None:
    global _store, _store_path
    store, _store, _store_path = _store, None, None
    if store is not None:
        store.close()


def close_outbox() -> None:
    """Close the store; the next call opens it again."""
    with _lock:
        _close_locked()


def spool_metric_points(lines: list[str]) -> bool:
    """Append metrics points to the outbox before any backend write is attempted.

    Returns False when the points could not be persisted, which is the only case
    where a subsequent write failure still loses them.
    """
    if not lines:
        return True
    try:
        _get_store().enqueue_records([line.encode() for line in lines])
    except _ERRORS as e:
        print_database_error(0, f"Failed to spool {len(lines)} metrics point(s): {e}")
        return False
    return True


def load_metric_points(limit: int) -> list[tuple[int, str]]:
    """Return up to *limit* spooled points as (seq, line), oldest first.

    Raises:
        OutboxError: The outbox could not be read. An unreadable spool must
            not look like an empty one to the delivery path.
    """
    if limit <= 0:
        return []
    try:
        records = _get_store().read_records(limit)
    except _ERRORS as e:
        print_database_error(0, f"Failed to read the metrics outbox: {e}")
        raise OutboxError(str(e)) from e
    return [(record.seq, record.payload.decode()) for record in records]


def ack_metric_points(up_to_seq: int) -> int:
    """Remove the acknowledged prefix of the outbox. Returns the rows deleted."""
    try:
        return _get_store().ack_records(up_to_seq)
    except _ERRORS as e:
        # The points are already in the backend; a failure here only means they
        # will be sent once more on the next run, which dedup collapses.
        print_database_error(0, f"Failed to clear the acknowledged outbox rows: {e}")
        return 0


def count_metric_points() -> int:
    """Return the number of points currently waiting in the outbox."""
    try:
        return _get_store().record_stats().rows
    except _ERRORS as e:
        print_database_error(0, f"Failed to count the metrics outbox: {e}")
        raise OutboxError(str(e)) from e


def average_metric_point_bytes() -> int | None:
    """Return the mean size of a spooled point in bytes, or None when the outbox is empty or unreadable."""
    try:
        stats = _get_store().record_stats()
    except _ERRORS:
        return None
    return stats.payload_bytes // stats.rows if stats.rows else None


def prune_metric_outbox(max_rows: int, max_age_days: int) -> int:
    """Drop the oldest spooled points beyond the configured bounds.

    A prolonged backend outage must not grow the database without limit. Oldest
    rows go first, as they are the least useful. Either bound is disabled
    with 0.
    """
    try:
        dropped = _get_store().trim_records(
            max_rows=max_rows if max_rows > 0 else None,
            max_age_us=max_age_days * _US_PER_DAY if max_age_days > 0 else None,
        )
    except _ERRORS as e:
        print_database_error(0, f"Failed to prune the metrics outbox: {e}")
        return 0
    if dropped:
        print_log(
            "WARNING",
            TAGS["WARNING"],
            f"Dropped {dropped} metrics point(s) from the outbox "
            f"(limits: {max_rows} rows, {max_age_days} days) — the backend was "
            f"unreachable for too long",
        )
    return dropped


def import_legacy_points(conn: sqlite3.Connection) -> None:
    """Move the rows of the former ``metrics_outbox`` table into the outbox, then drop the table.

    A failure keeps the table, so no point is lost and the next start tries again.
    """
    try:
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='metrics_outbox'").fetchone() is None:
            return
        lines = [row[0] for row in conn.execute("SELECT line FROM metrics_outbox ORDER BY id")]
        store = _get_store()
        for start in range(0, len(lines), _IMPORT_CHUNK):
            store.enqueue_records([line.encode() for line in lines[start : start + _IMPORT_CHUNK]])
        conn.execute("DROP TABLE metrics_outbox")
        conn.commit()
    except _ERRORS as e:
        conn.rollback()
        print_database_error(0, f"Failed to move the legacy metrics outbox into {OUTBOX_FILENAME}: {e}")
        return
    if lines:
        print_log("INFO", TAGS["INFO"], f"Moved {len(lines)} spooled metrics point(s) into {OUTBOX_FILENAME}")
