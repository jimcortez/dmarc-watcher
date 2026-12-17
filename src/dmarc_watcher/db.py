"""SQLite connection, schema and small state helpers. All times are UTC epoch seconds."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

# Each entry upgrades the schema by one version. Only ever append to this list.
MIGRATIONS = [
    """
    CREATE TABLE emails (
        id INTEGER PRIMARY KEY,
        message_id TEXT NOT NULL UNIQUE,
        sender TEXT NOT NULL DEFAULT '',
        subject TEXT NOT NULL DEFAULT '',
        received_at INTEGER,
        labels TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '',
        attempts INTEGER NOT NULL DEFAULT 0,
        label_pending INTEGER NOT NULL DEFAULT 0,
        processed_at INTEGER NOT NULL
    );
    CREATE INDEX emails_received ON emails (received_at);
    CREATE INDEX emails_label_pending ON emails (id) WHERE label_pending = 1;

    CREATE TABLE reports (
        id INTEGER PRIMARY KEY,
        email_id INTEGER NOT NULL REFERENCES emails (id),
        reporter TEXT NOT NULL,
        report_id TEXT NOT NULL,
        domain TEXT NOT NULL,
        policy_domain TEXT NOT NULL,
        begin_at INTEGER NOT NULL,
        end_at INTEGER NOT NULL,
        policy TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        UNIQUE (reporter, report_id, policy_domain, begin_at)
    );
    CREATE INDEX reports_domain_end ON reports (domain, end_at);

    CREATE TABLE records (
        id INTEGER PRIMARY KEY,
        report_id INTEGER NOT NULL REFERENCES reports (id),
        domain TEXT NOT NULL,
        begin_at INTEGER NOT NULL,
        end_at INTEGER NOT NULL,
        source_ip TEXT NOT NULL,
        sender TEXT NOT NULL,
        reverse_dns TEXT,
        base_domain TEXT,
        as_name TEXT,
        as_domain TEXT,
        country TEXT,
        count INTEGER NOT NULL,
        disposition TEXT NOT NULL,
        spf_aligned INTEGER NOT NULL,
        dkim_aligned INTEGER NOT NULL,
        dmarc_pass INTEGER NOT NULL,
        header_from TEXT,
        envelope_from TEXT,
        override_json TEXT NOT NULL,
        auth_json TEXT NOT NULL
    );
    CREATE INDEX records_report ON records (report_id);
    CREATE INDEX records_domain_begin ON records (domain, begin_at);
    CREATE INDEX records_sender ON records (domain, sender);

    CREATE TABLE alerts (
        id INTEGER PRIMARY KEY,
        rule TEXT NOT NULL,
        domain TEXT NOT NULL,
        source TEXT NOT NULL,
        severity TEXT NOT NULL,
        message TEXT NOT NULL,
        count INTEGER NOT NULL DEFAULT 0,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        last_record_id INTEGER NOT NULL DEFAULT 0,
        acked_record_id INTEGER,
        acked_at INTEGER,
        acked_by TEXT,
        resolved_at INTEGER,
        UNIQUE (rule, domain, source)
    );

    CREATE TABLE state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    """,
]


def connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def open_db(path: Path) -> Iterator[sqlite3.Connection]:
    conn = connect(path)
    try:
        yield conn
    finally:
        conn.close()


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[None]:
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")


def init_db(path: Path, now: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open_db(path) as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        with transaction(conn):
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version > len(MIGRATIONS):
                raise RuntimeError("The database was created by a newer version of dmarc-watcher")
            for number, script in enumerate(MIGRATIONS[version:], start=version + 1):
                # Not executescript(): it would commit the open transaction.
                for statement in script.split(";"):
                    if statement.strip():
                        conn.execute(statement)
                conn.execute(f"PRAGMA user_version = {number}")
            conn.execute(
                "INSERT OR IGNORE INTO state (key, value) VALUES ('started_at', ?)", (str(now),)
            )


def get_state(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    row = conn.execute("SELECT value FROM state WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def get_int(conn: sqlite3.Connection, key: str) -> int | None:
    value = get_state(conn, key)
    return int(value) if value else None


def set_state(conn: sqlite3.Connection, **values: object) -> None:
    conn.executemany(
        "INSERT INTO state (key, value) VALUES (?, ?)"
        " ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        [(key, str(value)) for key, value in values.items()],
    )
