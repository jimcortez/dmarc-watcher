"""Read-only queries shared by the web pages and the metrics endpoint."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any

from .alerts import known_senders
from .config import Config
from .db import get_int, get_state

Row = dict[str, Any]

# Shared filter: pass domain="" for all domains.
TOTALS = """
    COALESCE(SUM(count), 0) AS messages,
    COALESCE(SUM(count * dmarc_pass), 0) AS passed,
    COALESCE(SUM(count * spf_aligned), 0) AS spf,
    COALESCE(SUM(count * dkim_aligned), 0) AS dkim,
    COALESCE(SUM(CASE WHEN disposition = 'quarantine' THEN count END), 0) AS quarantined,
    COALESCE(SUM(CASE WHEN disposition = 'reject' THEN count END), 0) AS rejected
"""
SCOPE = "(:domain = '' OR domain = :domain) AND begin_at >= :since"


def range_start(days: int, now: int) -> int:
    """Midnight UTC at the start of a range of `days` days that includes today."""
    today = datetime.fromtimestamp(now, UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    return int((today - timedelta(days=days - 1)).timestamp())


def totals(conn: sqlite3.Connection, domain: str, since: int) -> Row:
    sql = f"SELECT {TOTALS} FROM records WHERE {SCOPE}"  # noqa: S608 - constants only
    return dict(conn.execute(sql, {"domain": domain, "since": since}).fetchone())


def daily(conn: sqlite3.Connection, domain: str, since: int, days: int) -> list[Row]:
    """One row per day, including days with no mail."""
    sql = f"""
        SELECT date(begin_at, 'unixepoch') AS day, {TOTALS}
        FROM records WHERE {SCOPE} GROUP BY day
    """  # noqa: S608
    found = {r["day"]: dict(r) for r in conn.execute(sql, {"domain": domain, "since": since})}
    start = datetime.fromtimestamp(since, UTC)
    empty = {"messages": 0, "passed": 0, "spf": 0, "dkim": 0, "quarantined": 0, "rejected": 0}
    result = []
    for offset in range(days):
        day = (start + timedelta(days=offset)).strftime("%Y-%m-%d")
        row = found.get(day, {"day": day, **empty})
        row["failed"] = row["messages"] - row["passed"]
        row["accepted"] = row["messages"] - row["quarantined"] - row["rejected"]
        result.append(row)
    return result


def sources(
    conn: sqlite3.Connection, config: Config, domain: str, since: int, limit: int = -1
) -> list[Row]:
    sql = f"""
        SELECT domain, sender, COUNT(DISTINCT source_ip) AS ip_count,
               MAX(end_at) AS last_seen, {TOTALS}
        FROM records WHERE {SCOPE}
        GROUP BY domain, sender ORDER BY messages DESC, sender LIMIT :limit
    """  # noqa: S608
    known = known_senders(conn, config)
    params = {"domain": domain, "since": since, "limit": limit}
    return [
        {**dict(r), "known": (r["domain"], r["sender"]) in known} for r in conn.execute(sql, params)
    ]


def source_ips(conn: sqlite3.Connection, domain: str, since: int) -> dict[tuple, list[Row]]:
    sql = f"""
        SELECT domain, sender, source_ip, MAX(reverse_dns) AS reverse_dns,
               MAX(as_name) AS as_name, MAX(country) AS country, {TOTALS}
        FROM records WHERE {SCOPE}
        GROUP BY domain, sender, source_ip ORDER BY messages DESC
    """  # noqa: S608
    result: dict[tuple, list[Row]] = {}
    for row in conn.execute(sql, {"domain": domain, "since": since}):
        result.setdefault((row["domain"], row["sender"]), []).append(dict(row))
    return result


def latest_policies(conn: sqlite3.Connection, config: Config, domain: str) -> list[Row]:
    """The most recently reported policy for each monitored domain."""
    result = []
    for name in config.monitored_domains:
        if domain and name != domain:
            continue
        row = conn.execute(
            """
            SELECT policy, end_at, metadata_json FROM reports WHERE domain = ?
            ORDER BY policy_domain = domain DESC, end_at DESC, id DESC LIMIT 1
            """,
            (name,),
        ).fetchone()
        result.append(
            {
                "domain": name,
                "policy": row["policy"] if row else None,
                "as_of": row["end_at"] if row else None,
            }
        )
    return result


def reports(
    conn: sqlite3.Connection, domain: str, since: int, limit: int, offset: int
) -> list[Row]:
    rows = conn.execute(
        """
        SELECT r.id, r.reporter, r.policy_domain, r.begin_at, r.end_at, r.policy, e.labels,
               COALESCE(SUM(c.count), 0) AS messages,
               COALESCE(SUM(c.count * c.dmarc_pass), 0) AS passed,
               COALESCE(SUM(CASE WHEN c.disposition = 'quarantine' THEN c.count END), 0)
                   AS quarantined,
               COALESCE(SUM(CASE WHEN c.disposition = 'reject' THEN c.count END), 0) AS rejected
        FROM reports r JOIN emails e ON e.id = r.email_id
        LEFT JOIN records c ON c.report_id = r.id
        WHERE (:domain = '' OR r.domain = :domain) AND r.end_at >= :since
        GROUP BY r.id ORDER BY r.end_at DESC, r.id DESC LIMIT :limit OFFSET :offset
        """,
        {"domain": domain, "since": since, "limit": limit, "offset": offset},
    )
    return [{**dict(r), "flags": suspicious_labels(r["labels"])} for r in rows]


def report_detail(conn: sqlite3.Connection, report_id: int) -> Row | None:
    row = conn.execute(
        """
        SELECT r.*, e.labels, e.sender AS email_sender, e.received_at
        FROM reports r JOIN emails e ON e.id = r.email_id WHERE r.id = ?
        """,
        (report_id,),
    ).fetchone()
    if row is None:
        return None
    records = [
        {**dict(r), "overrides": json.loads(r["override_json"]), "auth": json.loads(r["auth_json"])}
        for r in conn.execute(
            "SELECT * FROM records WHERE report_id = ? ORDER BY count DESC, id", (report_id,)
        )
    ]
    return {
        **dict(row),
        "metadata": json.loads(row["metadata_json"]),
        "flags": suspicious_labels(row["labels"]),
        "records": records,
    }


def emails(conn: sqlite3.Connection, limit: int, offset: int) -> list[Row]:
    rows = conn.execute(
        """
        SELECT e.*, r.id AS report_row FROM emails e LEFT JOIN reports r ON r.email_id = e.id
        ORDER BY e.received_at DESC, e.id DESC LIMIT ? OFFSET ?
        """,
        (limit, offset),
    )
    return [{**dict(r), "flags": suspicious_labels(r["labels"])} for r in rows]


def open_alerts(conn: sqlite3.Connection) -> list[Row]:
    """Open alerts: not acknowledged first, then the most severe."""
    return [
        dict(r)
        for r in conn.execute(
            """
            SELECT * FROM alerts WHERE resolved_at IS NULL
            ORDER BY acked_at IS NOT NULL, severity != 'critical', last_seen DESC, id
            """
        )
    ]


def poll_status(conn: sqlite3.Connection) -> Row:
    return {
        "last_poll_at": get_int(conn, "last_poll_at"),
        "ok": get_state(conn, "last_poll_ok") == "1",
        "processed": get_int(conn, "last_poll_processed") or 0,
        "error": get_state(conn, "last_poll_error"),
        "last_success_at": get_int(conn, "last_success_at"),
        "duration": float(get_state(conn, "last_poll_duration", "0")),
        "errors": get_int(conn, "poll_errors") or 0,
    }


def suspicious_labels(labels: str) -> list[str]:
    return [label for label in labels.split(",") if label in ("spam", "unauthenticated")]
