"""Alert rules and their stored state (open, acknowledged, resolved)."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from .config import Config
from .db import get_int, transaction

WINDOW_SECONDS = 7 * 86400

# rule -> (severity, title)
RULES = {
    "mail_blocked": ("critical", "Your mail was quarantined or rejected"),
    "known_sender_failing": ("warning", "Known sender is failing DMARC"),
    "unknown_source_failing": ("warning", "Possible spoofing"),
    "reports_missing": ("warning", "No recent DMARC reports"),
    "polling_failing": ("critical", "Inbox checks are failing"),
}


@dataclass(frozen=True)
class Finding:
    rule: str
    domain: str
    source: str
    message: str
    first_seen: int
    last_seen: int
    count: int = 0
    last_record_id: int = 0


def known_senders(conn: sqlite3.Connection, config: Config) -> set[tuple[str, str]]:
    """(domain, sender) pairs that are configured, or have passed with aligned SPF.

    Aligned DKIM alone doesn't count, because forwarders can pass that way.
    """
    known = set()
    for row in conn.execute(
        """
        SELECT DISTINCT domain, sender, base_domain, as_domain, 0 AS passed FROM records
        UNION ALL
        SELECT DISTINCT domain, sender, NULL, NULL, 1 FROM records WHERE spf_aligned = 1
        """
    ):
        names = {(row[key] or "").casefold() for key in ("sender", "base_domain", "as_domain")}
        if row["passed"] or names & config.known_senders:
            known.add((row["domain"], row["sender"]))
    return known


def _record_findings(conn: sqlite3.Connection, config: Config, now: int) -> list[Finding]:
    known = known_senders(conn, config)
    groups: dict[tuple[str, str, str], list[sqlite3.Row]] = {}
    for row in conn.execute(
        """
        SELECT domain, sender, dmarc_pass, disposition != 'none' AS blocked,
               SUM(count) AS total, MIN(begin_at) AS first_seen, MAX(end_at) AS last_seen,
               MAX(id) AS last_id
        FROM records
        WHERE end_at >= ? AND count > 0 AND (dmarc_pass = 0 OR disposition != 'none')
        GROUP BY domain, sender, dmarc_pass, blocked
        """,
        (now - WINDOW_SECONDS,),
    ):
        is_known = (row["domain"], row["sender"]) in known
        if row["blocked"] and (is_known or row["dmarc_pass"]):
            rule = "mail_blocked"
        elif is_known:
            rule = "known_sender_failing"
        else:
            rule = "unknown_source_failing"
        groups.setdefault((rule, row["domain"], row["sender"]), []).append(row)

    findings = []
    for (rule, domain, sender), rows in groups.items():
        total = sum(r["total"] for r in rows)
        if rule == "unknown_source_failing" and total < config.spoof_threshold:
            continue
        text = {
            "mail_blocked": f"Messages from {sender} were quarantined or rejected",
            "known_sender_failing": f"{sender} failed DMARC, but the mail was delivered",
            "unknown_source_failing": f"{sender} sent mail as {domain} that failed DMARC",
        }[rule]
        findings.append(
            Finding(
                rule,
                domain,
                sender,
                text,
                first_seen=min(r["first_seen"] for r in rows),
                last_seen=max(r["last_seen"] for r in rows),
                count=total,
                last_record_id=max(r["last_id"] for r in rows),
            )
        )
    return findings


def _health_findings(conn: sqlite3.Connection, config: Config, now: int) -> list[Finding]:
    started = get_int(conn, "started_at") or now
    findings = []
    for domain in config.monitored_domains:
        latest = conn.execute(
            "SELECT MAX(end_at) FROM reports WHERE domain = ?", (domain,)
        ).fetchone()[0]
        if now - (latest or started) > config.stale_report_days * 86400:
            text = (
                f"No report has covered the last {config.stale_report_days} days"
                if latest
                else "No report has ever arrived"
            )
            findings.append(
                Finding("reports_missing", domain, "", text + ". Check Gmail forwarding.", now, now)
            )
    last_success = get_int(conn, "last_success_at") or started
    if now - last_success > 3 * config.poll_interval_minutes * 60:
        findings.append(
            Finding("polling_failing", "", "", "No inbox check has fully succeeded", now, now)
        )
    return findings


def evaluate(conn: sqlite3.Connection, config: Config, now: int) -> None:
    """Open, update, reopen and resolve alerts to match the current data."""
    with transaction(conn):
        findings = _record_findings(conn, config, now) + _health_findings(conn, config, now)
        existing = {
            (r["rule"], r["domain"], r["source"]): r for r in conn.execute("SELECT * FROM alerts")
        }
        active = set()
        for f in findings:
            key = (f.rule, f.domain, f.source)
            active.add(key)
            old = existing.get(key)
            first_seen, acked = f.first_seen, False
            if old is not None and old["resolved_at"] is None:
                first_seen = min(old["first_seen"], f.first_seen)
                acked = old["acked_at"] is not None and f.last_record_id <= old["acked_record_id"]
            conn.execute(
                """
                INSERT INTO alerts (rule, domain, source, severity, message, count, first_seen,
                                    last_seen, last_record_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (rule, domain, source) DO UPDATE SET
                    severity = excluded.severity, message = excluded.message,
                    count = excluded.count, first_seen = excluded.first_seen,
                    last_seen = excluded.last_seen, last_record_id = excluded.last_record_id,
                    resolved_at = NULL
                """,
                (
                    f.rule,
                    f.domain,
                    f.source,
                    RULES[f.rule][0],
                    f.message,
                    f.count,
                    first_seen,
                    f.last_seen,
                    f.last_record_id,
                ),
            )
            if old is not None and not acked:
                _clear_ack(conn, old["id"])
        for key, old in existing.items():
            if key not in active and old["resolved_at"] is None:
                conn.execute("UPDATE alerts SET resolved_at = ? WHERE id = ?", (now, old["id"]))
                _clear_ack(conn, old["id"])


def _clear_ack(conn: sqlite3.Connection, alert_id: int) -> None:
    conn.execute(
        "UPDATE alerts SET acked_at = NULL, acked_by = NULL, acked_record_id = NULL WHERE id = ?",
        (alert_id,),
    )


def acknowledge(conn: sqlite3.Connection, alert_id: int, user: str, now: int) -> bool:
    cursor = conn.execute(
        """
        UPDATE alerts SET acked_at = ?, acked_by = ?, acked_record_id = last_record_id
        WHERE id = ? AND resolved_at IS NULL
        """,
        (now, user, alert_id),
    )
    return cursor.rowcount > 0
