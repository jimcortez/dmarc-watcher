"""One poll cycle: find new emails, store their reports, mark them as read."""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from . import alerts, parser
from .config import Config
from .db import get_int, open_db, set_state, transaction
from .mailbox import AgentMailbox, Mailbox, MessageError, MessageInfo, TemporaryError

log = logging.getLogger(__name__)

MAX_ATTEMPTS = 5
OVERLAP_SECONDS = 2 * 86400
LABEL_BATCH = 200
MARK_READ = ("ingested", "duplicate", "other_report")
FINAL_STATUSES = (*MARK_READ, "ignored", "parse_error", "fetch_error")

_cycle_lock = threading.Lock()


class AlreadyRunning(Exception):
    pass


@dataclass
class CycleResult:
    ok: bool
    processed: int
    error: str = ""


def run_cycle(
    config: Config, mailbox: Mailbox | None = None, *, retry_failed: bool = False
) -> CycleResult:
    """Run one cycle, then refresh alerts. Mailbox problems are reported, not raised.

    With retry_failed, list the whole inbox and try emails again that failed before.
    """
    if not _cycle_lock.acquire(blocking=False):
        raise AlreadyRunning
    try:
        started = int(time.time())
        timer = time.monotonic()
        with open_db(config.database_path) as conn:
            if retry_failed:
                conn.execute(
                    "UPDATE emails SET status = 'pending', attempts = 0"
                    " WHERE status IN ('parse_error', 'fetch_error')"
                    " AND message_id NOT LIKE 'file:%'"
                )
            result = _poll(conn, config, mailbox, full_listing=retry_failed)
            with transaction(conn):
                set_state(
                    conn,
                    last_poll_at=started,
                    last_poll_ok=int(result.ok),
                    last_poll_processed=result.processed,
                    last_poll_error=result.error,
                    last_poll_duration=round(time.monotonic() - timer, 3),
                )
                if result.ok:
                    # Also the marker that the next listing starts from.
                    set_state(conn, last_success_at=started)
                else:
                    set_state(conn, poll_errors=(get_int(conn, "poll_errors") or 0) + 1)
            alerts.evaluate(conn, config, int(time.time()))
        log.info("Poll finished: ok=%s processed=%d %s", result.ok, result.processed, result.error)
        return result
    finally:
        _cycle_lock.release()


def _poll(
    conn: sqlite3.Connection, config: Config, mailbox: Mailbox | None, *, full_listing: bool
) -> CycleResult:
    if mailbox is None:
        if not config.agentmail_api_key or not config.agentmail_inbox:
            return CycleResult(False, 0, "AGENTMAIL_API_KEY and AGENTMAIL_INBOX must both be set")
        mailbox = AgentMailbox(config.agentmail_api_key, config.agentmail_inbox)

    last_success = get_int(conn, "last_success_at")
    after = last_success - OVERLAP_SECONDS if last_success and not full_listing else None
    processed = 0
    errors: list[str] = []
    try:
        # Read the whole listing first so paging isn't disturbed by slow processing.
        for info in list(mailbox.list_messages(after)):
            if _is_done(conn, info.message_id):
                continue
            try:
                raw = mailbox.download(info.message_id)
            except TemporaryError as e:
                # Not counted as an attempt, so an outage can't cause mail to be given up on.
                errors.append(str(e))
                continue
            except MessageError as e:
                if not _record_failed_attempt(conn, info, str(e)):
                    errors.append(str(e))
                continue
            store_email(conn, config, info, raw)
            processed += 1
        _sync_labels(conn, mailbox)
    except TemporaryError as e:
        errors.append(str(e))
    except Exception as e:  # keep the hourly loop alive and show the problem
        log.exception("Poll failed")
        errors.append(f"Unexpected error: {type(e).__name__}")

    summary = errors[0] if errors else ""
    if len(errors) > 1:
        summary += f" (and {len(errors) - 1} more)"
    return CycleResult(not errors, processed, summary)


def _is_done(conn: sqlite3.Connection, message_id: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM emails WHERE message_id = ? AND status != 'pending'", (message_id,)
    ).fetchone()
    return row is not None


def _save_email(
    conn: sqlite3.Connection,
    info: MessageInfo,
    status: str,
    detail: str = "",
    *,
    attempts: int = 0,
    label_pending: bool = False,
) -> int:
    row = conn.execute(
        """
        INSERT INTO emails (message_id, sender, subject, received_at, labels, status, detail,
                            attempts, label_pending, processed_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (message_id) DO UPDATE SET
            status = excluded.status, detail = excluded.detail, labels = excluded.labels,
            attempts = excluded.attempts, label_pending = excluded.label_pending,
            processed_at = excluded.processed_at
        RETURNING id
        """,
        (
            info.message_id,
            info.sender[:500],
            info.subject[:500],
            info.received_at,
            ",".join(info.labels),
            status,
            detail[:500],
            attempts,
            int(label_pending),
            int(time.time()),
        ),
    ).fetchall()
    return row[0]["id"]


def _record_failed_attempt(conn: sqlite3.Connection, info: MessageInfo, error: str) -> bool:
    """Count a failure. Returns True once we've given up on the message."""
    with transaction(conn):
        row = conn.execute(
            "SELECT attempts FROM emails WHERE message_id = ?", (info.message_id,)
        ).fetchone()
        attempts = (row["attempts"] if row else 0) + 1
        gave_up = attempts >= MAX_ATTEMPTS
        status = "fetch_error" if gave_up else "pending"
        _save_email(conn, info, status, error, attempts=attempts)
    return gave_up


def store_email(
    conn: sqlite3.Connection,
    config: Config,
    info: MessageInfo,
    raw: bytes,
    *,
    from_file: bool = False,
) -> str:
    """Parse and save one email. Returns its status."""
    parse = parser.parse_file if from_file else parser.parse_email
    report: parser.Aggregate | None = None
    try:
        parsed = parse(raw, dns_lookups=config.dns_lookups)
    except parser.NotAReport as e:
        status, detail = "ignored", str(e)
    except parser.BadReport as e:
        status, detail = "parse_error", str(e)
    else:
        if isinstance(parsed, parser.OtherReport):
            status, detail = "other_report", f"{parsed.kind} report for {parsed.domain}"
        elif config.monitored_domain_for(parsed.policy_domain) is None:
            status, detail = "ignored", f"Domain not monitored: {parsed.policy_domain}"
        else:
            report = parsed
            status, detail = "ingested", ""

    with transaction(conn):
        email_id = _save_email(
            conn, info, status, detail, label_pending=status in MARK_READ and not from_file
        )
        if report and not _save_report(conn, config, email_id, report):
            status = "duplicate"
            conn.execute(
                "UPDATE emails SET status = ?, detail = ? WHERE id = ?",
                (status, f"Already have report {report.report_id}"[:500], email_id),
            )
    return status


def _save_report(
    conn: sqlite3.Connection, config: Config, email_id: int, report: parser.Aggregate
) -> bool:
    """Insert a report and its records. Returns False if we already have it."""
    domain = config.monitored_domain_for(report.policy_domain)
    cursor = conn.execute(
        """
        INSERT INTO reports (email_id, reporter, report_id, domain, policy_domain, begin_at,
                             end_at, policy, metadata_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (reporter, report_id, policy_domain, begin_at) DO NOTHING
        """,
        (
            email_id,
            report.reporter,
            report.report_id,
            domain,
            report.policy_domain,
            report.begin_at,
            report.end_at,
            report.policy,
            json.dumps(report.metadata),
        ),
    )
    if cursor.rowcount == 0:
        return False
    report_row_id = cursor.lastrowid
    conn.executemany(
        """
        INSERT INTO records (report_id, domain, begin_at, end_at, source_ip, sender, reverse_dns,
                             base_domain, as_name, as_domain, country, count, disposition,
                             spf_aligned, dkim_aligned, dmarc_pass, header_from, envelope_from,
                             override_json, auth_json)
        VALUES (:report_id, :domain, :begin_at, :end_at, :source_ip, :sender, :reverse_dns,
                :base_domain, :as_name, :as_domain, :country, :count, :disposition,
                :spf_aligned, :dkim_aligned, :dmarc_pass, :header_from, :envelope_from,
                :override_json, :auth_json)
        """,
        [
            {
                **{k: v for k, v in record.items() if k not in ("overrides", "auth")},
                "report_id": report_row_id,
                "domain": domain,
                "override_json": json.dumps(record["overrides"]),
                "auth_json": json.dumps(record["auth"]),
            }
            for record in report.records
        ],
    )
    return True


def _sync_labels(conn: sqlite3.Connection, mailbox: Mailbox) -> None:
    """Mark stored emails as read. Failures stay pending and are retried next cycle."""
    rows = conn.execute(
        "SELECT id, message_id FROM emails WHERE label_pending = 1 ORDER BY id LIMIT ?",
        (LABEL_BATCH,),
    ).fetchall()
    for row in rows:
        try:
            mailbox.mark_read(row["message_id"])
        except MessageError as e:
            # For example, deleted from the inbox. Retrying won't help.
            log.warning("Could not mark an email as read: %s", e)
        except TemporaryError as e:
            raise TemporaryError(f"Could not mark email as read: {e}") from e
        conn.execute("UPDATE emails SET label_pending = 0 WHERE id = ?", (row["id"],))


def ingest_file(config: Config, path: Path) -> str:
    content = path.read_bytes()
    info = MessageInfo(
        message_id="file:" + hashlib.sha256(content).hexdigest(),
        sender="local file",
        subject=path.name,
        received_at=int(time.time()),
        labels=(),
    )
    with open_db(config.database_path) as conn:
        if _is_done(conn, info.message_id):
            return "duplicate"
        status = store_email(conn, config, info, content, from_file=True)
        alerts.evaluate(conn, config, int(time.time()))
    return status
