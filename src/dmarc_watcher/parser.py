"""Turns a raw email or report file into plain data, using parsedmarc."""

from __future__ import annotations

import email
import email.policy
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import parsedmarc

REPORT_TYPES = {
    "message/feedback-report",
    "application/tlsrpt+json",
    "application/tlsrpt+gzip",
}
# Standard report file name: receiver!domain!begin!end.xml.gz
REPORT_FILENAME = re.compile(r"^[^!]+![^!]+!\d+!\d+.*\.(xml|zip|gz|json)$", re.IGNORECASE)
REPORT_SUBJECT = re.compile(r"report domain:|\bdmarc\b.*\breport\b", re.IGNORECASE)
REPORT_EXTENSION = re.compile(r"\.(xml|zip|gz|json)$", re.IGNORECASE)
# Some receivers (wp.pl, o2.pl) report a day without mail as one record with no IP and count 0.
RECORD = re.compile(r"<record>.*?</record>", re.DOTALL)
EMPTY_IP = re.compile(r"<source_ip>\s*</source_ip>|<source_ip\s*/>")
ZERO_COUNT = re.compile(r"<count>\s*0\s*</count>")


class NotAReport(Exception):
    """The email isn't a DMARC or TLS report."""


class BadReport(Exception):
    """The email looks like a report but can't be parsed."""


@dataclass(frozen=True)
class Aggregate:
    reporter: str
    report_id: str
    policy_domain: str
    begin_at: int
    end_at: int
    policy: str
    metadata: dict[str, Any]
    records: list[dict[str, Any]] = field(repr=False)


@dataclass(frozen=True)
class OtherReport:
    kind: str  # "failure" or "smtp_tls"
    domain: str


def _options(dns_lookups: bool) -> dict[str, Any]:
    return {
        "offline": not dns_lookups,
        "always_use_local_files": True,
        "strip_attachment_payloads": True,
    }


def parse_email(raw: bytes, *, dns_lookups: bool) -> Aggregate | OtherReport:
    try:
        parsed = parsedmarc.parse_report_email(raw, **_options(dns_lookups))
        return _convert(parsed)
    except Exception as e:  # any failure on untrusted input must only affect this email
        empty = _parse_empty_report(_attachments(raw), dns_lookups)
        if empty:
            return empty
        if looks_like_report(raw):
            raise BadReport(_short(e)) from e
        raise NotAReport("No DMARC or TLS report found") from e


def parse_file(content: bytes, *, dns_lookups: bool) -> Aggregate | OtherReport:
    """Parse an .eml file or a bare .xml, .gz or .zip report."""
    try:
        return _convert(parsedmarc.parse_report_file(content, **_options(dns_lookups)))
    except Exception as e:
        empty = _parse_empty_report([content, *_attachments(content)], dns_lookups)
        if empty:
            return empty
        raise BadReport(_short(e)) from e


def _attachments(raw: bytes) -> list[bytes]:
    try:
        parts = email.message_from_bytes(raw, policy=email.policy.compat32).walk()
        return [p.get_payload(decode=True) or b"" for p in parts if p.get_filename()]
    except Exception:
        return []


def _parse_empty_report(candidates: list[bytes], dns_lookups: bool) -> Aggregate | None:
    """Parse a report whose only record is an empty placeholder, which parsedmarc rejects."""
    for content in candidates:
        try:
            xml = parsedmarc.extract_report(content)
            records = RECORD.findall(xml)
            if len(records) != 1:
                continue
            if not (EMPTY_IP.search(records[0]) and ZERO_COUNT.search(records[0])):
                continue
            # parsedmarc skips bad records when there are several, but fails on a single
            # one. Repeating it keeps all of parsedmarc's other checks and leaves no records.
            report = parsedmarc.parse_aggregate_report_xml(
                xml.replace(records[0], records[0] * 2),
                offline=not dns_lookups,
                always_use_local_files=True,
            )
            return _convert({"report_type": "aggregate", "report": report})
        except Exception:  # noqa: S112 - the caller reports the original error
            continue
    return None


def looks_like_report(raw: bytes) -> bool:
    try:
        message = email.message_from_bytes(raw, policy=email.policy.compat32)
        subject = str(
            email.header.make_header(email.header.decode_header(message.get("Subject", "")))
        )
        subject_matches = bool(REPORT_SUBJECT.search(subject))
        for part in message.walk():
            if part.get_content_type() in REPORT_TYPES:
                return True
            filename = part.get_filename() or ""
            if REPORT_FILENAME.search(filename):
                return True
            if REPORT_EXTENSION.search(filename) and (
                subject_matches or "dmarc" in filename.lower()
            ):
                return True
    except Exception:  # malformed headers: treat as ordinary mail
        return False
    return False


def _short(error: Exception) -> str:
    return " ".join(str(error).split())[:500] or type(error).__name__


TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def _utc_epoch(value: str) -> int:
    """Convert a record time. parsedmarc gives these in UTC."""
    return int(datetime.strptime(value, TIME_FORMAT).replace(tzinfo=UTC).timestamp())


def _local_epoch(value: str) -> int:
    """Convert a report header time. parsedmarc gives these in the system's local time."""
    return int(datetime.strptime(value, TIME_FORMAT).timestamp())


def _disposition(value: str | None) -> str:
    value = (value or "none").lower()
    if value in ("none", "quarantine", "reject"):
        return value
    # RFC 9990 reports may use "pass" for mail that passed DMARC.
    return "none" if value == "pass" else "other"


def _convert(parsed: Any) -> Aggregate | OtherReport:
    report = parsed["report"]
    if parsed["report_type"] == "failure":
        return OtherReport("failure", report.get("reported_domain") or "")
    if parsed["report_type"] == "smtp_tls":
        domains = {p.get("policy_domain", "") for p in report.get("policies", [])}
        return OtherReport("smtp_tls", ", ".join(sorted(filter(None, domains)))[:500])

    metadata = report["report_metadata"]
    policy = report["policy_published"]
    return Aggregate(
        reporter=metadata["org_name"] or metadata["org_email"] or "unknown",
        report_id=metadata["report_id"],
        policy_domain=policy["domain"].lower().rstrip("."),
        begin_at=_local_epoch(metadata["begin_date"]),
        end_at=_local_epoch(metadata["end_date"]),
        policy=policy["p"] or "none",
        metadata={"report": metadata, "policy": policy},
        records=[_record(r) for r in report["records"]],
    )


def _record(record: dict[str, Any]) -> dict[str, Any]:
    source = record["source"]
    sender = (
        source.get("name")
        or source.get("base_domain")
        or source.get("as_domain")
        or source.get("as_name")
        or source["ip_address"]
    )
    return {
        "begin_at": _utc_epoch(record["interval_begin"]),
        "end_at": _utc_epoch(record["interval_end"]),
        "source_ip": source["ip_address"],
        "sender": sender,
        "reverse_dns": source.get("reverse_dns"),
        "base_domain": source.get("base_domain"),
        "as_name": source.get("as_name"),
        "as_domain": source.get("as_domain"),
        "country": source.get("country"),
        "count": record["count"],
        "disposition": _disposition(record["policy_evaluated"]["disposition"]),
        "spf_aligned": record["alignment"]["spf"],
        "dkim_aligned": record["alignment"]["dkim"],
        "dmarc_pass": record["alignment"]["dmarc"],
        "header_from": record["identifiers"]["header_from"],
        "envelope_from": record["identifiers"]["envelope_from"],
        "overrides": record["policy_evaluated"]["policy_override_reasons"],
        "auth": record["auth_results"],
    }
