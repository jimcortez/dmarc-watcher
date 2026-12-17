import gzip
import time

import pytest

from dmarc_watcher import parser
from make_reports import DAY, OTHER_IP, mail, record, report_mail, xml, zipped

BEGIN = 1_781_481_600  # 2026-06-15 00:00 UTC


@pytest.mark.parametrize(
    "raw",
    [
        mail(gzip.compress(xml([record(count=3)], begin=BEGIN))),
        mail(zipped(xml([record(count=3)], begin=BEGIN)), "a!example.com!1!2.zip"),
        mail(xml([record(count=3)], begin=BEGIN), "a!example.com!1!2.xml"),
    ],
    ids=["gzip", "zip", "xml"],
)
def test_attachment_formats(raw):
    report = parser.parse_email(raw, dns_lookups=False)
    assert (report.reporter, report.report_id) == ("google.com", "r1")
    assert (report.policy_domain, report.policy) == ("example.com", "quarantine")
    assert [r["count"] for r in report.records] == [3]
    assert report.records[0]["dmarc_pass"] is True


@pytest.mark.parametrize("zone", ["UTC", "America/Los_Angeles", "Asia/Tokyo"])
def test_times_are_utc_in_any_system_timezone(monkeypatch, zone):
    monkeypatch.setenv("TZ", zone)
    time.tzset()
    try:
        report = parser.parse_email(report_mail(begin=BEGIN), dns_lookups=False)
    finally:
        monkeypatch.undo()
        time.tzset()
    assert (report.begin_at, report.end_at) == (BEGIN, BEGIN + DAY - 1)
    assert report.records[0]["begin_at"] == BEGIN


def test_long_report_keeps_its_total():
    raw = report_mail([record(count=100)], begin=BEGIN, end=BEGIN + 3 * DAY - 1)
    records = parser.parse_email(raw, dns_lookups=False).records
    assert len(records) == 3
    assert sum(r["count"] for r in records) == 100


def test_result_is_dmarc_alignment_and_disposition_is_kept():
    raw = report_mail(
        [record(ip=OTHER_IP, spf="fail", dkim="fail", disposition="reject"), record(spf="fail")],
        begin=BEGIN,
    )
    failed, passed = parser.parse_email(raw, dns_lookups=False).records
    assert (failed["dmarc_pass"], failed["disposition"]) == (False, "reject")
    assert (passed["dmarc_pass"], passed["spf_aligned"]) == (True, False)


def test_unknown_disposition():
    assert parser._disposition("pass") == "none"
    assert parser._disposition("<b>") == "other"


def test_broken_report():
    with pytest.raises(parser.BadReport):
        parser.parse_email(mail(b"\x1f\x8bnot really gzip"), dns_lookups=False)


def test_entity_attack_is_rejected():
    bomb = b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY b "c">]><feedback>&b;</feedback>'
    with pytest.raises(parser.BadReport):
        parser.parse_email(mail(gzip.compress(bomb)), dns_lookups=False)


@pytest.mark.parametrize(
    "raw",
    [
        mail(subject="Gmail Forwarding Confirmation"),
        mail(zipped(b"hi"), "photos.zip", "Holiday"),
        b"\xff\xfe garbage",
        b"",
    ],
)
def test_ordinary_mail(raw):
    with pytest.raises(parser.NotAReport):
        parser.parse_email(raw, dns_lookups=False)


def test_tls_report():
    body = (
        b'{"organization-name":"G","date-range":{"start-datetime":"2026-06-15T00:00:00Z",'
        b'"end-datetime":"2026-06-15T23:59:59Z"},"contact-info":"a@b.c","report-id":"1",'
        b'"policies":[{"policy":{"policy-type":"sts","policy-domain":"example.com"},'
        b'"summary":{"total-successful-session-count":1,"total-failure-session-count":0}}]}'
    )
    raw = mail(gzip.compress(body), "a!example.com!1!2.json.gz")
    assert parser.parse_email(raw, dns_lookups=False) == parser.OtherReport(
        "smtp_tls", "example.com"
    )


EMPTY_RECORD = (
    "<record><row><source_ip></source_ip><count>0</count><policy_evaluated><disposition>"
    "</disposition><dkim></dkim><spf></spf></policy_evaluated></row><identifiers><header_from>"
    "</header_from></identifiers><auth_results><spf><domain></domain><result></result></spf>"
    "</auth_results></record>"
)


def test_report_for_a_day_without_mail():
    content = xml([EMPTY_RECORD], begin=BEGIN, org="wp.pl")
    for report in (
        parser.parse_email(mail(zipped(content), "wp.pl!a!1!2.xml.zip"), dns_lookups=False),
        parser.parse_file(content, dns_lookups=False),
    ):
        assert (report.reporter, report.begin_at, report.records) == ("wp.pl", BEGIN, [])


def test_missing_ip_with_messages_is_still_an_error():
    content = xml([EMPTY_RECORD.replace("<count>0", "<count>5")], begin=BEGIN)
    with pytest.raises(parser.BadReport):
        parser.parse_email(mail(gzip.compress(content)), dns_lookups=False)
