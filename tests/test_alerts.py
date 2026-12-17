import time

import pytest

from dmarc_watcher.alerts import acknowledge, evaluate
from dmarc_watcher.db import set_state
from dmarc_watcher.ingest import run_cycle
from dmarc_watcher.queries import open_alerts
from make_reports import DAY, GOOGLE_IP, OTHER_IP, record, report_mail

NOW = int(time.time())
TODAY = NOW // DAY * DAY
FAIL = {"spf": "fail", "dkim": "fail"}


@pytest.fixture
def load(config, conn, mailbox):
    def load(*records, age=1, config=config):
        name = f"m{len(mailbox.mails)}"
        mailbox.add(name, report_mail(records, begin=TODAY - age * DAY, report_id=name))
        assert run_cycle(config, mailbox).ok
        return [(a["rule"], a["count"]) for a in open_alerts(conn)]

    return load


def test_passing_mail_raises_nothing(load):
    assert load(record(count=50)) == []


def test_known_sender_blocked(load):
    load(record(), age=2)
    assert load(record(count=2, disposition="quarantine", **FAIL)) == [("mail_blocked", 2)]


def test_passing_mail_that_is_still_blocked(load):
    assert load(record(ip=OTHER_IP, spf="fail", disposition="reject")) == [("mail_blocked", 1)]


def test_known_sender_failing_but_delivered(load):
    load(record(), age=2)
    assert load(record(count=2, **FAIL)) == [("known_sender_failing", 2)]


def test_aligned_dkim_alone_does_not_make_a_sender_known(load):
    load(record(spf="fail"), age=2)
    assert load(record(count=10, **FAIL)) == [("unknown_source_failing", 10)]


def test_known_senders_setting(load, make_config, conn, config):
    load(record(ip=GOOGLE_IP, count=1, **FAIL))
    sender = conn.execute("SELECT sender FROM records").fetchone()[0]
    evaluate(conn, make_config(KNOWN_SENDERS=sender.upper()), NOW)
    assert [a["rule"] for a in open_alerts(conn)] == ["known_sender_failing"]


def test_spoofing_threshold(load):
    assert load(record(ip=OTHER_IP, count=9, disposition="reject", **FAIL)) == []
    assert load(record(ip=OTHER_IP, count=1, disposition="reject", **FAIL)) == [
        ("unknown_source_failing", 10)
    ]


def test_old_mail_raises_nothing_and_alerts_resolve(load, conn, config):
    load(record(), age=1)
    assert load(record(**FAIL), age=20) == []
    assert load(record(**FAIL)) == [("known_sender_failing", 1)]
    set_state(conn, last_success_at=NOW + 9 * DAY)
    evaluate(conn, config, NOW + 9 * DAY)
    assert [a["rule"] for a in open_alerts(conn)] == ["reports_missing"]


def test_acknowledge_and_reopen(load, conn, config):
    load(record(), age=3)
    load(record(**FAIL), age=2)
    alert_id = open_alerts(conn)[0]["id"]
    assert acknowledge(conn, alert_id, "jo", NOW)
    evaluate(conn, config, NOW)
    assert open_alerts(conn)[0]["acked_by"] == "jo"
    load(record(**FAIL), age=1)
    assert open_alerts(conn)[0]["acked_at"] is None
    assert not acknowledge(conn, 999, "jo", NOW)


def test_missing_reports_and_failing_polls(conn, config):
    evaluate(conn, config, NOW + 60)
    assert open_alerts(conn) == []
    evaluate(conn, config, NOW + 4 * 3600)
    assert [a["rule"] for a in open_alerts(conn)] == ["polling_failing"]
    evaluate(conn, config, NOW + 4 * DAY)
    assert {a["rule"] for a in open_alerts(conn)} == {"polling_failing", "reports_missing"}
