import time
from types import SimpleNamespace

import httpx
import pytest
from agentmail.core.api_error import ApiError

from dmarc_watcher import ingest, mailbox
from dmarc_watcher.db import get_int
from dmarc_watcher.ingest import ingest_file, run_cycle
from dmarc_watcher.mailbox import AgentMailbox, MessageError, TemporaryError
from make_reports import DAY, mail, record, report_mail, xml

BEGIN = int(time.time()) // DAY * DAY - DAY


def statuses(conn):
    return dict(conn.execute("SELECT message_id, status FROM emails").fetchall())


def message_total(conn):
    return conn.execute("SELECT COALESCE(SUM(count), 0) FROM records").fetchone()[0]


def test_outcomes_and_labels(config, conn, mailbox):
    mailbox.add("new", report_mail([record(count=5)], begin=BEGIN))
    mailbox.add("again", report_mail([record(count=5)], begin=BEGIN))
    mailbox.add("foreign", report_mail(begin=BEGIN, domain="other.org"))
    mailbox.add("plain", mail(subject="Hello"))
    mailbox.add("broken", mail(b"\x1f\x8bbroken"))
    result = run_cycle(config, mailbox)
    assert (result.ok, result.processed) == (True, 5)
    assert statuses(conn) == {
        "new": "ingested",
        "again": "duplicate",
        "foreign": "ignored",
        "plain": "ignored",
        "broken": "parse_error",
    }
    assert mailbox.read == ["new", "again"]
    assert message_total(conn) == 5

    assert run_cycle(config, mailbox).processed == 0
    assert message_total(conn) == 5
    assert mailbox.after[0] is None
    assert mailbox.after[1] == pytest.approx(time.time() - 2 * DAY, abs=10)


def test_temporary_download_failure_is_retried(config, conn, mailbox):
    mailbox.add("a", report_mail(begin=BEGIN))
    mailbox.add("b", report_mail(begin=BEGIN, report_id="r2"))
    mailbox.download_errors["a"] = TemporaryError("down")
    for _ in range(8):  # more than MAX_ATTEMPTS: an outage must never lose mail
        assert not run_cycle(config, mailbox).ok
    assert statuses(conn) == {"b": "ingested"}
    assert get_int(conn, "last_success_at") is None
    mailbox.download_errors.clear()
    assert run_cycle(config, mailbox).ok
    assert statuses(conn)["a"] == "ingested"


def test_message_error_gives_up_after_five_attempts(config, conn, mailbox):
    mailbox.add("a", b"")
    mailbox.download_errors["a"] = MessageError("gone")
    results = [run_cycle(config, mailbox).ok for _ in range(6)]
    assert results == [False] * 4 + [True, True]
    assert statuses(conn) == {"a": "fetch_error"}


def test_label_failure_is_retried_without_counting_twice(config, conn, mailbox):
    mailbox.add("a", report_mail([record(count=5)], begin=BEGIN))
    mailbox.read_error = TemporaryError("down")
    assert not run_cycle(config, mailbox).ok
    mailbox.read_error = None
    result = run_cycle(config, mailbox)
    assert (result.ok, result.processed) == (True, 0)
    assert mailbox.read == ["a"]
    assert message_total(conn) == 5


def test_listing_failure_and_missing_key_are_reported(config, conn, mailbox):
    mailbox.list_error = TemporaryError("AgentMail returned HTTP 401")
    assert "401" in run_cycle(config, mailbox).error
    assert "AGENTMAIL_API_KEY" in run_cycle(config).error
    assert get_int(conn, "poll_errors") == 2


def test_cycles_do_not_overlap(config, mailbox):
    with ingest._cycle_lock, pytest.raises(ingest.AlreadyRunning):
        run_cycle(config, mailbox)
    assert run_cycle(config, mailbox).ok


def test_ingest_file(config, conn, tmp_path):
    path = tmp_path / "report.xml"
    path.write_bytes(xml([record()], begin=BEGIN))
    assert ingest_file(config, path) == "ingested"
    assert ingest_file(config, path) == "duplicate"
    assert conn.execute("SELECT SUM(label_pending) FROM emails").fetchone()[0] == 0


class FakeMessages:
    def __init__(self):
        self.calls = []

    def list(self, inbox, **options):
        self.calls.append(options)
        first = options["page_token"] is None
        item = SimpleNamespace(
            message_id="1" if first else "2",
            from_="a@b.c",
            subject=None,
            timestamp=mailbox.datetime.fromtimestamp(5, mailbox.UTC),
            labels=["received"],
        )
        return SimpleNamespace(messages=[item], next_page_token="next" if first else None)

    def update(self, *args, **options):
        raise ApiError(status_code=options.pop("status", self.status))


def test_agentmail_paging_and_error_mapping():
    box = AgentMailbox("key", "inbox@agentmail.to")
    box._messages = fake = FakeMessages()
    assert [m.message_id for m in box.list_messages(100)] == ["1", "2"]
    assert all(c["include_spam"] and c["include_unauthenticated"] for c in fake.calls)
    for status, expected in [(404, MessageError), (403, TemporaryError), (429, TemporaryError)]:
        fake.status = status
        with pytest.raises(expected):
            box.mark_read("1")


def test_download_limits(monkeypatch):
    def use(handler):
        client = httpx.Client(transport=httpx.MockTransport(handler))
        monkeypatch.setattr(mailbox.httpx, "stream", client.stream)

    use(lambda request: httpx.Response(200, content=b"x" * 11))
    assert mailbox.fetch_limited("https://cdn.test/a", limit=11) == b"x" * 11
    with pytest.raises(MessageError):
        mailbox.fetch_limited("https://cdn.test/a", limit=10)
    use(lambda request: httpx.Response(503))
    with pytest.raises(TemporaryError):
        mailbox.fetch_limited("https://cdn.test/a")


def test_retry_failed(config, conn, mailbox):
    mailbox.add("a", mail(b"\x1f\x8bbroken"))
    run_cycle(config, mailbox)
    mailbox.add("a", report_mail(begin=BEGIN))
    assert run_cycle(config, mailbox).processed == 0
    assert run_cycle(config, mailbox, retry_failed=True).processed == 1
    assert mailbox.after[-1] is None
    assert statuses(conn) == {"a": "ingested"}
    assert mailbox.read == ["a"]
