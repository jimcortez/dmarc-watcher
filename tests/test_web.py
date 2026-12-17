import re
import time

import pytest
from fastapi.testclient import TestClient
from prometheus_client import generate_latest

from dmarc_watcher.ingest import run_cycle
from dmarc_watcher.metrics import build_registry
from dmarc_watcher.web import _percent, create_app
from make_reports import DAY, OTHER_IP, mail, record, report_mail

PROXY = ("10.0.0.5", 1234)
USER = {"Remote-User": "jo"}
BEGIN = int(time.time()) // DAY * DAY - DAY
PAGES = ["/", "/sources", "/reports", "/reports/1", "/emails"]


@pytest.fixture
def client(config):
    with TestClient(create_app(config, background=False), client=PROXY, headers=USER) as client:
        yield client


@pytest.fixture
def loaded(config, mailbox):
    mailbox.add(
        "a",
        report_mail(
            [
                record(count=20),
                record(ip=OTHER_IP, count=12, spf="fail", dkim="fail", disposition="reject"),
            ],
            begin=BEGIN,
            org="<script>alert(1)</script>",
        ),
        labels=("received", "unauthenticated"),
    )
    mailbox.add("b", mail(subject="Hello"))
    run_cycle(config, mailbox)


@pytest.mark.parametrize("path", [p for p in PAGES if p != "/reports/1"])
def test_empty_pages(client, path):
    assert client.get(path).status_code == 200


@pytest.mark.parametrize("path", PAGES)
def test_pages_escape_report_content(client, loaded, path):
    response = client.get(path, params={"days": 7, "domain": "example.com"})
    assert response.status_code == 200
    assert "<script>alert" not in response.text
    assert "script-src 'self'" in response.headers["content-security-policy"]


def test_page_content(client, loaded):
    assert "Possible spoofing" in client.get("/").text
    reports = client.get("/reports").text
    assert "&lt;script&gt;" in reports
    assert "Sender not authenticated" in reports
    assert client.get("/reports/99").status_code == 404
    assert client.get("/?days=12&domain=nope").status_code == 200


def test_actions_need_the_custom_header(client, loaded):
    assert client.post("/api/alerts/1/acknowledge").status_code == 403
    assert client.post("/api/poll").status_code == 403
    ours = {"X-Requested-With": "dmarc-watcher"}
    assert client.post("/api/alerts/1/acknowledge", headers=ours).status_code == 200
    assert "Acknowledged by jo" in client.get("/").text
    assert client.post("/api/poll", headers=ours).json()["ok"] is False  # no API key


@pytest.mark.parametrize(
    ("peer", "headers", "expected"),
    [
        (PROXY, USER, 200),
        (("::ffff:10.0.0.5", 1), USER, 200),
        (PROXY, {}, 401),
        (PROXY, {"Remote-User": " "}, 401),
        (PROXY, [("Remote-User", "jo"), ("Remote-User", "admin")], 401),
        (("192.168.1.9", 1), USER, 401),
        (("192.168.1.9", 1), {**USER, "X-Forwarded-For": "10.0.0.5"}, 401),
    ],
)
def test_login(config, peer, headers, expected):
    with TestClient(create_app(config, background=False), client=peer) as client:
        for path in ("/", "/static/style.css"):
            assert client.get(path, headers=headers).status_code == expected
        assert client.get("/healthz").json() == {"status": "up"}


def test_allowed_users(make_config):
    app = create_app(make_config(ALLOWED_USERS="sam, kim"), background=False)
    with TestClient(app, client=PROXY) as client:
        assert client.get("/", headers=USER).status_code == 403
        assert client.get("/", headers={"Remote-User": "kim"}).status_code == 200


@pytest.mark.parametrize("prefix", ["/dmarc/x", ""], ids=["kept", "stripped"])
def test_base_path(make_config, loaded, prefix):
    app = create_app(make_config(BASE_PATH="/dmarc/x"), background=False)
    with TestClient(app, client=PROXY, headers=USER, follow_redirects=False) as client:
        for path in PAGES:
            page = client.get(prefix + path)
            assert page.status_code == 200
            assert page.text.count('aria-current="page"') == 1
            links = re.findall(r'(?:href|src|data-post)="(/[^"]*)"', page.text)
            assert links
            assert all(link.startswith("/dmarc/x/") for link in links)
        static = client.get(prefix + "/static/app.js")
        assert static.status_code == 200
        assert static.headers["cache-control"] == "no-cache"
        slash = client.get(prefix + "/sources/")
        assert slash.headers["location"].endswith("/dmarc/x/sources")
        ours = {"X-Requested-With": "dmarc-watcher"}
        assert client.post(prefix + "/api/alerts/1/acknowledge", headers=ours).status_code == 200


def test_base_path_login(make_config):
    app = create_app(make_config(BASE_PATH="/dmarc"), background=False)
    with TestClient(app, client=PROXY) as client:
        for path in ("/dmarc", "/dmarc/", "/", "/dmarc/static/app.js", "/dmarc/dmarc/healthz"):
            assert client.get(path).status_code == 401
        for path in ("/healthz", "/dmarc/healthz"):
            assert client.get(path).json() == {"status": "up"}
        assert client.get("/dmarc", headers=USER, follow_redirects=False).status_code == 200
        assert client.get("/dmarcish", headers=USER).status_code == 404


def test_metrics_match_database(config, loaded):
    text = generate_latest(build_registry(config)).decode()
    for line in [
        'dmarc_emails_total{status="ingested"} 1.0',
        'dmarc_emails_total{status="ignored"} 1.0',
        'dmarc_emails_total{status="parse_error"} 0.0',
        'dmarc_reports_total{domain="example.com"} 1.0',
        'dmarc_messages_total{disposition="none",domain="example.com",result="pass"} 20.0',
        'dmarc_messages_total{disposition="reject",domain="example.com",result="fail"} 12.0',
        'dmarc_messages_total{disposition="quarantine",domain="example.com",result="fail"} 0.0',
        'dmarc_alignment_total{domain="example.com",mechanism="spf",result="pass"} 20.0',
        "dmarc_poll_errors_total 0.0",
    ]:
        assert line in text
    assert 'rule="unknown_source_failing",severity="warning"} 1.0' in text
    assert OTHER_IP not in text
    assert "script" not in text


def test_percent_never_rounds_up():
    assert _percent(9999, 10000) == "99.9%"
    assert _percent(1, 1) == "100%"
    assert _percent(0, 0) == "–"
