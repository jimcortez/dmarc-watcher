"""Prometheus metrics, read from the database on every scrape so they survive restarts."""

from __future__ import annotations

from collections.abc import Iterator

from prometheus_client import CollectorRegistry
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily, Metric
from prometheus_client.registry import Collector

from . import queries
from .alerts import RULES
from .config import Config
from .db import open_db
from .ingest import FINAL_STATUSES

DISPOSITIONS = ("none", "quarantine", "reject", "other")


class DatabaseCollector(Collector):
    """Labels never contain IPs, senders or reporter names.

    Whoever sends a report controls those values, so they could create unlimited series.
    """

    def __init__(self, config: Config) -> None:
        self.config = config

    def describe(self) -> list[Metric]:
        return []  # don't query the database when registering

    def collect(self) -> Iterator[Metric]:
        domains = self.config.monitored_domains
        with open_db(self.config.database_path) as conn:
            conn.execute("BEGIN")  # one consistent snapshot

            # Start every known series at zero so increase() sees the first event.
            by_status = dict.fromkeys(FINAL_STATUSES, 0)
            for status, count in conn.execute(
                "SELECT status, COUNT(*) FROM emails WHERE status != 'pending' GROUP BY status"
            ):
                by_status[status] = count
            emails = CounterMetricFamily(
                "dmarc_emails", "Emails processed, by outcome", labels=["status"]
            )
            for status, count in by_status.items():
                emails.add_metric([status], count)
            yield emails

            counts = dict(conn.execute("SELECT domain, COUNT(*) FROM reports GROUP BY domain"))
            latest = dict(conn.execute("SELECT domain, MAX(end_at) FROM reports GROUP BY domain"))
            reports = CounterMetricFamily(
                "dmarc_reports", "Aggregate reports stored", labels=["domain"]
            )
            last_report = GaugeMetricFamily(
                "dmarc_last_report_timestamp_seconds",
                "End of the period covered by the newest report",
                labels=["domain"],
            )
            for domain in domains:
                reports.add_metric([domain], counts.get(domain, 0))
                if domain in latest:
                    last_report.add_metric([domain], latest[domain])
            yield reports
            yield last_report

            by_result = {
                (domain, result, disposition): 0
                for domain in domains
                for result in ("pass", "fail")
                for disposition in DISPOSITIONS
            }
            by_alignment = {
                (domain, mechanism, result): 0
                for domain in domains
                for mechanism in ("spf", "dkim")
                for result in ("pass", "fail")
            }
            for row in conn.execute(
                """
                SELECT domain, dmarc_pass, spf_aligned, dkim_aligned, disposition,
                       SUM(count) AS total
                FROM records
                GROUP BY domain, dmarc_pass, spf_aligned, dkim_aligned, disposition
                """
            ):
                if row["domain"] not in domains:
                    continue  # no longer monitored
                result = "pass" if row["dmarc_pass"] else "fail"
                by_result[row["domain"], result, row["disposition"]] += row["total"]
                for mechanism in ("spf", "dkim"):
                    aligned = "pass" if row[f"{mechanism}_aligned"] else "fail"
                    by_alignment[row["domain"], mechanism, aligned] += row["total"]
            messages = CounterMetricFamily(
                "dmarc_messages",
                "Messages covered by reports, by DMARC result and receiver action",
                labels=["domain", "result", "disposition"],
            )
            for labels, total in by_result.items():
                messages.add_metric(list(labels), total)
            yield messages
            alignment = CounterMetricFamily(
                "dmarc_alignment",
                "Messages covered by reports, by aligned SPF and DKIM result",
                labels=["domain", "mechanism", "result"],
            )
            for labels, total in by_alignment.items():
                alignment.add_metric(list(labels), total)
            yield alignment

            open_alerts = {
                (domain, rule): 0
                for rule in RULES
                for domain in (("",) if rule == "polling_failing" else domains)
            }
            for alert in queries.open_alerts(conn):
                key = (alert["domain"], alert["rule"])
                if alert["acked_at"] is None and key in open_alerts:
                    open_alerts[key] += 1
            active = GaugeMetricFamily(
                "dmarc_alerts_active",
                "Open alerts that haven't been acknowledged",
                labels=["domain", "rule", "severity"],
            )
            for (domain, rule), count in open_alerts.items():
                active.add_metric([domain, rule, RULES[rule][0]], count)
            yield active

            poll = queries.poll_status(conn)
            conn.execute("COMMIT")

        yield CounterMetricFamily(
            "dmarc_poll_errors", "Inbox checks that failed", value=poll["errors"]
        )
        yield GaugeMetricFamily(
            "dmarc_poll_duration_seconds", "Length of the last inbox check", value=poll["duration"]
        )
        yield GaugeMetricFamily(
            "dmarc_poll_last_success_timestamp_seconds",
            "Time of the last successful inbox check (0 if never)",
            value=poll["last_success_at"] or 0,
        )


def build_registry(config: Config) -> CollectorRegistry:
    registry = CollectorRegistry()
    registry.register(DatabaseCollector(config))
    return registry
