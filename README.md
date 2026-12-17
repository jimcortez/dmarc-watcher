# dmarc-watcher

Reads the DMARC reports that arrive in an [AgentMail](https://agentmail.to) inbox, stores them in SQLite, and shows how mail sent from your domains is doing. It has a dashboard with alerts and a Prometheus endpoint, and runs as one small container.

**What it can't show:** DMARC reports cover SPF, DKIM and DMARC results and what the receiver did under your policy (nothing, quarantine or reject). Mail that passes DMARC but is filtered as spam for its content or sender reputation doesn't appear in them.

## Quick start on your own computer

1. Forward your DMARC reports to an AgentMail inbox. If Gmail does the forwarding, its confirmation email goes to that inbox.
2. Run `cp .env.example .env`, then set `MONITORED_DOMAINS`, `AGENTMAIL_INBOX` and `AGENTMAIL_API_KEY`.
3. Run `docker compose -f compose.local.yaml up --build` and open <http://localhost:8080>. If that port is taken, put `LOCAL_PORT=8090` or similar in front of the command.

The inbox is checked at startup and then every hour. The API key must be able to read and update messages. If it is a restricted key, it may also need `label_spam_read` and `label_unauthenticated_read`, because forwarded mail can end up in those groups.

## Deploy behind a reverse proxy

`compose.yaml` publishes no ports. The container joins a Docker network that your proxy is already on, named `proxy` unless you set `PROXY_NETWORK`.

1. Give the proxy a fixed address on that network, and set `TRUSTED_PROXIES` to that address, for example `172.20.0.2/32`.
2. Make the proxy log users in and **overwrite** the `Remote-User` header on every request. If it passes on a header sent by the client, anyone can choose their own username.
3. Run `docker compose up -d`. To update later, run `docker compose pull` and then `docker compose up -d`.

A request is accepted only if it comes directly from a trusted address and has exactly one non-empty user header. `X-Forwarded-For` is ignored. Trusting the whole network would let every container on it log in as anyone.

Example for Caddy with Authelia:

```
dmarc.example.com {
    forward_auth authelia:9091 {
        uri /api/authz/forward-auth
        copy_headers Remote-User
    }
    reverse_proxy dmarc-watcher:8080
}
```

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `MONITORED_DOMAINS` | required | Comma-separated domains. Reports for other domains are ignored. |
| `AGENTMAIL_INBOX` | | Inbox address |
| `AGENTMAIL_API_KEY` | | API key |
| `POLL_INTERVAL_MINUTES` | `60` | Time between inbox checks |
| `KNOWN_SENDERS` | | Services you send mail with, comma separated, as named on the Sources page |
| `SPOOF_THRESHOLD` | `10` | Failing messages from an unknown source in 7 days that raise an alert |
| `STALE_REPORT_DAYS` | `3` | Days without a report that raise an alert |
| `DNS_LOOKUPS` | `true` | Look up host names of sending IPs, using Cloudflare's public DNS |
| `AUTH_MODE` | `header` | `header`, or `none` for local use |
| `AUTH_HEADER` | `Remote-User` | Header that carries the username |
| `TRUSTED_PROXIES` | required for `header` | Comma-separated addresses or ranges |
| `ALLOWED_USERS` | everyone | Comma-separated usernames |
| `PORT` | `8080` | Web port |
| `METRICS_PORT` | `9108` | Metrics port, or `0` to turn metrics off |
| `DATABASE_PATH` | `/data/dmarc.sqlite3` in Docker | Database file |

## Alerts

| Alert | Severity | Raised when |
|---|---|---|
| Your mail was quarantined or rejected | critical | It came from a known sender, or had passed DMARC |
| Known sender is failing DMARC | warning | The mail was delivered, but SPF or DKIM setup needs fixing |
| Possible spoofing | warning | An unknown source failed DMARC at least `SPOOF_THRESHOLD` times |
| No recent DMARC reports | warning | Nothing covers the last `STALE_REPORT_DAYS` days. Forwarding may have stopped. |
| Inbox checks are failing | critical | No check has succeeded for 3 intervals |

A sender is known if it is in `KNOWN_SENDERS` or has passed DMARC with aligned SPF before. Mail alerts cover the last 7 days and close by themselves. An acknowledged alert reopens if new matching mail is reported.

Anyone can email the inbox, so a report could be forged. Reports whose sender AgentMail couldn't authenticate are marked on the Reports page.

## Prometheus

The metrics port has no login, so don't publish it. Scrape it over the Docker network:

```yaml
scrape_configs:
  - job_name: dmarc-watcher
    static_configs:
      - targets: ["dmarc-watcher:9108"]
```

| Metric | Labels |
|---|---|
| `dmarc_emails_total` | `status` |
| `dmarc_reports_total` | `domain` |
| `dmarc_messages_total` | `domain`, `result`, `disposition` |
| `dmarc_alignment_total` | `domain`, `mechanism`, `result` |
| `dmarc_alerts_active` | `domain`, `rule`, `severity` |
| `dmarc_last_report_timestamp_seconds` | `domain` |
| `dmarc_poll_last_success_timestamp_seconds`, `dmarc_poll_errors_total`, `dmarc_poll_duration_seconds` | |

Message counts go up when a report arrives, usually a day after the mail was sent.

## Commands

```
dmarc-watcher serve                  # dashboard, metrics and hourly check (default)
dmarc-watcher poll-once              # check the inbox once and exit
dmarc-watcher poll-once --retry-failed   # also retry emails that failed before
dmarc-watcher ingest-file FILE...    # import .eml, .xml, .gz or .zip reports
```

In Docker: `docker compose run --rm dmarc-watcher poll-once`.

Back up the database with `sqlite3 dmarc.sqlite3 ".backup copy.sqlite3"`. Copying the file while the app runs can miss recent data.

## Development

```
uv sync
uv run pytest
uv run ruff check .
uv run python tests/make_reports.py samples/    # synthetic reports to import
```

## Container image

GitHub Actions tests every push. Pushes to `main` publish `ghcr.io/jimcortez/dmarc-watcher` for amd64 and arm64, tagged `latest` and `sha-<commit>`. Pushing a tag such as `v1.2.3` publishes `1.2.3` and `1.2`. To pin a version, set `IMAGE_TAG` in `.env`.

## License

[MIT](LICENSE). The bundled Chart.js is also MIT licensed, see [its license](src/dmarc_watcher/static/chart.LICENSE.md).
