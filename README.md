# dmarc-watcher

Reads the DMARC reports that arrive in an [AgentMail](https://agentmail.to) inbox, stores them in SQLite, and shows how mail sent from your domains is doing. It has a dashboard with alerts and a Prometheus endpoint, and runs as one small container.

**What it can't show:** DMARC reports cover SPF, DKIM and DMARC results and what the receiver did under your policy (nothing, quarantine or reject). Mail that passes DMARC but is filtered as spam for its content or sender reputation doesn't appear in them.

## Quick start with Docker

This runs the published image on your own computer, without a login and reachable only from that computer.

1. Forward your DMARC reports to an AgentMail inbox. If Gmail does the forwarding, its confirmation email goes to that inbox.
2. Create a file named `.env`:

   ```
   MONITORED_DOMAINS=example.com
   AGENTMAIL_INBOX=your-inbox@agentmail.to
   AGENTMAIL_API_KEY=your-key
   ```

3. Start the container, then open <http://localhost:8080>:

   ```
   docker run -d --name dmarc-watcher --restart unless-stopped \
     --env-file .env -e AUTH_MODE=none \
     -p 127.0.0.1:8080:8080 -v dmarc-data:/data \
     ghcr.io/jimcortez/dmarc-watcher:latest
   ```

   If port 8080 is taken, use another one, such as `-p 127.0.0.1:8090:8080`. Keep the `127.0.0.1`: with `AUTH_MODE=none`, anyone who can reach the port can use the dashboard.

The inbox is checked at startup and then every hour. The API key must be able to read and update messages. If it is a restricted key, it may also need `label_spam_read` and `label_unauthenticated_read`, because forwarded mail can end up in those groups.

Useful commands:

```
docker logs dmarc-watcher                                         # what the last checks did
docker exec dmarc-watcher dmarc-watcher poll-once                 # check the inbox now
docker exec dmarc-watcher dmarc-watcher poll-once --retry-failed  # also retry failed emails

# Import reports you already have, from a folder named "reports"
docker run --rm --env-file .env -v dmarc-data:/data -v "$PWD/reports:/reports:ro" \
  --entrypoint sh ghcr.io/jimcortez/dmarc-watcher:latest -c 'dmarc-watcher ingest-file /reports/*'
```

To update, run `docker pull ghcr.io/jimcortez/dmarc-watcher:latest`, remove the container with `docker rm -f dmarc-watcher`, and start it again as in step 3. Your data stays in the `dmarc-data` volume.

## Deploy with Docker Compose behind a reverse proxy

You need only two files on the server, `compose.yaml` and `.env`:

```
curl -O https://raw.githubusercontent.com/jimcortez/dmarc-watcher/main/compose.yaml
curl -o .env https://raw.githubusercontent.com/jimcortez/dmarc-watcher/main/.env.example
```

`compose.yaml` publishes no ports. The container joins a Docker network that your proxy is already on, named `proxy` unless you set `PROXY_NETWORK`.

1. Fill in `.env`. Give the proxy a fixed address on that network, and set `TRUSTED_PROXIES` to that address, for example `172.20.0.2/32`.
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

### Serve it under a path

To use an address such as `https://example.com/dmarc/` instead of a separate host name, set `BASE_PATH=/dmarc` in `.env` and send that path to the container. The proxy can keep the prefix or strip it; both work. The path can't start with a name the app uses itself: `api`, `emails`, `healthz`, `reports`, `sources` or `static`.

The login rules above still apply. These examples use Authelia and keep the prefix.

Traefik, as labels on the `dmarc-watcher` service:

```yaml
labels:
  - traefik.enable=true
  - traefik.docker.network=proxy
  - traefik.http.routers.dmarc.rule=Host(`example.com`) && (Path(`/dmarc`) || PathPrefix(`/dmarc/`))
  - traefik.http.routers.dmarc.middlewares=dmarc-auth
  - traefik.http.services.dmarc.loadbalancer.server.port=8080
  - traefik.http.middlewares.dmarc-auth.forwardauth.address=http://authelia:9091/api/authz/forward-auth
  - traefik.http.middlewares.dmarc-auth.forwardauth.authResponseHeaders=Remote-User
```

nginx, where `/internal/authelia/authz` is your existing Authelia `auth_request` location:

```
location = /dmarc { return 301 /dmarc/; }
location /dmarc/ {
    auth_request /internal/authelia/authz;
    auth_request_set $user $upstream_http_remote_user;
    proxy_set_header Remote-User $user;
    proxy_set_header Host $http_host;
    proxy_pass http://dmarc-watcher:8080;
}
```

Other apps on the same host name share a browser origin with the dashboard, so their scripts can read it and use its buttons as the logged-in user. Use a separate host name if you don't trust them.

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
| `BASE_PATH` | | Path to serve the dashboard under, such as `/dmarc` |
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

With Compose: `docker compose exec dmarc-watcher dmarc-watcher poll-once`.

To back up the database while the app runs, use SQLite's backup rather than copying the file, which can miss recent data:

```
docker exec dmarc-watcher python -c "import sqlite3; sqlite3.connect('/data/dmarc.sqlite3').backup(sqlite3.connect('/data/backup.sqlite3'))"
docker cp dmarc-watcher:/data/backup.sqlite3 .
```

## Development

```
uv sync
uv run pytest
uv run ruff check .
uv run python tests/make_reports.py samples/    # synthetic reports to import
docker compose -f compose.local.yaml up --build  # run your local code in Docker
```

## Image versions

Images for amd64 and arm64 are at `ghcr.io/jimcortez/dmarc-watcher`.

| Tag | Contents |
|---|---|
| `0.1.0` | Exactly that release |
| `0.1` | The newest 0.1 release |
| `latest` | The newest commit on `main`, which may not be released yet |
| `sha-<commit>` | One specific commit |

GitHub Actions tests and publishes them on every push to `main` and every `v*` tag. With `compose.yaml`, choose a version by setting `IMAGE_TAG` in `.env`.

## License

[MIT](LICENSE). The bundled Chart.js is also MIT licensed, see [its license](src/dmarc_watcher/static/chart.LICENSE.md).
