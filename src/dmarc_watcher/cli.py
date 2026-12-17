"""Command line: serve, poll-once, ingest-file."""

from __future__ import annotations

import argparse
import logging
import sys
import time
from pathlib import Path

from .config import ConfigError, load_config
from .db import init_db
from .ingest import ingest_file, run_cycle


def main() -> None:
    cli = argparse.ArgumentParser(prog="dmarc-watcher")
    commands = cli.add_subparsers(dest="command", required=True)
    commands.add_parser("serve", help="run the dashboard, metrics and hourly inbox check")
    poll = commands.add_parser("poll-once", help="check the inbox once and exit")
    poll.add_argument(
        "--retry-failed", action="store_true", help="also retry emails that failed before"
    )
    files = commands.add_parser("ingest-file", help="import .eml, .xml, .gz or .zip reports")
    files.add_argument("paths", nargs="+", type=Path)
    args = cli.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    # These log signed download URLs and details of received mail.
    for noisy in ("httpx", "httpcore", "parsedmarc"):
        logging.getLogger(noisy).setLevel(logging.ERROR)

    try:
        config = load_config()
        if args.command == "serve":
            serve(config)
            return
    except ConfigError as e:
        sys.exit(f"Configuration error: {e}")

    init_db(config.database_path, int(time.time()))
    if args.command == "poll-once":
        result = run_cycle(config, retry_failed=args.retry_failed)
        print(f"Processed {result.processed} new emails")
        if not result.ok:
            sys.exit(f"Check failed: {result.error}")
        return

    failed = False
    for path in args.paths:
        try:
            status = ingest_file(config, path)
        except OSError as e:
            status = f"error: {e.strerror}"
        failed |= status.startswith("error") or status == "parse_error"
        print(f"{path}: {status}")
    sys.exit(int(failed))


def serve(config) -> None:
    import uvicorn

    from .web import create_app

    # proxy_headers=False keeps the real peer address, which the login check relies on.
    uvicorn.run(
        create_app(config),
        host=config.host,
        port=config.port,
        proxy_headers=False,
        server_header=False,
        log_config=None,
    )
