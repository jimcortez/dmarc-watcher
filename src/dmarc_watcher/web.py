"""Web pages, actions and the hourly background task."""

import asyncio
import contextlib
import logging
import sqlite3
import time
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from prometheus_client import start_http_server
from starlette.types import ASGIApp, Receive, Scope, Send

from . import alerts, queries
from .auth import ProxyHeaderAuth
from .config import Config
from .db import init_db, open_db
from .ingest import AlreadyRunning, run_cycle
from .metrics import build_registry

log = logging.getLogger(__name__)

HERE = Path(__file__).parent
PAGE_SIZE = 50
RANGES = (7, 30, 90)
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def _format_time(value: int | None, pattern: str = "%Y-%m-%d %H:%M") -> str:
    return datetime.fromtimestamp(value, UTC).strftime(pattern) if value else "never"


def _percent(part: int, whole: int) -> str:
    """Rounded down, so 99.96% never shows as 100%."""
    if not whole:
        return "–"
    tenths = part * 1000 // whole
    return f"{tenths // 10}%" if tenths % 10 == 0 else f"{tenths / 10}%"


templates = Jinja2Templates(directory=HERE / "templates")
templates.env.filters["time"] = _format_time
templates.env.filters["day"] = lambda value: _format_time(value, "%Y-%m-%d")
templates.env.filters["number"] = lambda value: f"{value:,}"
templates.env.globals.update(percent=_percent, rules=alerts.RULES, ranges=RANGES)


class BasePath:
    """Serve the app under a path such as /dmarc.

    Proxies may pass the prefix on or strip it. Either way, everything after this sees the
    full path, and root_path tells the router which part to skip. Requests without the
    prefix also cover the container's own health check.
    """

    def __init__(self, app: ASGIApp, base_path: str) -> None:
        self.app = app
        self.base_path = base_path

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in ("http", "websocket"):
            path = scope["path"]
            if path == self.base_path:
                path += "/"
            elif not path.startswith(self.base_path + "/"):
                path = self.base_path + path
            scope = {**scope, "path": path, "root_path": self.base_path}
        await self.app(scope, receive, send)


async def _poll_forever(config: Config) -> None:
    while True:
        try:
            await asyncio.to_thread(run_cycle, config)
        except AlreadyRunning:
            pass
        except Exception:  # for example, a full disk: log it and try again next time
            log.exception("Poll cycle crashed")
        await asyncio.sleep(config.poll_interval_minutes * 60)


def create_app(config: Config, *, background: bool = True) -> FastAPI:
    config.check_web()

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        init_db(config.database_path, int(time.time()))
        if not background:
            yield
            return
        server = None
        if config.metrics_port:
            server, _ = start_http_server(config.metrics_port, registry=build_registry(config))
        app.state.poller = asyncio.create_task(_poll_forever(config))
        try:
            yield
        finally:
            app.state.poller.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await app.state.poller
            if server:
                server.shutdown()
                server.server_close()

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers[name] = value
        if request.url.path.startswith(config.base_path + "/static/"):
            response.headers["Cache-Control"] = "no-cache"
        return response

    # The last one added runs first: fix the path, then check the login before anything is served.
    app.add_middleware(ProxyHeaderAuth, config=config)
    if config.base_path:
        app.add_middleware(BasePath, base_path=config.base_path)

    def database() -> Iterator[sqlite3.Connection]:
        # Handlers may run on a different thread than this dependency, so open here
        # with a connection that isn't tied to one thread.
        conn = sqlite3.connect(
            config.database_path, timeout=30, isolation_level=None, check_same_thread=False
        )
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    Db = Annotated[sqlite3.Connection, Depends(database)]

    def scope(domain: str = "", days: int = 30) -> dict[str, Any]:
        if domain not in config.monitored_domains:
            domain = ""
        if days not in RANGES:
            days = 30
        return {
            "domain": domain,
            "days": days,
            "since": queries.range_start(days, int(time.time())),
        }

    Filters = Annotated[dict[str, Any], Depends(scope)]
    Page = Annotated[int, Query(ge=1, le=100_000)]

    def same_site(request: Request) -> None:
        # Browsers only let our own pages send a custom header, which blocks
        # cross-site requests that ride on the user's proxy login.
        if request.headers.get("X-Requested-With") != "dmarc-watcher":
            raise HTTPException(403, "Missing X-Requested-With header")

    def render(request: Request, name: str, conn: sqlite3.Connection, **values: Any) -> Any:
        values.update(
            base=config.base_path,
            user=request.state.user,
            domains=config.monitored_domains,
            poll=queries.poll_status(conn),
        )
        return templates.TemplateResponse(request, name, values)

    def page_of(rows: list[Any], page: int) -> dict[str, Any]:
        """Callers fetch one extra row to learn whether there's a next page."""
        return {"rows": rows[:PAGE_SIZE], "page": page, "has_next": len(rows) > PAGE_SIZE}

    @app.get("/healthz")
    async def healthz(request: Request) -> JSONResponse:
        try:
            with open_db(config.database_path) as conn:
                conn.execute("SELECT 1 FROM state").fetchone()
            poller = getattr(request.app.state, "poller", None)
            healthy = poller is None or not poller.done()
        except sqlite3.Error:
            healthy = False
        return JSONResponse({"status": "up" if healthy else "down"}, 200 if healthy else 503)

    @app.get("/", response_class=HTMLResponse)
    def overview(request: Request, conn: Db, scope: Filters) -> Any:
        domain, since, days = scope["domain"], scope["since"], scope["days"]
        found = [a for a in queries.open_alerts(conn) if not domain or a["domain"] in (domain, "")]
        return render(
            request,
            "overview.html",
            conn,
            **scope,
            alerts=[a for a in found if a["acked_at"] is None],
            acked=[a for a in found if a["acked_at"] is not None],
            totals=queries.totals(conn, domain, since),
            daily=queries.daily(conn, domain, since, days),
            sources=queries.sources(conn, config, domain, since, limit=8),
            policies=queries.latest_policies(conn, config, domain),
        )

    @app.get("/sources", response_class=HTMLResponse)
    def sources(request: Request, conn: Db, scope: Filters) -> Any:
        return render(
            request,
            "sources.html",
            conn,
            **scope,
            sources=queries.sources(conn, config, scope["domain"], scope["since"]),
            ips=queries.source_ips(conn, scope["domain"], scope["since"]),
        )

    @app.get("/reports", response_class=HTMLResponse)
    def reports(request: Request, conn: Db, scope: Filters, page: Page = 1) -> Any:
        rows = queries.reports(
            conn, scope["domain"], scope["since"], PAGE_SIZE + 1, (page - 1) * PAGE_SIZE
        )
        return render(request, "reports.html", conn, **scope, **page_of(rows, page))

    @app.get("/reports/{report_id}", response_class=HTMLResponse)
    def report(request: Request, conn: Db, report_id: int) -> Any:
        detail = queries.report_detail(conn, report_id)
        if detail is None:
            raise HTTPException(404, "Report not found")
        return render(request, "report.html", conn, report=detail)

    @app.get("/emails", response_class=HTMLResponse)
    def emails(request: Request, conn: Db, page: Page = 1) -> Any:
        rows = queries.emails(conn, PAGE_SIZE + 1, (page - 1) * PAGE_SIZE)
        return render(request, "emails.html", conn, **page_of(rows, page))

    @app.post("/api/poll", dependencies=[Depends(same_site)])
    def poll_now() -> Any:
        try:
            result = run_cycle(config)
        except AlreadyRunning:
            raise HTTPException(409, "A check is already running") from None
        return {"ok": result.ok, "processed": result.processed, "error": result.error}

    @app.post("/api/alerts/{alert_id}/acknowledge", dependencies=[Depends(same_site)])
    def acknowledge(request: Request, conn: Db, alert_id: int) -> Any:
        if not alerts.acknowledge(conn, alert_id, request.state.user, int(time.time())):
            raise HTTPException(404, "No open alert with that ID")
        return {"ok": True}

    return app
