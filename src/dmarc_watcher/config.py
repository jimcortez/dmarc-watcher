"""Settings, read from environment variables and checked at startup."""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


# First path segments the app uses itself. A base path starting with one of these would be
# ambiguous when the proxy strips it.
APP_PATHS = {"api", "emails", "healthz", "reports", "sources", "static"}


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Config:
    monitored_domains: tuple[str, ...]
    agentmail_api_key: str = field(default="", repr=False)
    agentmail_inbox: str = ""
    database_path: Path = Path("data/dmarc.sqlite3")
    poll_interval_minutes: int = 60
    dns_lookups: bool = True
    known_senders: frozenset[str] = frozenset()
    spoof_threshold: int = 10
    stale_report_days: int = 3
    auth_mode: str = "header"
    auth_header: str = "Remote-User"
    trusted_proxies: tuple[Network, ...] = ()
    allowed_users: frozenset[str] = frozenset()
    host: str = "0.0.0.0"  # noqa: S104 - runs in a container, auth restricts access
    port: int = 8080
    base_path: str = ""  # "" or "/some/path", never with a trailing slash
    metrics_port: int = 9108

    def monitored_domain_for(self, domain: str) -> str | None:
        """Return the monitored domain that covers `domain` (itself or a parent)."""
        domain = domain.lower().rstrip(".")
        matches = [d for d in self.monitored_domains if domain == d or domain.endswith("." + d)]
        return max(matches, key=len, default=None)

    def check_web(self) -> None:
        """Checks that only matter when serving the web UI."""
        if self.auth_mode not in ("header", "none"):
            raise ConfigError("AUTH_MODE must be 'header' or 'none'")
        if self.auth_mode == "header":
            if not self.trusted_proxies:
                raise ConfigError("TRUSTED_PROXIES is required when AUTH_MODE=header")
            if not self.auth_header:
                raise ConfigError("AUTH_HEADER must not be empty")


def _list(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _base_path(value: str) -> str:
    path = value.strip("/")
    if not path:
        return ""
    segments = path.split("/")
    if any(s in (".", "..") or not re.fullmatch(r"[A-Za-z0-9._~-]+", s) for s in segments):
        raise ConfigError(f"BASE_PATH must be a plain path such as /dmarc, got {value!r}")
    if segments[0] in APP_PATHS:
        raise ConfigError(f"BASE_PATH can't start with /{segments[0]}, which the app uses itself")
    return "/" + path


def load_config(env: Mapping[str, str] | None = None) -> Config:
    env = os.environ if env is None else env

    def text(name: str, default: str = "") -> str:
        return env.get(name, "").strip() or default

    def positive(name: str, default: int, minimum: int = 1) -> int:
        raw = text(name, str(default))
        try:
            number = int(raw)
        except ValueError:
            raise ConfigError(f"{name} must be a whole number, got {raw!r}") from None
        if number < minimum:
            raise ConfigError(f"{name} must be at least {minimum}")
        return number

    def boolean(name: str, default: bool) -> bool:
        raw = text(name, str(default)).lower()
        if raw in ("1", "true", "yes", "on"):
            return True
        if raw in ("0", "false", "no", "off"):
            return False
        raise ConfigError(f"{name} must be true or false, got {raw!r}")

    domains = tuple(dict.fromkeys(d.lower().rstrip(".") for d in _list(text("MONITORED_DOMAINS"))))
    if not domains:
        raise ConfigError("MONITORED_DOMAINS is required, for example example.com")
    try:
        proxies = tuple(ipaddress.ip_network(p) for p in _list(text("TRUSTED_PROXIES")))
    except ValueError as e:
        raise ConfigError(f"TRUSTED_PROXIES: {e}") from None

    return Config(
        monitored_domains=domains,
        agentmail_api_key=text("AGENTMAIL_API_KEY"),
        agentmail_inbox=text("AGENTMAIL_INBOX"),
        database_path=Path(text("DATABASE_PATH", "data/dmarc.sqlite3")),
        poll_interval_minutes=positive("POLL_INTERVAL_MINUTES", 60),
        dns_lookups=boolean("DNS_LOOKUPS", True),
        known_senders=frozenset(s.casefold() for s in _list(text("KNOWN_SENDERS"))),
        spoof_threshold=positive("SPOOF_THRESHOLD", 10),
        stale_report_days=positive("STALE_REPORT_DAYS", 3),
        auth_mode=text("AUTH_MODE", "header").lower(),
        auth_header=text("AUTH_HEADER", "Remote-User"),
        trusted_proxies=proxies,
        allowed_users=frozenset(_list(text("ALLOWED_USERS"))),
        host=text("HOST", "0.0.0.0"),  # noqa: S104
        port=positive("PORT", 8080),
        base_path=_base_path(text("BASE_PATH")),
        metrics_port=positive("METRICS_PORT", 9108, minimum=0),
    )
