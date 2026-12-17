"""Login through a header set by a trusted reverse proxy."""

from __future__ import annotations

import ipaddress

from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from .config import Config

PUBLIC_PATH = "/healthz"


class ProxyHeaderAuth:
    """Accept a request only if it comes directly from a trusted proxy and names a user.

    The address checked is the real socket peer. The server must run with
    proxy_headers=False, or a client could change it with X-Forwarded-For.
    """

    def __init__(self, app: ASGIApp, config: Config) -> None:
        self.app = app
        self.config = config
        self.public_path = config.base_path + PUBLIC_PATH
        self.header = config.auth_header.lower().encode("latin-1")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan" or scope.get("path") == self.public_path:
            await self.app(scope, receive, send)
            return
        if self.config.auth_mode == "none":
            user = "local"
        else:
            user = self._user(scope)
            if user is None:
                await PlainTextResponse("Unauthorized", 401)(scope, receive, send)
                return
            if self.config.allowed_users and user not in self.config.allowed_users:
                await PlainTextResponse("Forbidden", 403)(scope, receive, send)
                return
        scope.setdefault("state", {})["user"] = user
        await self.app(scope, receive, send)

    def _user(self, scope: Scope) -> str | None:
        if not self._trusted(scope.get("client")):
            return None
        values = [value for name, value in scope["headers"] if name == self.header]
        # More than one value means the proxy passed through a copy sent by the client.
        if len(values) != 1:
            return None
        return values[0].decode("latin-1").strip() or None

    def _trusted(self, client: tuple[str, int] | None) -> bool:
        if not client:
            return False
        try:
            address = ipaddress.ip_address(client[0])
        except ValueError:
            return False
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return any(address in network for network in self.config.trusted_proxies)
