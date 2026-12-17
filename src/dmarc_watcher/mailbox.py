"""Thin wrapper around the AgentMail API."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

import httpx
from agentmail import AgentMail
from agentmail.core.api_error import ApiError

MAX_EMAIL_BYTES = 40 * 1024 * 1024
PAGE_SIZE = 100


class TemporaryError(Exception):
    """Worth retrying next cycle: network trouble, rate limits, server or login errors."""


class MessageError(Exception):
    """A problem with one specific message."""


@dataclass(frozen=True)
class MessageInfo:
    message_id: str
    sender: str
    subject: str
    received_at: int
    labels: tuple[str, ...]


class Mailbox(Protocol):
    def list_messages(self, after: int | None) -> Iterator[MessageInfo]: ...
    def download(self, message_id: str) -> bytes: ...
    def mark_read(self, message_id: str) -> None: ...


def _translate(error: Exception) -> Exception:
    if isinstance(error, ApiError):
        status = error.status_code or 0
        # Leave the response body out: this text ends up on the dashboard.
        text = f"AgentMail returned HTTP {status}"
        if 400 <= status < 500 and status not in (401, 403, 408, 409, 429):
            return MessageError(text)
        return TemporaryError(text)
    return TemporaryError(f"AgentMail request failed: {type(error).__name__}")


class AgentMailbox:
    def __init__(self, api_key: str, inbox: str) -> None:
        self._messages = AgentMail(api_key=api_key, timeout=30).inboxes.messages
        self._inbox = inbox

    def list_messages(self, after: int | None) -> Iterator[MessageInfo]:
        token: str | None = None
        while True:
            try:
                page = self._messages.list(
                    self._inbox,
                    limit=PAGE_SIZE,
                    page_token=token,
                    after=datetime.fromtimestamp(after, UTC) if after else None,
                    include_spam=True,
                    include_unauthenticated=True,
                )
            except (ApiError, httpx.HTTPError) as e:
                # A failed listing affects everything, so it is never message-specific.
                raise TemporaryError(str(_translate(e))) from e
            for item in page.messages:
                yield MessageInfo(
                    message_id=item.message_id,
                    sender=str(item.from_ or ""),
                    subject=item.subject or "",
                    received_at=int(item.timestamp.timestamp()),
                    labels=tuple(item.labels or ()),
                )
            token = page.next_page_token
            if not token:
                return

    def download(self, message_id: str) -> bytes:
        try:
            url = self._messages.get_raw(self._inbox, message_id).download_url
        except (ApiError, httpx.HTTPError) as e:
            raise _translate(e) from e
        return fetch_limited(url)

    def mark_read(self, message_id: str) -> None:
        try:
            self._messages.update(
                self._inbox, message_id, add_labels=["read"], remove_labels=["unread"]
            )
        except (ApiError, httpx.HTTPError) as e:
            raise _translate(e) from e


def fetch_limited(url: str, limit: int = MAX_EMAIL_BYTES) -> bytes:
    """Download a signed URL. Uses a plain client so the API key is never sent to the CDN."""
    body = bytearray()
    try:
        with httpx.stream("GET", url, timeout=60, follow_redirects=True) as response:
            if response.status_code >= 500 or response.status_code == 429:
                raise TemporaryError(f"Download returned HTTP {response.status_code}")
            if response.status_code != 200:
                raise MessageError(f"Download returned HTTP {response.status_code}")
            for chunk in response.iter_bytes():
                body += chunk
                if len(body) > limit:
                    raise MessageError(f"Email is larger than {limit // 1024 // 1024} MB")
    except httpx.HTTPError as e:
        raise TemporaryError(f"Download failed: {type(e).__name__}") from e
    return bytes(body)
