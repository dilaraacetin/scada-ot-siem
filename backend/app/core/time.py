"""Shared UTC clock helper returning naive UTC timestamps compatible with SQLite & PostgreSQL."""

from __future__ import annotations

from datetime import UTC, datetime


def utc_now() -> datetime:
    """Return current UTC timestamp without tzinfo (avoids deprecated ``datetime.utcnow()``)."""
    return datetime.now(UTC).replace(tzinfo=None)
