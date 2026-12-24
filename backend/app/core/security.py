"""API Key authentication, RBAC dependencies (analyst vs admin), and lightweight rate limiting."""

from __future__ import annotations

import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, Request, status
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, Response

from app.core.config import settings


@dataclass(frozen=True)
class Principal:
    actor: str
    role: str  # 'analyst' | 'admin'


def resolve_principal(api_key: str | None) -> Principal | None:
    if not api_key:
        return None
    if secrets.compare_digest(api_key, settings.admin_api_key):
        return Principal(actor="admin", role="admin")
    if secrets.compare_digest(api_key, settings.analyst_api_key):
        return Principal(actor="analyst", role="analyst")
    return None


def require_analyst(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> Principal:
    principal = resolve_principal(x_api_key)
    if principal is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid API key",
        )
    return principal


def require_admin(principal: Principal = Depends(require_analyst)) -> Principal:
    if principal.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required for this operation",
        )
    return principal


def _extract_client_ip(request: Request) -> str:
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        return real_ip.strip()
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        first = fwd.split(",", 1)[0].strip()
        if first:
            return first
    return request.client.host if request.client else "unknown"


class SecurityHeadersAndRateLimitMiddleware(BaseHTTPMiddleware):
    """Attach baseline HTTP security headers and enforce per-IP sliding-window rate limits."""

    def __init__(self, app, rate_limit_per_minute: int = 240) -> None:
        super().__init__(app)
        self.limit = max(30, int(rate_limit_per_minute))
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def _prune_stale_buckets(self, now: float) -> None:
        if len(self._hits) <= 512:
            return
        stale = [ip for ip, b in self._hits.items() if not b or (now - b[-1]) > 60.0]
        for ip in stale:
            self._hits.pop(ip, None)

    async def dispatch(self, request: Request, call_next) -> Response:
        client_ip = _extract_client_ip(request)
        now = time.monotonic()
        self._prune_stale_buckets(now)
        bucket = self._hits[client_ip]
        while bucket and now - bucket[0] > 60.0:
            bucket.popleft()
        if len(bucket) >= self.limit:
            return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429)
        bucket.append(now)

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        return response
