"""Abuse limit on the MCP endpoint, before authentication and parsing (POL-013).

A token bucket per client address and per replica: cheap protection against floods that
would otherwise cost a token validation each. Refusals are HTTP 429 with ``Retry-After``.
It is deliberately approximate (per replica, in memory); the exact, shared limits are the
per-agent ones in admission. Refusals are counted in metrics, not audited one by one, so
a flood cannot flood the audit log; client addresses are not recorded.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from mcpgw.dataplane.limits import Rate
from mcpgw.dataplane.metrics import TrafficMetrics


class IngressLimitMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        *,
        rate: Rate,
        is_mcp_path: Callable[[str], bool],
        metrics: TrafficMetrics | None = None,
        trust_forwarded_for: bool = False,
        clock: Callable[[], float] = time.monotonic,
        max_clients: int = 50_000,
    ) -> None:
        self.app = app
        self.rate = rate
        self.is_mcp_path = is_mcp_path
        self.metrics = metrics
        self.trust_forwarded_for = trust_forwarded_for
        self.clock = clock
        self.max_clients = max_clients
        self._tat: dict[str, float] = {}  # GCRA theoretical arrival time per client

    def client_key(self, scope: Scope) -> str:
        if self.trust_forwarded_for:
            for name, value in scope.get("headers", []):
                if name == b"x-forwarded-for":
                    # The right-most entry is the one the trusted proxy appended; the
                    # entries before it come from the client and can be forged.
                    last = value.decode("latin-1").split(",")[-1].strip()
                    if last:
                        return last
        client = scope.get("client")
        return str(client[0]) if client else "unknown"

    def wait(self, key: str) -> float:
        """Seconds until this client may send again; 0 admits (and debits) the request."""
        now = self.clock()
        interval = self.rate.seconds / self.rate.count
        tat = max(self._tat.get(key, now), now) + interval
        wait = tat - now - self.rate.seconds
        if wait > 1e-9:
            return wait
        if key not in self._tat and len(self._tat) >= self.max_clients:
            self._tat = {k: v for k, v in self._tat.items() if v > now}  # drop idle clients
            if len(self._tat) >= self.max_clients:
                self._tat.clear()
        self._tat[key] = tat
        return 0.0

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not self.is_mcp_path(str(scope.get("path", ""))):
            await self.app(scope, receive, send)
            return
        wait = self.wait(self.client_key(scope))
        if wait <= 0:
            await self.app(scope, receive, send)
            return
        if self.metrics is not None:
            self.metrics.decision("refused", scope="client", reason="ingress_rate")
        retry = max(1, math.ceil(wait))
        response = JSONResponse(
            {"error": "rate_limited", "limit": str(self.rate), "retry_after_seconds": retry},
            status_code=429,
            headers={"Retry-After": str(retry)},
        )
        await response(scope, receive, send)
