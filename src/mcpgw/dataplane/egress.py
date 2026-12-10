"""Outbound HTTP to upstream MCP servers (SEC-002, SEC-003).

Each upstream gets its own ``httpx2.AsyncClient`` that:
- can reach only the hosts declared in that server's manifest (``allowed_hosts``);
- carries no credentials of the calling agent: the client is created by the gateway
  with no auth and no inherited headers, so the agent's bearer token cannot leak (IDN-003).

M2 adds DNS-resolution checks that block private, loopback and link-local ranges unless
the manifest marks the server as internal.
"""

from __future__ import annotations

from collections.abc import Callable

import httpx2

TransportFactory = Callable[[], httpx2.AsyncBaseTransport]


class EgressDenied(httpx2.TransportError):
    """Raised when a request targets a host outside the server's allow-list."""


class AllowListTransport(httpx2.AsyncBaseTransport):
    def __init__(self, inner: httpx2.AsyncBaseTransport, allowed_hosts: tuple[str, ...]):
        self._inner = inner
        self._allowed = {h.lower() for h in allowed_hosts}

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        host = (request.url.host or "").lower()
        if host not in self._allowed:
            raise EgressDenied(f"egress to host '{host}' is not allowed for this server")
        # Defence in depth: never forward an Authorization header the gateway did not set.
        if "authorization" in request.headers and not request.extensions.get("mcpgw_upstream_auth"):
            del request.headers["authorization"]
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def make_upstream_client(
    allowed_hosts: tuple[str, ...],
    *,
    timeout: float,
    transport_factory: TransportFactory | None = None,
) -> httpx2.AsyncClient:
    inner = transport_factory() if transport_factory else httpx2.AsyncHTTPTransport()
    return httpx2.AsyncClient(
        transport=AllowListTransport(inner, allowed_hosts),
        timeout=httpx2.Timeout(timeout, read=max(timeout, 300.0)),
        follow_redirects=False,
        trust_env=False,
    )
