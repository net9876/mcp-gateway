"""Upstream MCP client adapter built on the official SDK ``Client``.

One upstream connection per gateway request. Streamable HTTP uses ``mode="auto"``: the
SDK probes ``server/discover`` and falls back to ``initialize`` for 2025-era servers, so
the gateway talks to either protocol era without its own negotiation code. Legacy
HTTP+SSE servers (2024-11-05, PROTO-005) use the SDK's SSE client with the handshake
model. Both go through the same egress-restricted HTTP client settings (SEC-003).
"""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

import anyio
import httpx2
import mcp_types as types
from mcp import Client
from mcp.client.sse import sse_client
from mcp.client.streamable_http import streamable_http_client

from mcpgw.credentials.obo import CallCredential, use_credential
from mcpgw.credentials.store import SecretCache
from mcpgw.credentials.upstream_auth import auth_for
from mcpgw.dataplane.egress import TransportFactory, make_upstream_client
from mcpgw.registry.static import UpstreamServer

MAX_LIST_PAGES = 50
GATEWAY_CLIENT_INFO = types.Implementation(name="mcpgw", version="0.1.0")


class UpstreamPool:
    """Holds one egress-restricted HTTP client and a tools/list cache per upstream."""

    def __init__(
        self,
        *,
        timeout: float,
        tools_cache_seconds: float,
        transport_factory: TransportFactory | None = None,
        clock: Callable[[], float] = time.monotonic,
        secrets: SecretCache | None = None,
    ) -> None:
        self._timeout = timeout
        self._ttl = tools_cache_seconds
        self._transport_factory = transport_factory
        self._clock = clock
        self._secrets = secrets
        # Keyed by alias and connection settings: a registry change gets a fresh client.
        self._http: dict[tuple[str, str], httpx2.AsyncClient] = {}
        self._tools: dict[str, tuple[float, list[types.Tool]]] = {}
        self._locks: dict[str, anyio.Lock] = {}

    def _new_http(self, server: UpstreamServer) -> httpx2.AsyncClient:
        return make_upstream_client(
            server.allowed_hosts,
            timeout=self._timeout,
            private_network=server.private_network,
            transport_factory=self._transport_factory,
            auth=auth_for(server.credential, self._secrets),
            headers=server.headers,
        )

    def _http_for(self, server: UpstreamServer) -> httpx2.AsyncClient:
        key = (
            server.alias,
            repr((server.allowed_hosts, server.private_network, server.credential, server.headers)),
        )
        client = self._http.get(key)
        if client is None:
            client = self._new_http(server)
            self._http[key] = client
        return client

    @asynccontextmanager
    async def session(
        self, server: UpstreamServer, *, reply_timeout: float | None = None
    ) -> AsyncIterator[Client]:
        """``reply_timeout``: longest wait for one reply; None = the gateway's default."""
        wait = self._timeout if reply_timeout is None else reply_timeout
        if server.transport == "sse":
            # The SSE client owns (and closes) its HTTP client: one per connection,
            # built with the same egress allow-list, credential and headers.
            def factory(
                headers: dict[str, str] | None = None,
                timeout: httpx2.Timeout | None = None,
                auth: httpx2.Auth | None = None,
            ) -> httpx2.AsyncClient:
                return self._new_http(server)

            transport = sse_client(
                server.url,
                timeout=self._timeout,
                sse_read_timeout=wait,
                httpx_client_factory=factory,
            )
            mode = "legacy"
        else:
            transport = streamable_http_client(
                server.url, http_client=self._http_for(server), terminate_on_close=True
            )
            mode = "auto"
        async with Client(
            transport,
            mode=mode,
            client_info=GATEWAY_CLIENT_INFO,
            read_timeout_seconds=wait,
            cache=None,
        ) as client:
            yield client

    async def list_tools(self, server: UpstreamServer) -> list[types.Tool]:
        """A listing asks every server and waits for the slowest, so a long call timeout does
        not apply here: a server that starts slowly sets ``limits.list_timeout_seconds``.

        The listing is shared by all callers, so it is always fetched without a user."""
        limit = (server.limits or {}).get("list_timeout_seconds")
        wait = float(limit) if limit is not None else None
        lock = self._locks.setdefault(server.alias, anyio.Lock())
        async with lock:
            cached = self._tools.get(server.alias)
            if cached and self._clock() - cached[0] < self._ttl:
                return cached[1]
            tools: list[types.Tool] = []
            with use_credential(None):
                async with self.session(server, reply_timeout=wait) as client:
                    cursor: str | None = None
                    for _ in range(MAX_LIST_PAGES):
                        page = await client.list_tools(cursor=cursor)
                        tools.extend(page.tools)
                        cursor = page.next_cursor
                        if not cursor:
                            break
            self._tools[server.alias] = (self._clock(), tools)
            return tools

    async def call_tool(
        self,
        server: UpstreamServer,
        tool: str,
        arguments: dict[str, Any] | None,
        *,
        reply_timeout: float | None = None,
        credential: CallCredential | None = None,
    ) -> types.CallToolResult:
        if server.user_identity and credential is None:
            raise RuntimeError(f"upstream {server.alias!r} is called only for a signed-in user")
        # PROTO-017: the SDK puts the trace context in _meta; the egress client's request
        # hook puts it in the HTTP headers.
        try:
            with use_credential(credential):
                async with self.session(server, reply_timeout=reply_timeout) as client:
                    return await client.call_tool(tool, arguments)
        except BaseExceptionGroup as group:
            raise _single_error(group) from group

    def invalidate(self, alias: str | None = None) -> None:
        if alias is None:
            self._tools.clear()
        else:
            self._tools.pop(alias, None)

    async def aclose(self) -> None:
        for c in self._http.values():
            await c.aclose()
        self._http.clear()
        if self._secrets is not None:
            await self._secrets.aclose()


def _single_error(group: BaseExceptionGroup[Any]) -> BaseException:
    """The SDK's task groups wrap one upstream error in nested exception groups. Return
    that error so callers can handle it by type (an MCPError keeps its code); a group
    with several errors, or with a non-Exception, is returned unchanged."""
    current: BaseException = group
    while isinstance(current, BaseExceptionGroup) and len(current.exceptions) == 1:  # pyright: ignore[reportUnknownMemberType, reportUnknownArgumentType]
        current = current.exceptions[0]  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
    return current if isinstance(current, Exception) else group
