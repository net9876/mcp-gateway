"""Outbound HTTP to upstream MCP servers (SEC-002, SEC-003, REG-011).

Each upstream gets its own ``httpx2.AsyncClient`` that:
- can reach only the hosts declared in that server's manifest (``egress_hosts``);
- resolves the host before every request and refuses link-local, metadata and reserved
  addresses always, and private/loopback addresses unless the manifest sets
  ``private_network`` (see ``netpolicy``);
- does not follow redirects and ignores proxy environment variables;
- carries no credentials of the calling agent (IDN-003).

Known limit: the check resolves the name, then the transport resolves it again to
connect (DNS rebinding window). Pinning the connection to the checked address needs a
custom network backend; tracked for M6 hardening (ADR 0003).
"""

from __future__ import annotations

import contextvars
import socket
import time
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from email.utils import parsedate_to_datetime

import anyio
import httpx2

from mcpgw.dataplane.netpolicy import check_host, check_ip, parse_ip
from mcpgw.dataplane.tracing import inject_headers

TransportFactory = Callable[[], httpx2.AsyncBaseTransport]
Resolver = Callable[[str, int], Awaitable[list[str]]]


class EgressDenied(httpx2.TransportError):
    """Raised when a request targets a host or address the server may not reach."""


async def system_resolver(host: str, port: int) -> list[str]:
    infos = await anyio.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


class AllowListTransport(httpx2.AsyncBaseTransport):
    def __init__(
        self,
        inner: httpx2.AsyncBaseTransport,
        allowed_hosts: tuple[str, ...],
        *,
        private_network: bool = False,
        resolver: Resolver | None = None,
    ):
        self._inner = inner
        self._allowed = {h.lower().rstrip(".") for h in allowed_hosts}
        self._private = private_network
        self._resolver = resolver

    async def _check(self, request: httpx2.Request) -> None:
        host = (request.url.host or "").lower().rstrip(".")
        if host not in self._allowed:
            raise EgressDenied(f"egress to host '{host}' is not allowed for this server")
        if reason := check_host(host, private_network=self._private):
            raise EgressDenied(f"egress refused: {reason}")
        if self._resolver is None or parse_ip(host) is not None:
            return
        port = request.url.port or (443 if request.url.scheme == "https" else 80)
        try:
            addresses = await self._resolver(host, port)
        except OSError as exc:
            raise EgressDenied(f"egress refused: cannot resolve '{host}'") from exc
        if not addresses:
            raise EgressDenied(f"egress refused: '{host}' has no addresses")
        for addr in addresses:
            ip = parse_ip(addr)
            if ip is None:
                raise EgressDenied(f"egress refused: '{host}' resolved to '{addr}'")
            if reason := check_ip(ip, private_network=self._private):
                raise EgressDenied(f"egress refused: '{host}' resolves to {reason}")

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        await self._check(request)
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
    private_network: bool = False,
    transport_factory: TransportFactory | None = None,
    resolver: Resolver | None = None,
    auth: httpx2.Auth | None = None,
    headers: dict[str, str] | None = None,
) -> httpx2.AsyncClient:
    """Create the outbound client for one upstream.

    ``auth`` adds the gateway's own credential; ``headers`` are static upstream headers.
    Nothing from the agent's request is ever copied here (IDN-003).

    With the real network transport (no ``transport_factory``) names are resolved and
    checked before each request. An injected transport (tests, in-process upstreams)
    does not use DNS, so it is checked only when a resolver is passed explicitly.
    """
    if transport_factory is None:
        inner: httpx2.AsyncBaseTransport = httpx2.AsyncHTTPTransport()
        resolver = resolver or system_resolver
    else:
        inner = transport_factory()
    return httpx2.AsyncClient(
        transport=AllowListTransport(
            inner, allowed_hosts, private_network=private_network, resolver=resolver
        ),
        timeout=httpx2.Timeout(timeout, read=max(timeout, 300.0)),
        follow_redirects=False,
        trust_env=False,
        auth=auth,
        headers=headers,
        # PROTO-017: the gateway's own trace context, never the agent's other headers.
        event_hooks={"request": [inject_headers], "response": [_observe_response]},
    )


@dataclass
class HttpOutcome:
    """What the upstream answered at the HTTP level during one gateway call.

    The SDK turns an HTTP 5xx or 429 into a generic JSON-RPC error, so the circuit breaker
    (NFR-AVAIL-006) reads the status here instead.
    """

    overloaded: int | None = None  # the first 5xx or 429 status seen
    retry_after: float | None = None


_OUTCOME: contextvars.ContextVar[HttpOutcome | None] = contextvars.ContextVar(
    "mcpgw_upstream_outcome", default=None
)


@contextmanager
def observe_http(outcome: HttpOutcome) -> Iterator[HttpOutcome]:
    """Record upstream HTTP statuses for the calls made inside this block (and the tasks
    they start, which inherit the context) into ``outcome``."""
    token = _OUTCOME.set(outcome)
    try:
        yield outcome
    finally:
        _OUTCOME.reset(token)


async def _observe_response(response: httpx2.Response) -> None:
    outcome = _OUTCOME.get()
    status = response.status_code
    if outcome is None or not (status >= 500 or status == 429):
        return
    if outcome.overloaded is None:
        outcome.overloaded = status
    wait = parse_retry_after(response.headers.get("retry-after"))
    if wait is not None:
        outcome.retry_after = max(outcome.retry_after or 0.0, wait)


def parse_retry_after(value: str | None, *, now: float | None = None) -> float | None:
    """``Retry-After`` as seconds (delta-seconds or an HTTP date), capped at one hour."""
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return min(float(value), 3600.0)
    try:
        when = parsedate_to_datetime(value).timestamp()
    except (TypeError, ValueError, IndexError):
        return None
    return min(max(when - (time.time() if now is None else now), 0.0), 3600.0)
