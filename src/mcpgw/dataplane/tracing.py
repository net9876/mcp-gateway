"""Trace spans and W3C trace-context propagation (OBS-001, PROTO-017, ADR 0013).

The MCP SDK already opens one SERVER span per inbound request (parent: ``traceparent``
in the request's ``_meta``, else the ambient context) and, on the client side, a CLIENT
span whose context it injects into the outgoing ``_meta``. The gateway adds:

- :class:`TraceContextMiddleware`: a caller that sends trace context only in HTTP headers
  still gets its trace continued (``_meta`` wins when both are present);
- child spans for its own stages (policy, admission, tool lookup) and one ``mcpgw.upstream``
  span around the whole upstream session (connect, negotiate, call);
- the trace context in the upstream's HTTP headers, next to the SDK's ``_meta``;
- bounded labels and the outcome on the request span.

Spans never carry arguments, results, tokens or agent and user identities: those stay in
the audit log (ADR 0013). Without an SDK (no OTLP endpoint) the API is a no-op, but an
incoming trace context still flows through, so the audit ``trace_id`` and the upstream
``traceparent`` match the caller's.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import contextmanager

import httpx2
from opentelemetry import context, propagate, trace
from opentelemetry.trace import Span, SpanKind
from starlette.types import ASGIApp, Receive, Scope, Send

TRACE_KEYS = ("traceparent", "tracestate", "baggage")

tracer = trace.get_tracer("mcpgw")


class TraceContextMiddleware:
    """Make the HTTP request's W3C trace context current for the MCP handler."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        carrier: dict[str, str] = {}
        for key, value in scope.get("headers", []):
            name = key.decode("latin-1").lower()
            if name in TRACE_KEYS:
                carrier[name] = value.decode("latin-1")
        parent = propagate.extract(carrier) if "traceparent" in carrier else None
        if parent is None or not trace.get_current_span(parent).get_span_context().is_valid:
            await self.app(scope, receive, send)
            return
        token = context.attach(parent)
        try:
            await self.app(scope, receive, send)
        finally:
            context.detach(token)


@contextmanager
def upstream_span(server: str, tool: str) -> Iterator[Span]:
    """The whole upstream session for one call; the SDK's CLIENT span is its child."""
    with tracer.start_as_current_span(
        "mcpgw.upstream",
        kind=SpanKind.INTERNAL,
        attributes={"mcpgw.stage": "upstream", "mcpgw.server": server, "mcpgw.tool": tool},
        record_exception=False,
        set_status_on_exception=False,
    ) as span:
        yield span


def stage_span(stage: str, since: float) -> None:
    """Record a finished gateway stage that started at ``since`` (``perf_counter``)."""
    if not trace.get_current_span().is_recording():
        return
    end = time.time_ns()
    start = end - int((time.perf_counter() - since) * 1e9)
    child = tracer.start_span(f"mcpgw.{stage}", start_time=start, attributes={"mcpgw.stage": stage})
    child.end(end_time=end)


def current_trace_id() -> str | None:
    """The trace id of the current request, as 32 hex digits, for the audit event."""
    span_context = trace.get_current_span().get_span_context()
    return format(span_context.trace_id, "032x") if span_context.is_valid else None


async def inject_headers(request: httpx2.Request) -> None:
    """httpx event hook: send the current trace context to the upstream (PROTO-017)."""
    carrier: dict[str, str] = {}
    propagate.inject(carrier)
    for key in TRACE_KEYS:
        if key in carrier:
            request.headers[key] = carrier[key]
        elif key in request.headers:
            del request.headers[key]


def annotate(*, server: str | None, tool: str | None, outcome: str, error: str | None) -> None:
    """Add the gateway's view to the request span: bounded labels and the outcome."""
    span = trace.get_current_span()
    if not span.is_recording():
        return
    attributes = {"mcpgw.outcome": outcome}
    if server is not None:
        attributes["mcpgw.server"] = server
    if tool is not None:
        attributes["mcpgw.tool"] = tool
    if error is not None:
        attributes["mcpgw.error"] = error
    span.set_attributes(attributes)
