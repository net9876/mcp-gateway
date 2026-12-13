"""M6h: spans, trace-context propagation and request metrics (ADR 0013).

OBS-001 (traces), OBS-002 (request latency by server/tool), PROTO-017 (trace context to
the upstream in headers and ``_meta``). Spans go to an in-memory exporter; metrics are
read from ``TrafficMetrics``' in-process totals.

The MCP SDK opens the request span and injects ``_meta`` itself (also in the test
client), so the HTTP-header path is tested on the middleware directly.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from typing import Any

import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError
from opentelemetry import context, propagate, trace
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import SpanKind
from starlette.responses import JSONResponse
from starlette.types import Receive, Scope, Send

from mcpgw import telemetry
from mcpgw.dataplane.gateway import GatewayDeps
from mcpgw.dataplane.tracing import TraceContextMiddleware
from tests.conftest import GATEWAY_URL, SAMPLE_CLIENT_ID, Harness, Issuer, running_gateway

pytestmark = pytest.mark.anyio
SEARCH = "mslearn.microsoft_docs_search"
GATEWAY_SPAN = "tools/call mslearn.microsoft_docs_search"  # named by the SDK
TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
PARENT = "00f067aa0ba902b7"
TRACEPARENT = f"00-{TRACE}-{PARENT}-01"

_EXPORTER = InMemorySpanExporter()


@pytest.fixture
def spans() -> InMemorySpanExporter:
    """A recording tracer provider for this process (the global can be set only once)."""
    if not isinstance(trace.get_tracer_provider(), TracerProvider):
        provider = TracerProvider()
        provider.add_span_processor(SimpleSpanProcessor(_EXPORTER))
        trace.set_tracer_provider(provider)
    _EXPORTER.clear()
    return _EXPORTER


@contextmanager
def caller_trace(traceparent: str) -> Iterator[None]:
    """Run as an agent inside its own trace: the SDK client puts it in ``_meta``."""
    token = context.attach(propagate.extract({"traceparent": traceparent}))
    try:
        yield
    finally:
        context.detach(token)


@asynccontextmanager
async def client(gw: Harness, headers: dict[str, str] | None = None) -> AsyncIterator[Client]:
    auth = {"Authorization": f"Bearer {gw.issuer.token()}"}
    async with (
        httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=gw.app),
            base_url="http://gateway.test",
            headers={**auth, **(headers or {})},
            timeout=30.0,
        ) as http,
        Client(streamable_http_client(GATEWAY_URL, http_client=http), cache=None) as c,
    ):
        yield c


def by_name(exporter: InMemorySpanExporter) -> dict[str, list[ReadableSpan]]:
    out: dict[str, list[ReadableSpan]] = {}
    for span in exporter.get_finished_spans():
        out.setdefault(span.name, []).append(span)
    return out


def ids(span: ReadableSpan) -> tuple[str, str]:
    assert span.context is not None
    return format(span.context.trace_id, "032x"), format(span.context.span_id, "016x")


def parent_id(span: ReadableSpan) -> str | None:
    return format(span.parent.span_id, "016x") if span.parent is not None else None


def deps(gw: Harness) -> GatewayDeps:
    return gw.app.state.deps


@pytest.mark.req("OBS-001")
@pytest.mark.req("PROTO-017")
async def test_call_continues_the_callers_trace_to_the_upstream(
    issuer: Issuer, spans: InMemorySpanExporter
) -> None:
    async with running_gateway(issuer) as gw:
        with caller_trace(TRACEPARENT):
            async with client(gw) as c:
                await c.call_tool(SEARCH, {"query": "q"})

        named = by_name(spans)
        (request,) = named[GATEWAY_SPAN]
        assert request.kind == SpanKind.SERVER
        trace_id, request_id = ids(request)
        assert trace_id == TRACE
        for stage in ("mcpgw.policy", "mcpgw.tool_lookup", "mcpgw.upstream"):
            (child,) = named[stage]
            assert parent_id(child) == request_id, stage

        # The upstream request continues the trace below the gateway's upstream span, with
        # the same context in _meta (SDK) and in the HTTP headers (gateway hook).
        (upstream,) = named["mcpgw.upstream"]
        (send,) = named["MCP send tools/call microsoft_docs_search"]
        assert parent_id(send) == ids(upstream)[1]
        expected = f"00-{TRACE}-{ids(send)[1]}-01"
        assert gw.upstream.metas[-1]["traceparent"] == expected
        # seen_headers also holds the tools/list requests around the call.
        assert expected in [h.get("traceparent") for h in gw.upstream.seen_headers]

        event = next(e for e in gw.audit.events if e.method == "tools/call")
        assert event.trace_id == TRACE

        attrs = dict(request.attributes or {})
        assert attrs["mcpgw.outcome"] == "allow"
        assert (attrs["mcpgw.server"], attrs["mcpgw.tool"]) == ("mslearn", "microsoft_docs_search")
        # ADR 0013: no agent or user identity, arguments or tokens on spans.
        values = {str(v) for s in spans.get_finished_spans() for v in (s.attributes or {}).values()}
        assert not values & {SAMPLE_CLIENT_ID, "agent-sample-lab", "q"}
        assert not any("Bearer" in v for v in values)


@pytest.mark.req("PROTO-017")
async def test_meta_trace_context_wins_over_the_header(
    issuer: Issuer, spans: InMemorySpanExporter
) -> None:
    other = "0af7651916cd43dd8448eb211c80319c"
    async with running_gateway(issuer) as gw:
        with caller_trace(f"00-{other}-{PARENT}-01"):
            async with client(gw, {"traceparent": TRACEPARENT}) as c:
                await c.call_tool(SEARCH, {"query": "q"})
        event = next(e for e in gw.audit.events if e.method == "tools/call")
        assert event.trace_id == other


@pytest.mark.req("PROTO-017")
async def test_header_only_caller_is_continued_end_to_end(
    issuer: Issuer, spans: InMemorySpanExporter, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A client that sends trace context only as an HTTP header (no ``_meta``)."""
    import mcp.shared.jsonrpc_dispatcher as dispatcher

    def no_meta(meta: dict[str, Any]) -> None:
        return None

    async with running_gateway(issuer) as gw:
        # This also stops _meta injection on the gateway's upstream sends (same process);
        # the assertions below only cover the inbound side.
        monkeypatch.setattr(dispatcher, "inject_trace_context", no_meta)
        async with client(gw, {"traceparent": TRACEPARENT}) as c:
            await c.call_tool(SEARCH, {"query": "q"})
        (request,) = by_name(spans)[GATEWAY_SPAN]
        assert ids(request)[0] == TRACE and parent_id(request) == PARENT
        event = next(e for e in gw.audit.events if e.method == "tools/call")
        assert event.trace_id == TRACE


@pytest.mark.req("PROTO-017")
async def test_header_trace_context_becomes_current() -> None:
    seen: list[str | None] = []

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        ctx = trace.get_current_span().get_span_context()
        seen.append(format(ctx.trace_id, "032x") if ctx.is_valid else None)
        await JSONResponse({})(scope, receive, send)

    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=TraceContextMiddleware(app)), base_url="http://t"
    ) as http:
        await http.post("/mcp", headers={"traceparent": TRACEPARENT})
        await http.post("/mcp")
        await http.post("/mcp", headers={"traceparent": "00-not-a-trace-01"})
    assert seen == [TRACE, None, None]
    assert not trace.get_current_span().get_span_context().is_valid  # detached again


@pytest.mark.req("OBS-002")
async def test_request_metrics_by_server_tool_and_outcome(issuer: Issuer) -> None:
    async with running_gateway(issuer, rate_limit_per_agent_server="2/min") as gw:
        async with client(gw) as c:
            await c.list_tools()
            await c.call_tool(SEARCH, {"query": "q"})
            # Not listed by the (unpinned) upstream: forwarded, labelled as unverified.
            await c.call_tool("mslearn.not_a_listed_tool", {})
            with pytest.raises(MCPError):
                await c.call_tool(SEARCH, {"query": "q"})  # third call: rate limited
            with pytest.raises(MCPError):
                await c.call_tool("nosuch.anything", {})
        m = deps(gw).metrics
        assert m.total("requests", method="tools/list", outcome="allow") >= 1
        assert m.total(
            "requests", method="tools/call", server="mslearn", tool="microsoft_docs_search",
            outcome="allow",
        ) == 1  # fmt: skip
        assert m.total(
            "requests", server="mslearn", tool="microsoft_docs_search", outcome="deny",
            error="rate_limited",
        ) == 1  # fmt: skip
        # Names the upstream does not list, or servers that do not exist, never become
        # label values (bounded cardinality, OBS-006).
        assert m.total("requests", server="mslearn", tool="(unverified)", outcome="allow") == 1
        assert m.total("requests", server="(unknown)", tool="(unknown)", outcome="deny") == 1
        labels = {v for (_, ls), _ in m.totals.items() for _, v in ls}
        assert not labels & {"not_a_listed_tool", "nosuch", "anything"}
        # Stage histograms: the upstream wait and the gateway's own share.
        assert m.total("stages", server="mslearn", stage="upstream") >= 2
        assert m.total("stages", server="mslearn", stage="gateway") >= 3


@pytest.mark.req("OBS-001")
def test_export_is_off_without_an_endpoint() -> None:
    assert not telemetry.enabled({})
    assert not telemetry.enabled({"OTEL_SERVICE_NAME": "mcpgw"})
    assert telemetry.enabled({"OTEL_EXPORTER_OTLP_ENDPOINT": "https://otlp.example/otlp"})
    assert telemetry.enabled({"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "https://x/v1/traces"})
    assert not telemetry.enabled(
        {"OTEL_EXPORTER_OTLP_ENDPOINT": "https://x", "OTEL_SDK_DISABLED": "true"}
    )
    assert telemetry.configure({}) is None


@pytest.mark.req("OBS-001")
def test_configure_installs_otlp_exporters(monkeypatch: pytest.MonkeyPatch) -> None:
    from opentelemetry import metrics
    from opentelemetry.sdk.metrics import MeterProvider

    installed: dict[str, Any] = {}
    monkeypatch.setattr(trace, "set_tracer_provider", lambda p: installed.update(trace=p))
    monkeypatch.setattr(metrics, "set_meter_provider", lambda p: installed.update(metrics=p))
    monkeypatch.setattr(telemetry, "_shutdown", None)
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:9/otlp")
    monkeypatch.delenv("OTEL_SERVICE_NAME", raising=False)

    shutdown = telemetry.configure()
    assert shutdown is not None and telemetry.configure() is shutdown
    tracer_provider, meter_provider = installed["trace"], installed["metrics"]
    assert isinstance(tracer_provider, TracerProvider)
    assert isinstance(meter_provider, MeterProvider)
    assert tracer_provider.resource.attributes["service.name"] == "mcpgw"
    shutdown()
