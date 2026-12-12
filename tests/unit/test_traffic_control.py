"""M6d through the gateway: concurrency leases, circuit breaker, ingress 429, metrics.

POL-012, POL-013, NFR-AVAIL-006, OBS-006 and acceptance criterion 10. Two gateways sharing
one SQL store stand in for two data-plane replicas (PostgreSQL in CI).
"""

from __future__ import annotations

import dataclasses
from collections.abc import Awaitable
from typing import Any

import anyio
import httpx2
import pytest
from mcp.shared.exceptions import MCPError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.responses import JSONResponse
from starlette.types import Receive, Scope, Send

from mcpgw.dataplane.admission import SqlAdmissionStore
from mcpgw.dataplane.gateway import GatewayDeps
from mcpgw.store.models import AdmissionLease
from tests.conftest import Harness, Issuer, make_upstream, running_gateway

pytestmark = pytest.mark.anyio
SEARCH = "mslearn.microsoft_docs_search"


def deps(gw: Harness) -> GatewayDeps:
    return gw.app.state.deps


async def wait_until(predicate: Any, seconds: float = 5.0) -> None:
    with anyio.fail_after(seconds):
        while not predicate():  # noqa: ASYNC110 - polling state another task changes
            await anyio.sleep(0.02)


async def refusal(call: Awaitable[Any]) -> MCPError:
    with pytest.raises(MCPError) as exc:
        await call
    return exc.value


# --- Concurrency (POL-012) --------------------------------------------------------------


@pytest.mark.req("POL-012")
@pytest.mark.req("POL-013")
async def test_agent_concurrency_refuses_then_frees_the_slot(issuer: Issuer) -> None:
    async with running_gateway(issuer, agent_max_concurrency=1) as gw:
        async with gw.client(issuer.token()) as c1, gw.client(issuer.token()) as c2:
            err: MCPError | None = None
            async with anyio.create_task_group() as tg:
                tg.start_soon(c1.call_tool, "mslearn.slow", {"seconds": 0.5})
                await wait_until(lambda: deps(gw).metrics.inflight["mslearn"] == 1)
                err = await refusal(c2.call_tool(SEARCH, {"query": "q"}))
            assert err is not None and err.code == -32004
            data: dict[str, Any] = err.data  # type: ignore[assignment]
            assert data["policy_id"] == "mcpgw.concurrency_limited"
            assert (data["scope"], data["limit"]) == ("agent", "1 in flight")
            assert data["retry_after_seconds"] > 0 and data["request_id"]
            await c2.call_tool(SEARCH, {"query": "q"})  # the first call released its lease
        refused = [e for e in gw.audit.events if e.policy_id == "mcpgw.concurrency_limited"]
        assert len(refused) == 1 and refused[0].error_code == "concurrency_limited"
        m = deps(gw).metrics
        assert m.total("decisions", outcome="refused", reason="concurrency", scope="agent") == 1
        assert m.inflight["mslearn"] == 0


@pytest.mark.req("POL-012")
async def test_server_bulkhead_from_the_manifest(issuer: Issuer) -> None:
    from tests.conftest import make_registry

    reg = make_registry()
    srv = reg.servers["mslearn"]
    reg.servers["mslearn"] = dataclasses.replace(srv, limits={"max_concurrency": 1})
    async with running_gateway(issuer, registry=reg) as gw:
        async with gw.client(issuer.token()) as c1, gw.client(issuer.token()) as c2:
            async with anyio.create_task_group() as tg:
                tg.start_soon(c1.call_tool, "mslearn.slow", {"seconds": 0.5})
                await wait_until(lambda: deps(gw).metrics.inflight["mslearn"] == 1)
                with pytest.raises(MCPError) as exc:
                    await c2.call_tool(SEARCH, {"query": "q"})
        assert exc.value.data["scope"] == "server"  # type: ignore[index]


@pytest.mark.req("POL-012")
async def test_lease_released_on_upstream_error(issuer: Issuer) -> None:
    async with running_gateway(issuer, agent_max_concurrency=1) as gw:
        async with gw.client(issuer.token()) as c:
            for _ in range(3):  # each failing call must give its slot back
                with pytest.raises(MCPError):
                    await c.call_tool("mslearn.needs_elicitation", {})
            await c.call_tool(SEARCH, {"query": "q"})
        assert deps(gw).metrics.inflight["mslearn"] == 0


@pytest.mark.req("POL-012")
async def test_lease_released_on_timeout(issuer: Issuer) -> None:
    async with running_gateway(issuer, agent_max_concurrency=1, upstream_timeout_seconds=0.2) as gw:
        async with gw.client(issuer.token()) as c:
            with pytest.raises(MCPError) as exc:
                await c.call_tool("mslearn.slow", {"seconds": 5})
            assert exc.value.code == -32002
            await c.call_tool(SEARCH, {"query": "q"})


@pytest.mark.req("POL-012")
async def test_lease_released_when_the_client_goes_away(
    issuer: Issuer, admission_sql: async_sessionmaker[AsyncSession]
) -> None:
    store = SqlAdmissionStore(admission_sql)

    async def leases() -> int:
        async with admission_sql() as db:
            return int(
                (await db.execute(select(func.count()).select_from(AdmissionLease))).scalar_one()
            )

    async with running_gateway(issuer, admission_store=store, agent_max_concurrency=1) as gw:
        with anyio.move_on_after(0.5):
            async with gw.client(issuer.token()) as c:
                await c.call_tool("mslearn.slow", {"seconds": 30})
        with anyio.fail_after(5):  # far less than the 30 s the upstream would take
            while await leases():  # noqa: ASYNC110 - polling the database
                await anyio.sleep(0.05)
        async with gw.client(issuer.token()) as c:
            await c.call_tool(SEARCH, {"query": "q"})


@pytest.mark.req("POL-012")
@pytest.mark.req("NFR-SCAL-001")
async def test_two_gateways_share_the_concurrency_limit(
    issuer: Issuer, admission_sql: async_sessionmaker[AsyncSession]
) -> None:
    shared = SqlAdmissionStore(admission_sql)
    async with (
        running_gateway(issuer, admission_store=shared, agent_max_concurrency=1) as a,
        running_gateway(issuer, admission_store=shared, agent_max_concurrency=1) as b,
    ):
        async with a.client(issuer.token()) as ca, b.client(issuer.token()) as cb:
            err: MCPError | None = None
            async with anyio.create_task_group() as tg:
                tg.start_soon(ca.call_tool, "mslearn.slow", {"seconds": 0.5})
                await wait_until(lambda: deps(a).metrics.inflight["mslearn"] == 1)
                err = await refusal(cb.call_tool(SEARCH, {"query": "q"}))
            assert err is not None and err.code == -32004
            await cb.call_tool(SEARCH, {"query": "q"})


# --- Circuit breaker (NFR-AVAIL-006) ----------------------------------------------------


def flaky_upstream(status: dict[str, int | None]) -> Any:
    """The stub upstream, answering HTTP ``status["code"]`` while it is set."""
    up = make_upstream()

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        code = status["code"]
        if scope["type"] == "http" and code is not None:
            headers = {"Retry-After": "1"} if code == 429 else {}
            await JSONResponse({"error": "down"}, status_code=code, headers=headers)(
                scope, receive, send
            )
            return
        await up.app(scope, receive, send)

    return dataclasses.replace(up, app=app)


@pytest.mark.req("NFR-AVAIL-006")
@pytest.mark.req("POL-013")
async def test_breaker_opens_on_5xx_and_a_probe_closes_it(issuer: Issuer) -> None:
    status: dict[str, int | None] = {"code": 503}
    upstream = flaky_upstream(status)
    async with running_gateway(
        issuer,
        upstream=upstream,
        breaker_failure_threshold=2,
        breaker_cooldown_seconds=0.3,
    ) as gw:
        async with gw.client(issuer.token()) as c:
            for _ in range(2):
                with pytest.raises(MCPError) as exc:
                    await c.call_tool(SEARCH, {"query": "q"})
                assert exc.value.code != -32002 or "paused" not in exc.value.message
            calls_before = len(upstream.calls)
            with pytest.raises(MCPError) as exc:
                await c.call_tool(SEARCH, {"query": "q"})
            assert exc.value.code == -32002
            data: dict[str, Any] = exc.value.data  # type: ignore[assignment]
            assert data["policy_id"] == "mcpgw.circuit_open"
            assert 0 < data["retry_after_seconds"] <= 0.3
            assert len(upstream.calls) == calls_before  # refused without touching it

            status["code"] = None  # the upstream recovers
            await anyio.sleep(0.35)
            await c.call_tool(SEARCH, {"query": "q"})  # the half-open probe
            await c.call_tool(SEARCH, {"query": "q"})
        moves = [
            (e.detail["from"], e.detail["to"])
            for e in gw.audit.events
            if e.method == "upstream/breaker"
        ]
        assert moves == [("closed", "open"), ("open", "half_open"), ("half_open", "closed")]
        assert deps(gw).breakers.states() == {"mslearn": "closed"}
        assert deps(gw).metrics.total("breaker_transitions", server="mslearn", to="open") == 1


@pytest.mark.req("NFR-AVAIL-006")
async def test_429_counts_and_tool_errors_do_not(issuer: Issuer) -> None:
    status: dict[str, int | None] = {"code": None}
    async with running_gateway(
        issuer, upstream=flaky_upstream(status), breaker_failure_threshold=2
    ) as gw:
        async with gw.client(issuer.token()) as c:
            for _ in range(5):  # JSON-RPC errors from the tool are answers, not failures
                with pytest.raises(MCPError):
                    await c.call_tool("mslearn.needs_elicitation", {})
            assert deps(gw).breakers.states() == {"mslearn": "closed"}
            status["code"] = 429
            for _ in range(2):
                with pytest.raises(MCPError):
                    await c.call_tool(SEARCH, {"query": "q"})
            assert deps(gw).breakers.states() == {"mslearn": "open"}


# --- Ingress abuse limit (POL-013) ------------------------------------------------------


@pytest.mark.req("POL-013")
async def test_ingress_limit_answers_429_with_retry_after(issuer: Issuer) -> None:
    async with running_gateway(issuer, ingress_rate_per_client="2/min") as gw:
        async with gw.http(issuer.token()) as http:
            codes = [(await http.post("/mcp", json={})).status_code for _ in range(2)]
            assert 429 not in codes
            r = await http.post("/mcp", json={})
            assert r.status_code == 429
            assert int(r.headers["retry-after"]) >= 1
            assert r.json()["error"] == "rate_limited"
            assert (await http.get("/healthz")).status_code == 200  # only MCP paths
        assert deps(gw).metrics.total("decisions", reason="ingress_rate") == 1


@pytest.mark.req("POL-013")
async def test_ingress_limit_keys_on_the_proxy_appended_address(issuer: Issuer) -> None:
    async with running_gateway(
        issuer, ingress_rate_per_client="1/min", trust_forwarded_for=True
    ) as gw:
        async with gw.http(issuer.token()) as http:

            async def post(xff: str) -> httpx2.Response:
                return await http.post("/mcp", json={}, headers={"X-Forwarded-For": xff})

            assert (await post("203.0.113.1")).status_code != 429
            assert (await post("203.0.113.2")).status_code != 429
            # A forged left-hand entry does not buy a new bucket.
            assert (await post("198.51.100.9, 203.0.113.1")).status_code == 429


# --- Time breakdown (NFR-PERF-001) ------------------------------------------------------


@pytest.mark.req("NFR-PERF-001")
@pytest.mark.req("AUD-001")
async def test_audit_splits_gateway_time_from_upstream_time(issuer: Issuer) -> None:
    async with running_gateway(issuer) as gw:
        async with gw.client(issuer.token()) as c:
            await c.call_tool("mslearn.slow", {"seconds": 0.3})
        event = next(e for e in gw.audit.events if e.method == "tools/call")
        t = event.detail["timing_ms"]
        assert {"policy", "admission", "tool_lookup", "upstream", "total", "gateway"} <= set(t)
        assert t["upstream"] >= 300
        assert t["total"] == event.latency_ms
        assert t["gateway"] == pytest.approx(t["total"] - t["upstream"] - t["tool_lookup"], abs=0.1)
        assert t["gateway"] < 250  # the 0.3 s sleep is not counted as gateway time


@pytest.mark.req("NFR-PERF-001")
async def test_refused_calls_carry_timing_too(issuer: Issuer) -> None:
    async with running_gateway(issuer, rate_limit_per_agent_server="1/min") as gw:
        async with gw.client(issuer.token()) as c:
            await c.call_tool(SEARCH, {"query": "q"})
            with pytest.raises(MCPError):
                await c.call_tool(SEARCH, {"query": "q"})
        refused = [e for e in gw.audit.events if e.policy_id == "mcpgw.rate_limited"]
        assert "upstream" not in refused[0].detail["timing_ms"]
        assert refused[0].detail["timing_ms"]["admission"] >= 0
