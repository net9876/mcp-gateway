"""tools/list asks every upstream at once (NFR-PERF-001).

A cold listing (new replica, empty tools cache, upstreams scaling from zero) used to cost
the sum of the upstreams' connect times; now it costs the slowest one. Order and the
per-upstream error isolation are unchanged.
"""

from __future__ import annotations

import dataclasses

import anyio
import mcp_types as types
import pytest

from mcpgw.registry.static import Grant, UpstreamServer
from tests.conftest import SAMPLE_CLIENT_ID, Issuer, make_registry, running_gateway

pytestmark = pytest.mark.anyio


@pytest.mark.req("NFR-PERF-001")
async def test_upstreams_are_listed_concurrently(issuer: Issuer) -> None:
    reg = make_registry()
    base = reg.servers["mslearn"]
    for alias in ("alpha", "broken", "zeta"):
        reg.servers[alias] = dataclasses.replace(base, alias=alias)
    agent = reg.agents_by_client_id[SAMPLE_CLIENT_ID]
    reg.agents_by_client_id[SAMPLE_CLIENT_ID] = dataclasses.replace(
        agent, grants=tuple(Grant(a) for a in reg.servers)
    )
    in_flight = 0
    peak = 0
    order: list[str] = []

    async def slow_list(server: UpstreamServer) -> list[types.Tool]:
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        try:
            # Finish in reverse registry order: the response must still follow the registry.
            await anyio.sleep(
                {"mslearn": 0.3, "alpha": 0.2, "broken": 0.1, "zeta": 0.05}[server.alias]
            )
            order.append(server.alias)
            if server.alias == "broken":
                raise ConnectionError("cold upstream")
            return [types.Tool(name="search", input_schema={"type": "object"})]
        finally:
            in_flight -= 1

    async with running_gateway(issuer, registry=reg) as h:
        h.app.state.deps.upstreams.list_tools = slow_list
        async with h.client(issuer.token()) as c:
            started = anyio.current_time()
            listed = await c.list_tools()
            elapsed = anyio.current_time() - started
        event = [e for e in h.audit.events if e.method == "tools/list"][-1]

    assert peak == 4
    assert order == ["zeta", "broken", "alpha", "mslearn"]
    assert elapsed < 0.6  # serial would be 0.65 s or more
    assert [t.name for t in listed.tools] == ["mslearn.search", "alpha.search", "zeta.search"]
    assert event.detail["upstream_errors"] == {"broken": "ConnectionError"}
