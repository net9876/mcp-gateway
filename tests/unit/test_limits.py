"""M3a: per-server endpoints, tool-name collisions, rate and payload limits, timeouts.

Requirements: SEC-006 (collisions), POL-005 (rate limits), POL-006 (payload, timeouts).
"""

from __future__ import annotations

import dataclasses
from typing import Any

import mcp_types as types
import pytest
from mcp.shared.exceptions import MCPError

from mcpgw.dataplane.limits import Rate, effective, json_depth
from mcpgw.dataplane.upstream import UpstreamPool
from mcpgw.registry.static import Registry, UpstreamServer
from tests.conftest import Issuer, make_registry, make_upstream, running_gateway

pytestmark = pytest.mark.anyio
SCOPED_URL = "http://gateway.test/servers/mslearn/mcp"


@pytest.mark.req("POL-005")
def test_rate_parse() -> None:
    assert Rate.parse("60/min") == Rate(60, 60.0)
    assert str(Rate.parse(" 5 / s ")) == "5/s"
    for bad in ("0/min", "ten/min", "5/day", ""):
        with pytest.raises(ValueError):
            Rate.parse(bad)


@pytest.mark.req("POL-006")
def test_depth_and_effective_limits() -> None:
    assert json_depth({"a": [1, {"b": 2}]}, 10) == 4
    deep: Any = 1
    for _ in range(50):
        deep = [deep]
    assert json_depth(deep, 32) == 33  # stops counting just past the limit
    server_rate, tl = effective(
        {"rate_per_agent": "30/min", "timeout_seconds": 5, "tools": {"t": {"timeout_seconds": 1}}},
        "t",
        timeout_seconds=30,
        max_request_bytes=100,
        max_response_bytes=200,
    )
    assert server_rate == Rate(30, 60.0)
    assert (tl.timeout_seconds, tl.max_request_bytes, tl.rate_per_agent) == (1.0, 100, None)


def registry_with_limits(limits: dict[str, Any]) -> Registry:
    reg = make_registry()
    reg.servers["mslearn"] = dataclasses.replace(reg.servers["mslearn"], limits=limits)
    return reg


@pytest.mark.req("SEC-006")
async def test_per_server_endpoint_serves_one_server_unprefixed(issuer: Issuer) -> None:
    async with running_gateway(issuer) as gw:
        async with gw.client(issuer.token(), SCOPED_URL) as c:
            names = {t.name for t in (await c.list_tools()).tools}
            assert names == {"microsoft_docs_search", "delete_everything"}
            result = await c.call_tool("microsoft_docs_search", {"query": "aks"})
            assert result.content[0].text == "results for aks"  # type: ignore[union-attr]
        async with gw.client(issuer.token()) as c:  # aggregated endpoint keeps prefixes
            assert "mslearn.microsoft_docs_search" in {t.name for t in (await c.list_tools()).tools}
        async with gw.client(issuer.token(), "http://gateway.test/servers/nope/mcp") as c:
            assert (await c.list_tools()).tools == []
            with pytest.raises(MCPError) as exc:
                await c.call_tool("microsoft_docs_search", {"query": "x"})
            assert exc.value.code == -32602
        async with gw.http(issuer.token()) as h:
            assert (await h.post("/servers/mslearn/other", json={})).status_code == 404
        call = next(e for e in gw.audit.events if e.method == "tools/call")
        assert (call.server, call.tool, call.decision) == (
            "mslearn",
            "microsoft_docs_search",
            "allow",
        )


@pytest.mark.req("SEC-006")
async def test_duplicate_tool_names_are_not_served(issuer: Issuer) -> None:
    dup = [
        types.Tool(name="search", description="one", input_schema={"type": "object"}),
        types.Tool(name="search", description="two", input_schema={"type": "object"}),
        types.Tool(name="bad name!", description="x", input_schema={"type": "object"}),
        types.Tool(name="ok", description="fine", input_schema={"type": "object"}),
    ]
    async with running_gateway(issuer, upstream=make_upstream(dup)) as gw:
        async with gw.client(issuer.token()) as c:
            assert {t.name for t in (await c.list_tools()).tools} == {"mslearn.ok"}
            with pytest.raises(MCPError) as exc:
                await c.call_tool("mslearn.search", {})
            assert exc.value.data["policy_id"] == "mcpgw.tool_collision"  # type: ignore[index]
        problems = {
            (e.tool, e.detail["problem"])  # type: ignore[index]
            for e in gw.audit.events
            if e.method == "registry/collision"
        }
        assert problems == {
            ("mslearn.search", "duplicate tool name"),
            ("mslearn.bad name!", "invalid tool name"),
        }
        assert gw.upstream.calls == []


@pytest.mark.req("POL-005")
async def test_rate_limited_agent_gets_jsonrpc_error_and_audit(issuer: Issuer) -> None:
    reg = registry_with_limits({"rate_per_agent": "2/min"})
    async with running_gateway(issuer, registry=reg) as gw:
        async with gw.client(issuer.token()) as c:
            for _ in range(2):
                await c.call_tool("mslearn.microsoft_docs_search", {"query": "q"})
            with pytest.raises(MCPError) as exc:
                await c.call_tool("mslearn.microsoft_docs_search", {"query": "q"})
        assert exc.value.code == -32004
        data: dict[str, Any] = exc.value.data  # type: ignore[assignment]
        assert data["policy_id"] == "mcpgw.rate_limited"
        assert (data["scope"], data["limit"]) == ("agent+server", "2/min")
        assert data["retry_after_seconds"] > 0
        denied = [e for e in gw.audit.events if e.policy_id == "mcpgw.rate_limited"]
        assert len(denied) == 1 and denied[0].decision == "deny"
        assert denied[0].agent_name == "agent-sample-lab" and denied[0].server == "mslearn"
        assert len(gw.upstream.calls) == 2


@pytest.mark.req("POL-005")
async def test_per_agent_rate_covers_listing(issuer: Issuer) -> None:
    async with running_gateway(issuer, rate_limit_per_agent="1/min") as gw:
        async with gw.client(issuer.token()) as c:
            await c.list_tools()
            with pytest.raises(MCPError) as exc:
                await c.list_tools()
        assert exc.value.data["scope"] == "agent"  # type: ignore[index]


@pytest.mark.req("POL-006")
async def test_payload_limits(issuer: Issuer) -> None:
    reg = registry_with_limits({"max_request_bytes": 100, "max_response_bytes": 500})
    async with running_gateway(issuer, registry=reg, max_json_depth=5) as gw:
        async with gw.client(issuer.token()) as c:
            with pytest.raises(MCPError) as exc:
                await c.call_tool("mslearn.microsoft_docs_search", {"query": "x" * 200})
            assert exc.value.code == -32005 and "100" in exc.value.message
            with pytest.raises(MCPError) as exc:
                await c.call_tool("mslearn.microsoft_docs_search", {"q": [[[[["deep"]]]]]})
            assert "nest deeper" in exc.value.message
            assert (await c.call_tool("mslearn.big", {"size": 50})).is_error is not True
            with pytest.raises(MCPError) as exc:
                await c.call_tool("mslearn.big", {"size": 5000})
            assert "Tool result" in exc.value.message
        codes = [e.error_code for e in gw.audit.events if e.method == "tools/call"]
        assert codes == ["payload_too_large", "payload_too_deep", None, "response_too_large"]
        assert [name for name, _ in gw.upstream.calls] == ["big", "big"]


@pytest.mark.req("POL-006")
async def test_http_body_limit(issuer: Issuer) -> None:
    async with running_gateway(issuer, max_http_body_bytes=1000) as gw:
        async with gw.http(issuer.token()) as h:
            r = await h.post("/mcp", content=b"{" + b" " * 2000 + b"}")
            assert r.status_code == 413
            assert r.json()["error"] == "payload_too_large"


@pytest.mark.req("POL-006")
async def test_per_tool_timeout(issuer: Issuer) -> None:
    reg = registry_with_limits({"tools": {"slow": {"timeout_seconds": 0.2}}})
    async with running_gateway(issuer, registry=reg) as gw:
        async with gw.client(issuer.token()) as c:
            with pytest.raises(MCPError) as exc:
                await c.call_tool("mslearn.slow", {"seconds": 5})
            assert "within 0.2s" in exc.value.message
            await c.call_tool("mslearn.slow", {"seconds": 0})
        statuses = [e.upstream_status for e in gw.audit.events if e.method == "tools/call"]
        assert statuses == ["timeout", "ok"]


@pytest.mark.req("POL-006")
async def test_a_longer_server_timeout_holds_beyond_the_gateway_default(issuer: Issuer) -> None:
    """The gateway-wide timeout must not cut a call its manifest allows to run longer."""
    reg = registry_with_limits({"timeout_seconds": 10})
    async with running_gateway(issuer, registry=reg, upstream_timeout_seconds=0.3) as gw:
        async with gw.client(issuer.token()) as c:
            await c.call_tool("mslearn.slow", {"seconds": 0.8})
        assert [e.upstream_status for e in gw.audit.events if e.method == "tools/call"] == ["ok"]


@pytest.mark.req("POL-006")
async def test_listing_has_its_own_timeout(issuer: Issuer, monkeypatch: pytest.MonkeyPatch) -> None:
    """A long call timeout must not hold up every tools/list; a slow starter opts in."""
    waits: list[float | None] = []
    real = UpstreamPool.session

    def session(
        self: UpstreamPool, server: UpstreamServer, *, reply_timeout: float | None = None
    ) -> Any:
        waits.append(reply_timeout)
        return real(self, server, reply_timeout=reply_timeout)

    monkeypatch.setattr(UpstreamPool, "session", session)
    for limits, expected in (
        ({"timeout_seconds": 90}, None),
        ({"timeout_seconds": 90, "list_timeout_seconds": 60}, 60.0),
    ):
        waits.clear()
        async with running_gateway(issuer, registry=registry_with_limits(limits)) as gw:
            async with gw.client(issuer.token()) as c:
                assert (await c.list_tools()).tools
        assert waits and set(waits) == {expected}
