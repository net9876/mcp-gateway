"""M3a: per-server endpoints, tool-name collisions, rate and payload limits, timeouts.

Requirements: SEC-006 (collisions), POL-005 (rate limits), POL-006 (payload, timeouts).
"""

from __future__ import annotations

import dataclasses
from typing import Any

import mcp_types as types
import pytest
from mcp.shared.exceptions import MCPError

from mcpgw.dataplane.limits import Rate, RateLimiter, effective, json_depth
from mcpgw.registry.static import Registry
from tests.conftest import Issuer, make_registry, make_upstream, running_gateway

pytestmark = pytest.mark.anyio
SCOPED_URL = "http://gateway.test/servers/mslearn/mcp"


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.mark.req("POL-005")
def test_rate_parse_and_token_bucket() -> None:
    assert Rate.parse("60/min") == Rate(60, 60.0)
    assert str(Rate.parse(" 5 / s ")) == "5/s"
    for bad in ("0/min", "ten/min", "5/day", ""):
        with pytest.raises(ValueError):
            Rate.parse(bad)

    clock = Clock()
    rl = RateLimiter(clock=clock)
    two_per_sec = Rate.parse("2/s")
    key = (("agent", "a"), two_per_sec)
    assert rl.check([key]) is None and rl.check([key]) is None  # burst of 2
    limited = rl.check([key])
    assert limited is not None and limited[0] == "agent/a" and 0 < limited[1] <= 0.5
    clock.now += 0.5  # one token back
    assert rl.check([key]) is None
    assert rl.check([key]) is not None


@pytest.mark.req("POL-005")
def test_rate_check_is_all_or_nothing() -> None:
    rl = RateLimiter(clock=Clock())
    wide, narrow = Rate.parse("10/s"), Rate.parse("1/s")
    assert rl.check([(("a",), wide), (("t",), narrow)]) is None
    # The narrow bucket is empty: the wide one must not be charged for the refused call.
    for _ in range(5):
        assert rl.check([(("a",), wide), (("t",), narrow)]) is not None
    assert all(rl.check([(("a",), wide)]) is None for _ in range(9))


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
        assert data["limit"] == "agent/agent-sample-lab/server/mslearn"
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
        assert exc.value.data["limit"] == "agent/agent-sample-lab"  # type: ignore[index]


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
