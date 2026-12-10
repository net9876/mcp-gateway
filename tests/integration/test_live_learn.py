"""Live check against the public Microsoft Learn MCP server (requirements §11 criterion 0).

Uses locally signed tokens (the Entra side is covered by the manual live test in
docs/testing.md); the upstream is the real https://learn.microsoft.com/api/mcp.
Run with: uv run pytest -m live
"""

from __future__ import annotations

import mcp_types as types
import pytest

from mcpgw.registry.static import UpstreamServer
from tests.conftest import Issuer, make_registry, running_gateway

pytestmark = [pytest.mark.anyio, pytest.mark.live]


@pytest.mark.req("REG-011")
async def test_agent_searches_learn_through_gateway(issuer: Issuer) -> None:
    reg = make_registry()
    reg.servers["mslearn"] = UpstreamServer(
        alias="mslearn",
        url="https://learn.microsoft.com/api/mcp",
        state="approved",
        tier="T3",
        hosting="third-party-remote",
        allowed_hosts=("learn.microsoft.com",),
    )
    async with running_gateway(issuer, registry=reg, real_network=True) as gw:
        async with gw.client(issuer.token()) as c:
            names = {t.name for t in (await c.list_tools()).tools}
            assert any(n.startswith("mslearn.") for n in names), names
            search = next(n for n in names if n.endswith("docs_search"))
            result = await c.call_tool(search, {"query": "Azure Container Apps"})
        text = "".join(x.text for x in result.content if isinstance(x, types.TextContent))
        assert not result.is_error and "Container Apps" in text
        # The upstream never sees the agent token (egress client has no auth).
        ev = [e for e in gw.audit.events if e.method == "tools/call"][-1]
        assert ev.decision == "allow" and ev.upstream_status == "ok"
