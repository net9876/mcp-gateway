"""Architecture D6 against the real server-everything: tools that ask the caller for input
(elicitation, roots) get the gateway's explicit error, for both client eras."""

from __future__ import annotations

import pytest
from mcp.shared.exceptions import MCPError

from mcpgw.dataplane.gateway import ERR_UNBRIDGEABLE, UNBRIDGEABLE
from tests.conformance.conftest import Upstreams
from tests.conftest import Issuer, running_gateway

pytestmark = [pytest.mark.anyio, pytest.mark.conformance]


@pytest.mark.req("PROTO-004")
@pytest.mark.parametrize("mode", ["2026-07-28", "legacy"])
@pytest.mark.parametrize(
    ("tool", "capability"),
    [("trigger-elicitation-request", "elicitation"), ("get-roots-list", "roots")],
)
async def test_server_to_client_requests_are_refused_clearly(
    issuer: Issuer, upstreams: Upstreams, mode: str, tool: str, capability: str
) -> None:
    async with running_gateway(issuer, registry=upstreams.registry(), real_network=True) as gw:
        async with gw.client(issuer.token(), mode=mode) as c:
            with pytest.raises(MCPError) as exc:
                await c.call_tool(f"everything-http.{tool}", {})
        assert exc.value.code == ERR_UNBRIDGEABLE
        assert capability in exc.value.message
        event = next(e for e in gw.audit.events if e.method == "tools/call")
        assert event.policy_id == UNBRIDGEABLE and event.error_code == "unsupported_feature"
