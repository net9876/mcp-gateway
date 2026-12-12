"""Architecture D6: an upstream tool that needs a server-to-client request gets a clear
gateway error and an audit event, not a generic upstream failure (PROTO-004)."""

from __future__ import annotations

import pytest
from mcp.shared.exceptions import MCPError

from mcpgw.dataplane.gateway import ERR_UNBRIDGEABLE, UNBRIDGEABLE
from tests.conftest import Harness, Issuer

pytestmark = pytest.mark.anyio


@pytest.mark.req("PROTO-004")
@pytest.mark.parametrize("mode", ["2026-07-28", "legacy"])
async def test_missing_client_capability_is_explained(
    gw: Harness, issuer: Issuer, mode: str
) -> None:
    async with gw.client(issuer.token(), mode=mode) as c:
        with pytest.raises(MCPError) as exc:
            await c.call_tool("mslearn.needs_elicitation", {})
    assert exc.value.code == ERR_UNBRIDGEABLE
    assert "needs elicitation from the client" in exc.value.message
    data = exc.value.data
    assert isinstance(data, dict) and data["required_capabilities"] == ["elicitation"]
    event = next(e for e in gw.audit.events if e.method == "tools/call")
    assert (event.decision, event.policy_id, event.error_code) == (
        "error",
        UNBRIDGEABLE,
        "unsupported_feature",
    )
    assert event.detail["required_capabilities"] == ["elicitation"]
