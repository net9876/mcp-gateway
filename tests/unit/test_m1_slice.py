"""M1 vertical slice: agent -> gateway -> upstream with authn, authz and audit.

Requirement IDs follow docs/requirements.md; acceptance criteria from implementation
brief §4 (M1) and requirements §11 criterion 0.
"""

from __future__ import annotations

import logging

import mcp_types as types
import pytest
from mcp.shared.exceptions import MCPError

from tests.conftest import (
    AUDIENCE,
    NOACCESS_CLIENT_ID,
    Harness,
    Issuer,
    make_registry,
    running_gateway,
)

pytestmark = pytest.mark.anyio

REQUIRED_CALL_FIELDS = {
    "time",
    "request_id",
    "agent_id",
    "method",
    "server",
    "tool",
    "argument_hash",
    "decision",
    "policy_id",
    "upstream_status",
    "latency_ms",
}


def text_of(result: types.CallToolResult) -> str:
    return "".join(c.text for c in result.content if isinstance(c, types.TextContent))


@pytest.mark.req("REG-011")
@pytest.mark.req("AUZ-001")
async def test_sample_agent_lists_and_calls_namespaced_tool(gw: Harness, issuer: Issuer) -> None:
    async with gw.client(issuer.token()) as c:
        listed = await c.list_tools()
        names = {t.name for t in listed.tools}
        assert "mslearn.microsoft_docs_search" in names
        result = await c.call_tool(
            "mslearn.microsoft_docs_search", {"query": "Azure Container Apps"}
        )
    assert not result.is_error
    assert "Azure Container Apps" in text_of(result)
    assert gw.upstream.calls == [("microsoft_docs_search", {"query": "Azure Container Apps"})]


@pytest.mark.req("AUZ-008")
async def test_noaccess_agent_sees_nothing_and_denial_names_policy(
    gw: Harness, issuer: Issuer
) -> None:
    token = issuer.token(azp=NOACCESS_CLIENT_ID, roles=())
    async with gw.client(token) as c:
        listed = await c.list_tools()
        assert listed.tools == []
        with pytest.raises(MCPError) as exc:
            await c.call_tool("mslearn.microsoft_docs_search", {"query": "x"})
    assert "mcpgw.role_required" in exc.value.message
    assert gw.upstream.calls == []


@pytest.mark.req("AUZ-002")
async def test_destructive_tool_listed_but_call_denied_without_flag(
    gw: Harness, issuer: Issuer
) -> None:
    async with gw.client(issuer.token()) as c:
        names = {t.name for t in (await c.list_tools()).tools}
        assert "mslearn.delete_everything" in names
        with pytest.raises(MCPError) as exc:
            await c.call_tool("mslearn.delete_everything", {})
    assert "mcpgw.destructive_tool" in exc.value.message


async def test_unapproved_server_hidden(issuer: Issuer) -> None:
    async with running_gateway(issuer, registry=make_registry(upstream_state="draft")) as h:
        async with h.client(issuer.token()) as c:
            assert (await c.list_tools()).tools == []


async def test_unknown_tool_rejected(gw: Harness, issuer: Issuer) -> None:
    async with gw.client(issuer.token()) as c:
        with pytest.raises(MCPError) as exc:
            await c.call_tool("nosuchserver.tool", {})
    assert "Unknown tool" in exc.value.message
    assert gw.audit.events[-1].error_code == "unknown_tool"


@pytest.mark.req("IDN-003")
@pytest.mark.req("SEC-002")
async def test_idn_003_no_token_passthrough(gw: Harness, issuer: Issuer) -> None:
    token = issuer.token()
    async with gw.client(token) as c:
        await c.list_tools()
        await c.call_tool("mslearn.microsoft_docs_search", {"query": "q"})
    assert gw.upstream.seen_headers, "upstream saw no requests"
    for headers in gw.upstream.seen_headers:
        assert "authorization" not in headers
        assert all(token not in v for v in headers.values())


@pytest.mark.req("AUD-001")
async def test_one_audit_event_per_call_with_all_fields(gw: Harness, issuer: Issuer) -> None:
    async with gw.client(issuer.token()) as c:
        await c.call_tool("mslearn.microsoft_docs_search", {"query": "Azure Container Apps"})
    calls = [e for e in gw.audit.events if e.method == "tools/call"]
    assert len(calls) == 1
    ev = calls[0]
    doc = ev.__class__.to_json(ev)
    for f in REQUIRED_CALL_FIELDS:
        assert f'"{f}"' in doc, f"audit event lacks {f}"
    assert ev.decision == "allow"
    assert ev.agent_id == "client-sample"
    assert ev.server == "mslearn" and ev.tool == "microsoft_docs_search"
    assert ev.argument_hash is not None and len(ev.argument_hash) == 64


@pytest.mark.req("AUD-001")
async def test_denied_call_audited_with_policy_id(gw: Harness, issuer: Issuer) -> None:
    async with gw.client(issuer.token(azp=NOACCESS_CLIENT_ID, roles=())) as c:
        with pytest.raises(MCPError):
            await c.call_tool("mslearn.microsoft_docs_search", {"query": "x"})
    ev = [e for e in gw.audit.events if e.method == "tools/call"][-1]
    assert ev.decision == "deny" and ev.policy_id == "mcpgw.role_required"


@pytest.mark.req("SEC-002")
async def test_tokens_never_logged(
    gw: Harness, issuer: Issuer, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    token = issuer.token()
    async with gw.client(token) as c:
        await c.list_tools()
        await c.call_tool("mslearn.microsoft_docs_search", {"query": "q"})
    async with gw.http(issuer.token(aud="api://other")) as http:
        await http.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    serialized = [e.to_json() for e in gw.audit.events]
    for blob in [caplog.text, *serialized]:
        assert token not in blob
        assert token.split(".")[2] not in blob  # signature segment


async def test_pdp_receives_contract_shape(gw: Harness, issuer: Issuer) -> None:
    async with gw.client(issuer.token()) as c:
        await c.call_tool("mslearn.microsoft_docs_search", {"query": "q"})
    req = gw.pdp.requests[-1]
    assert set(req) == {"principal", "action", "resource", "context"}
    assert req["principal"]["type"] == "agent" and req["principal"]["id"] == "agent-sample-lab"
    assert req["resource"]["server"] == "mslearn" and req["resource"]["tier"] == "T3"
    assert AUDIENCE not in str(req)  # no token material in policy input
