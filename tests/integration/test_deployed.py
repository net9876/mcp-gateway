"""M4 acceptance: M1-M3 behaviour against the deployed gateway, with real Entra tokens.

Skipped unless set (environment or git-ignored .env):
  MCPGW_DEPLOYED_URL (terraform output gateway_url), MCPGW_TENANT_ID,
  ENTRA_GATEWAY_CLIENT_ID, AGENT_SAMPLE_CLIENT_ID, AGENT_SAMPLE_SECRET
Run with: uv run pytest -m live tests/integration/test_deployed.py
"""

from __future__ import annotations

import os
from pathlib import Path

import httpx2
import mcp_types as types
import pytest
import yaml
from dotenv import dotenv_values
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

pytestmark = [pytest.mark.anyio, pytest.mark.live]

ENV = {**{k: v for k, v in dotenv_values(".env").items() if v}, **os.environ}
NEEDED = [
    "MCPGW_DEPLOYED_URL",
    "MCPGW_TENANT_ID",
    "ENTRA_GATEWAY_CLIENT_ID",
    "AGENT_SAMPLE_CLIENT_ID",
    "AGENT_SAMPLE_SECRET",
]
if not all(ENV.get(k) for k in NEEDED):
    pytest.skip("deployed gateway or Entra credentials not configured", allow_module_level=True)

URL = ENV["MCPGW_DEPLOYED_URL"].rstrip("/")
BASE = URL.removesuffix("/mcp")
REGISTRY = Path(__file__).resolve().parents[2] / "registry"


async def sample_token() -> str:
    async with httpx2.AsyncClient(timeout=30) as http:
        r = await http.post(
            f"https://login.microsoftonline.com/{ENV['MCPGW_TENANT_ID']}/oauth2/v2.0/token",
            data={
                "grant_type": "client_credentials",
                "client_id": ENV["AGENT_SAMPLE_CLIENT_ID"],
                "client_secret": ENV["AGENT_SAMPLE_SECRET"],
                "scope": f"api://{ENV['ENTRA_GATEWAY_CLIENT_ID']}/.default",
            },
        )
        r.raise_for_status()
        return str(r.json()["access_token"])


def client(token: str, url: str = URL) -> Client:
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=120)
    return Client(streamable_http_client(url, http_client=http), mode="auto", cache=None)


@pytest.mark.req("IDN-001")
async def test_anonymous_request_is_challenged() -> None:
    async with httpx2.AsyncClient(timeout=60) as http:
        assert (await http.get(f"{BASE}/healthz")).status_code == 200
        r = await http.post(URL, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 401
    assert "resource_metadata" in r.headers.get("www-authenticate", "")


@pytest.mark.req("REG-011")
@pytest.mark.req("SEC-006")
async def test_sample_agent_end_to_end() -> None:
    token = await sample_token()
    async with client(token) as c:
        names = {t.name for t in (await c.list_tools()).tools}
        assert {"mslearn.microsoft_docs_search", "deepwiki.read_wiki_structure"} <= names, names
        result = await c.call_tool("mslearn.microsoft_docs_search", {"query": "Container Apps"})
        text = "".join(x.text for x in result.content if isinstance(x, types.TextContent))
        assert not result.is_error and text
        with pytest.raises(MCPError):
            await c.call_tool("nosuchserver.tool", {})
    async with client(token, f"{BASE}/servers/deepwiki/mcp") as c:
        assert "read_wiki_structure" in {t.name for t in (await c.list_tools()).tools}


@pytest.mark.req("PROTO-002")
async def test_handshake_client_session_survives_on_deployed_gateway() -> None:
    """M5a: a 2025-11-25 client opens a session (stored in PostgreSQL in the lab) and
    keeps using it; a made-up session ID is refused."""
    token = await sample_token()
    http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=120)
    async with Client(streamable_http_client(URL, http_client=http), mode="legacy") as c:
        for _ in range(3):
            result = await c.call_tool("everything.echo", {"message": "m5"})
            assert not result.is_error

    async with client(token) as c:  # M5c: the stdio host, reached as a normal upstream
        names = {t.name for t in (await c.list_tools()).tools}
        assert "everything-stdio.echo" in names, sorted(names)
        result = await c.call_tool("everything-stdio.echo", {"message": "stdio"})
        text = "".join(x.text for x in result.content if isinstance(x, types.TextContent))
        assert text == "Echo: stdio"
    async with httpx2.AsyncClient(timeout=60) as raw:
        r = await raw.post(
            URL,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json, text/event-stream",
                "Mcp-Session-Id": "not-a-session",
                "MCP-Protocol-Version": "2025-11-25",
            },
        )
        assert r.status_code == 404


@pytest.mark.req("SEC-010")
async def test_card_number_never_reaches_an_upstream() -> None:
    """M6f: the lab runs the default DLP actions, so a card number in the arguments is
    refused before it is forwarded (test number from the card networks, not an account)."""
    token = await sample_token()
    async with client(token) as c:
        with pytest.raises(MCPError) as exc:
            await c.call_tool("everything.echo", {"message": "card 4111 1111 1111 1111"})
        assert exc.value.code == -32003
        assert "mcpgw.dlp_request" in exc.value.message
        result = await c.call_tool("everything.echo", {"message": "no card here"})
        assert not result.is_error


MINIBANK_TOOLS = {
    "minibank-mcp-l2": "minibank-mcp-l2.get_payment",
    "minibank-policy-mcp": "minibank-policy-mcp.get_hold_policy",
}


def manifest_lifecycle(alias: str) -> str:
    """The lifecycle in the checked-out manifest, which is what a deploy of this commit
    serves. Run the live tests against the gateway deployed from the same commit."""
    doc = yaml.safe_load((REGISTRY / "servers" / f"{alias}.yaml").read_text())
    return str(doc["_meta"]["io.github.net9876.mcpgw/gateway"]["lifecycle"])


@pytest.mark.req("ONB-008")
async def test_internal_minibank_servers_through_the_gateway() -> None:
    """M6g: the gateway's copies of MiniBank's two MCP servers, internal upstreams in the
    gateway's own environment. In sandbox (test agents) and once approved (grants) the
    sample agent reaches them like any other server; while pending approval nobody does
    (authz.rego mcpgw.server_not_approved), so the definitions under review stay frozen."""
    states = {alias: manifest_lifecycle(alias) for alias in MINIBANK_TOOLS}
    if not all(s in ("sandbox", "approved") for s in states.values()):
        assert set(states.values()) == {"pending-approval"}, states
        token = await sample_token()
        async with client(token) as c:
            names = {t.name for t in (await c.list_tools()).tools}
            assert not set(MINIBANK_TOOLS.values()) & names, names
            with pytest.raises(MCPError) as exc:
                await c.call_tool("minibank-mcp-l2.get_payment", {"payment_id": "PAY-1042"})
            assert "mcpgw.server_not_approved" in exc.value.message
        return
    token = await sample_token()
    async with client(token) as c:
        names = {t.name for t in (await c.list_tools()).tools}
        assert set(MINIBANK_TOOLS.values()) <= names
        held = await c.call_tool("minibank-mcp-l2.get_payment", {"payment_id": "PAY-1042"})
        assert not held.is_error
        assert held.structured_content == {
            "payment_id": "PAY-1042",
            "status": "held",
            "reason": "BEN_VERIFICATION",
        }
        policy = await c.call_tool(
            "minibank-policy-mcp.get_hold_policy", {"reason_code": "BEN_VERIFICATION"}
        )
        assert not policy.is_error and policy.structured_content is not None
        assert policy.structured_content["policyId"] == "MB-BEN-001"
        assert policy.structured_content["markdown"].strip()
