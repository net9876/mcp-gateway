"""Live M1 acceptance with real Entra tokens (brief §4 M1, "one manual live test").

Skipped unless these are set (in the environment or a git-ignored .env):
  MCPGW_TENANT_ID, ENTRA_GATEWAY_CLIENT_ID,
  AGENT_SAMPLE_CLIENT_ID / AGENT_SAMPLE_SECRET,
  AGENT_NOACCESS_CLIENT_ID / AGENT_NOACCESS_SECRET
Real JWKS from Entra, real Microsoft Learn upstream; the PDP is the in-process mirror of
the Rego pack (OPA itself is covered by `opa test` in CI).
Run with: uv run pytest -m live tests/integration/test_live_entra.py
"""

from __future__ import annotations

import os

import httpx2
import pytest
from dotenv import dotenv_values
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

from mcpgw.app import create_app
from mcpgw.audit.events import MemorySink
from mcpgw.config import Settings
from mcpgw.registry.static import Agent, Grant, Registry, UpstreamServer
from tests.conftest import FakePdp

pytestmark = [pytest.mark.anyio, pytest.mark.live]

ENV = {**{k: v for k, v in dotenv_values(".env").items() if v}, **os.environ}
NEEDED = [
    "MCPGW_TENANT_ID",
    "ENTRA_GATEWAY_CLIENT_ID",
    "AGENT_SAMPLE_CLIENT_ID",
    "AGENT_SAMPLE_SECRET",
    "AGENT_NOACCESS_CLIENT_ID",
    "AGENT_NOACCESS_SECRET",
]
if not all(ENV.get(k) for k in NEEDED):
    pytest.skip("live Entra credentials not configured", allow_module_level=True)

TENANT = ENV["MCPGW_TENANT_ID"]
GW_APP = ENV["ENTRA_GATEWAY_CLIENT_ID"]
URL = "http://gateway.test/mcp"


async def entra_token(client_id: str, secret: str) -> str:
    async with httpx2.AsyncClient(timeout=30) as http:
        r = await http.post(
            f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token",
            data={
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": secret,
                "scope": f"api://{GW_APP}/.default",
            },
        )
        r.raise_for_status()
        return str(r.json()["access_token"])


def registry() -> Registry:
    reg = Registry()
    for alias in ("mslearn", "ungranted"):  # same public server, the agent has no grant for the 2nd
        reg.servers[alias] = UpstreamServer(
            alias=alias,
            url="https://learn.microsoft.com/api/mcp",
            state="approved",
            tier="T3",
            hosting="third-party-remote",
            allowed_hosts=("learn.microsoft.com",),
        )
    for name, cid, grants in [
        ("agent-sample-lab", ENV["AGENT_SAMPLE_CLIENT_ID"], (Grant("mslearn"),)),
        ("agent-noaccess-lab", ENV["AGENT_NOACCESS_CLIENT_ID"], ()),
    ]:
        reg.agents_by_client_id[cid] = Agent(
            name=name, client_id=cid, owner="owners", grants=grants
        )
    return reg


async def test_entra_agents_end_to_end() -> None:
    audit = MemorySink()
    app = create_app(
        Settings(
            tenant_id=TENANT,
            audience=[GW_APP, f"api://{GW_APP}"],
            resource_url=URL,
            allowed_hosts=["gateway.test"],
        ),
        registry=registry(),
        pdp=FakePdp(),
        audit=audit,
    )
    sample = await entra_token(ENV["AGENT_SAMPLE_CLIENT_ID"], ENV["AGENT_SAMPLE_SECRET"])

    # Layer 1 (Entra): the gateway app requires a role assignment, so an agent with no
    # role cannot even obtain a token for it (AADSTS501051).
    async with httpx2.AsyncClient(timeout=30) as raw:
        r = await raw.post(
            f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token",
            data={
                "grant_type": "client_credentials",
                "client_id": ENV["AGENT_NOACCESS_CLIENT_ID"],
                "client_secret": ENV["AGENT_NOACCESS_SECRET"],
                "scope": f"api://{GW_APP}/.default",
            },
        )
    assert r.status_code == 400 and "AADSTS501051" in r.json().get("error_description", "")

    def http(token: str | None) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app),
            base_url="http://gateway.test",
            headers={"Authorization": f"Bearer {token}"} if token else {},
            timeout=60,
        )

    async with app.router.lifespan_context(app):
        async with (
            http(sample) as h,
            Client(streamable_http_client(URL, http_client=h), cache=None) as c,
        ):
            names = [t.name for t in (await c.list_tools()).tools]
            assert any(n.startswith("mslearn.") for n in names)
            # Layer 2 (gateway policy): tools of a server without a grant are hidden ...
            assert not any(n.startswith("ungranted.") for n in names)
            search = next(n for n in names if n.endswith("docs_search"))
            result = await c.call_tool(search, {"query": "Azure Container Apps"})
            assert not result.is_error and result.content
            # ... and calling one is denied with the policy id (AUZ-008).
            with pytest.raises(MCPError) as exc:
                await c.call_tool("ungranted." + search.split(".", 1)[1], {"query": "x"})
            assert "mcpgw.grant_required" in exc.value.message

        # Real Entra token for another audience (Microsoft Graph) must be rejected.
        async with httpx2.AsyncClient(timeout=30) as raw:
            r = await raw.post(
                f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": ENV["AGENT_SAMPLE_CLIENT_ID"],
                    "client_secret": ENV["AGENT_SAMPLE_SECRET"],
                    "scope": "https://graph.microsoft.com/.default",
                },
            )
            graph_token = r.json()["access_token"]
        async with http(graph_token) as h:
            resp = await h.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers={"Accept": "application/json, text/event-stream"},
            )
            assert resp.status_code == 401

    for tok in (sample, graph_token):
        assert all(tok not in e.to_json() for e in audit.events)
