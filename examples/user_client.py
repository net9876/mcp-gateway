"""Sample host for users (R2, ADR 0016): sign in with the device code flow, then call the
gateway as yourself and through an agent acting for you (Entra on-behalf-of).

    uv run python examples/user_client.py              # user, then agent for user
    uv run python examples/user_client.py --only user

One sign-in covers both: the host gets a refresh token, then silently a second token for
the delegating agent's API, which the agent exchanges (on-behalf-of) for a gateway token.
Tokens stay in memory; nothing is cached on disk.

Environment (terraform output names in brackets):
  MCPGW_TENANT_ID          tenant
  HOST_CLIENT_ID           public host app users sign in through   [host_client_id]
  USER_SCOPE               api://<gateway>/Mcp.Access              [user_scope]
  DELEGATE_SCOPE           api://<agent>/access_as_user            [agent_user_scopes]
  DELEGATE_CLIENT_ID       the agent's client ID                   [agent_client_ids]
  DELEGATE_CLIENT_SECRET   the agent's secret (lab only; scripts/new-agent-secret.ps1)
  GATEWAY_URL              https://<gateway>/mcp
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time
from typing import Any

import httpx2
import mcp_types as types
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

AUTHORITY = os.environ.get("AGENT_AUTHORITY", "https://login.microsoftonline.com")
DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code"
JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"


def _endpoint(path: str) -> str:
    return f"{AUTHORITY}/{os.environ['MCPGW_TENANT_ID']}/oauth2/v2.0/{path}"


async def _token(http: httpx2.AsyncClient, data: dict[str, str]) -> dict[str, Any]:
    r = await http.post(_endpoint("token"), data=data)
    body: dict[str, Any] = r.json()
    if r.status_code != 200:
        raise RuntimeError(f"{body.get('error')}: {str(body.get('error_description'))[:300]}")
    return body


async def device_code_sign_in(http: httpx2.AsyncClient, scope: str) -> dict[str, Any]:
    """Device code flow (RFC 8628) for the host app; returns the token response."""
    client_id = os.environ["HOST_CLIENT_ID"]
    r = await http.post(
        _endpoint("devicecode"), data={"client_id": client_id, "scope": f"{scope} offline_access"}
    )
    r.raise_for_status()
    flow: dict[str, Any] = r.json()
    print(flow["message"], flush=True)  # "To sign in, use a web browser to open ..."
    deadline = time.monotonic() + int(flow.get("expires_in", 900))
    interval = int(flow.get("interval", 5))
    while time.monotonic() < deadline:
        await asyncio.sleep(interval)
        r = await http.post(
            _endpoint("token"),
            data={
                "grant_type": DEVICE_CODE,
                "client_id": client_id,
                "device_code": flow["device_code"],
            },
        )
        body: dict[str, Any] = r.json()
        if r.status_code == 200:
            return body
        if body.get("error") == "slow_down":
            interval += 5
        elif body.get("error") != "authorization_pending":
            raise RuntimeError(f"{body.get('error')}: {str(body.get('error_description'))[:300]}")
    raise RuntimeError("sign-in timed out")


async def refresh_for(http: httpx2.AsyncClient, refresh_token: str, scope: str) -> str:
    """Silently get a token for another API with the host's refresh token."""
    body = await _token(
        http,
        {
            "grant_type": "refresh_token",
            "client_id": os.environ["HOST_CLIENT_ID"],
            "refresh_token": refresh_token,
            "scope": scope,
        },
    )
    return str(body["access_token"])


async def on_behalf_of(http: httpx2.AsyncClient, user_token: str) -> str:
    """What the agent does with the user's token: exchange it for a gateway token (OBO)."""
    body = await _token(
        http,
        {
            "grant_type": JWT_BEARER,
            "requested_token_use": "on_behalf_of",
            "client_id": os.environ["DELEGATE_CLIENT_ID"],
            "client_secret": os.environ["DELEGATE_CLIENT_SECRET"],
            "assertion": user_token,
            "scope": os.environ["USER_SCOPE"],
        },
    )
    return str(body["access_token"])


async def exercise(label: str, url: str, token: str, query: str) -> None:
    print(f"\n== {label}")
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=60) as http,
        Client(streamable_http_client(url, http_client=http), cache=None) as client,
    ):
        tools = (await client.list_tools()).tools
        servers = sorted({t.name.split(".", 1)[0] for t in tools})
        print(f"{len(tools)} tools visible, servers: {', '.join(servers) or '-'}")
        for name, args in (
            ("mslearn.microsoft_docs_search", {"query": query}),
            ("minibank-mcp-l2.get_payment", {"payment_id": "PAY-1042"}),
        ):
            try:
                result = await client.call_tool(name, args)
                text = "".join(c.text for c in result.content if isinstance(c, types.TextContent))
                print(f"  {name}: allowed ({len(text)} chars)")
            except MCPError as exc:
                print(f"  {name}: {exc.message}")


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default=os.environ.get("GATEWAY_URL", "http://localhost:8080/mcp"))
    ap.add_argument("--only", choices=["user", "agent"], default=None)
    ap.add_argument("--query", default="Azure Container Apps")
    args = ap.parse_args()

    async with httpx2.AsyncClient(timeout=30) as http:
        signed_in = await device_code_sign_in(http, os.environ["USER_SCOPE"])
        if args.only != "agent":
            await exercise("user through the host", args.url, signed_in["access_token"], args.query)
        if args.only != "user":
            for_agent = await refresh_for(
                http, signed_in["refresh_token"], os.environ["DELEGATE_SCOPE"]
            )
            gateway_token = await on_behalf_of(http, for_agent)
            await exercise("agent acting for the user", args.url, gateway_token, args.query)
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
