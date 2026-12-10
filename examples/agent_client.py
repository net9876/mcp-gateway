"""Sample agent: gets an Entra client-credentials token, lists and calls gateway tools.

    uv run python examples/agent_client.py                      # uses .env / environment
    uv run python examples/agent_client.py --token "$TOKEN"     # offline dev token

Environment: AGENT_CLIENT_ID, AGENT_CLIENT_SECRET (lab only; prefer a certificate),
AGENT_TENANT_ID (or MCPGW_TENANT_ID), AGENT_SCOPE (api://<gateway-app-id-uri>/.default),
GATEWAY_URL (https://<gateway>/mcp).
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys

import httpx2
import mcp_types as types
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError


async def client_credentials_token() -> str:
    tenant = os.environ.get("AGENT_TENANT_ID") or os.environ["MCPGW_TENANT_ID"]
    authority = os.environ.get("AGENT_AUTHORITY", "https://login.microsoftonline.com")
    async with httpx2.AsyncClient(timeout=20) as http:
        r = await http.post(
            f"{authority}/{tenant}/oauth2/v2.0/token",
            data={
                "grant_type": "client_credentials",
                "client_id": os.environ["AGENT_CLIENT_ID"],
                "client_secret": os.environ["AGENT_CLIENT_SECRET"],
                "scope": os.environ["AGENT_SCOPE"],
            },
        )
        r.raise_for_status()
        return str(r.json()["access_token"])


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--token", help="bearer token (skips Entra)")
    ap.add_argument("--url", default=os.environ.get("GATEWAY_URL", "http://localhost:8080/mcp"))
    ap.add_argument("--query", default="Azure Container Apps")
    args = ap.parse_args()

    token = args.token or await client_credentials_token()
    async with (
        httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=60) as http,
        Client(streamable_http_client(args.url, http_client=http), cache=None) as client,
    ):
        tools = (await client.list_tools()).tools
        print(f"{len(tools)} tools visible:")
        for t in tools:
            print(f"  - {t.name}")
        search = next((t.name for t in tools if t.name.endswith("docs_search")), None)
        if search is None:
            print("no docs search tool visible for this agent")
            return 0 if tools else 1
        try:
            result = await client.call_tool(search, {"query": args.query})
        except MCPError as exc:
            print(f"call denied: {exc.message}")
            return 1
        text = "".join(c.text for c in result.content if isinstance(c, types.TextContent))
        print(f"\n{search}({args.query!r}) -> {len(text)} chars")
        print(text[:500])
        return 1 if result.is_error else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
