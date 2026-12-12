"""M5d conformance matrix: client revision x upstream revision x transport (PROTO-001..005).

Every client revision the gateway accepts lists and calls tools on every upstream kind:

| clients                      | upstreams                                             |
|------------------------------|-------------------------------------------------------|
| 2026-07-28 (SDK, stateless)  | everything-http   Streamable HTTP, 2026-07-28         |
| 2025-11-25 (SDK, handshake)  | everything-sse    legacy HTTP+SSE, session-based      |
| 2025-06-18 (raw HTTP)        | everything-stdio  stdio behind the stdio host         |
| 2025-03-26 (raw HTTP)        | py-modern         Python SDK, 2026-07-28 / handshake  |

Run: ``npm ci`` in docker/stdio-servers/everything, then ``pytest -m conformance``.
"""

from __future__ import annotations

import json
from typing import Any

import httpx2
import pytest

from tests.conformance.conftest import UPSTREAMS, Upstreams
from tests.conftest import Harness, Issuer, running_gateway

pytestmark = [pytest.mark.anyio, pytest.mark.conformance]

CLIENTS = ("2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26")


def _rpc_result(response: httpx2.Response) -> dict[str, Any]:
    """The JSON-RPC response from a JSON or an SSE body."""
    assert response.status_code == 200, response.text
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        for line in response.text.splitlines():
            if line.startswith("data:"):
                msg = json.loads(line[5:])
                if "id" in msg and ("result" in msg or "error" in msg):
                    return msg
        raise AssertionError(f"no JSON-RPC response in SSE body: {response.text[:200]}")
    return response.json()


class RawClient:
    """A handshake-era client written against the specification, without the SDK."""

    def __init__(self, http: httpx2.AsyncClient, version: str) -> None:
        self.http = http
        self.version = version
        self.headers = {"Accept": "application/json, text/event-stream"}
        self.next_id = 0
        self.session: str | None = None

    async def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self.next_id += 1
        r = await self.http.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params},
            headers=self.headers,
        )
        if method == "initialize":
            self.session = r.headers.get("mcp-session-id")
        return _rpc_result(r)

    async def open(self) -> None:
        init = await self.request(
            "initialize",
            {
                "protocolVersion": self.version,
                "capabilities": {},
                "clientInfo": {"name": "raw", "version": "1"},
            },
        )
        assert init["result"]["protocolVersion"] == self.version
        assert self.session, "the gateway must issue a session ID"
        self.headers["Mcp-Session-Id"] = self.session
        if self.version != "2025-03-26":  # the header exists from 2025-06-18 on
            self.headers["MCP-Protocol-Version"] = self.version
        note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        assert (await self.http.post("/mcp", json=note, headers=self.headers)).status_code == 202

    async def list_tools(self) -> list[str]:
        return [t["name"] for t in (await self.request("tools/list", {}))["result"]["tools"]]

    async def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return await self.request("tools/call", {"name": name, "arguments": arguments})


async def list_and_echo(gw: Harness, token: str, client: str, alias: str) -> tuple[list[str], str]:
    tool = f"{alias}.echo"
    if client in ("2026-07-28", "2025-11-25"):
        mode = "legacy" if client == "2025-11-25" else client
        async with gw.client(token, mode=mode) as c:
            names = [t.name for t in (await c.list_tools()).tools]
            result = await c.call_tool(tool, {"message": "conf"})
            return names, result.content[0].text  # type: ignore[union-attr]
    async with gw.http(token) as http:
        raw = RawClient(http, client)
        await raw.open()
        names = await raw.list_tools()
        result = await raw.call(tool, {"message": "conf"})
        return names, result["result"]["content"][0]["text"]


@pytest.mark.req("PROTO-001")
@pytest.mark.req("PROTO-004")
@pytest.mark.parametrize("client", CLIENTS)
async def test_every_client_revision_reaches_every_upstream(
    issuer: Issuer, upstreams: Upstreams, client: str
) -> None:
    async with running_gateway(issuer, registry=upstreams.registry(), real_network=True) as gw:
        token = issuer.token()
        failures: dict[str, str] = {}
        passed: list[str] = []
        for alias in UPSTREAMS:
            try:
                names, text = await list_and_echo(gw, token, client, alias)
                assert f"{alias}.echo" in names
                assert text == "Echo: conf"
                passed.append(alias)
            except Exception as exc:  # collect the whole row before failing
                failures[alias] = f"{type(exc).__name__}: {str(exc)[:200]}"
        assert failures == {}
        assert passed == list(UPSTREAMS)
    calls = [e for e in gw.audit.events if e.method == "tools/call"]
    assert [e.server for e in calls] == list(UPSTREAMS)
    assert all(e.decision == "allow" for e in calls)
    sse = next(e for e in calls if e.server == "everything-sse")
    assert sse.detail["upstream_transport"] == "sse"
