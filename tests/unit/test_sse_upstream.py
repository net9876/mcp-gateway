"""M5b: legacy HTTP+SSE upstream servers (PROTO-005).

The SSE stream needs a real socket (in-memory ASGI transports buffer the whole response),
so the upstream runs under uvicorn on a free loopback port.
"""

from __future__ import annotations

import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import replace

import anyio
import pytest
import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings

from mcpgw.registry.static import Registry, UpstreamServer, pick_remote
from tests.conftest import Issuer, make_registry, running_gateway

pytestmark = pytest.mark.anyio


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@asynccontextmanager
async def sse_upstream() -> AsyncIterator[str]:
    app = MCPServer("legacy-sse")

    @app.tool()
    def echo(text: str) -> str:
        """Echo the text back."""
        return f"echo: {text}"

    port = _free_port()
    asgi = app.sse_app(
        host="127.0.0.1",
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=[f"127.0.0.1:{port}"]
        ),
    )
    server = uvicorn.Server(
        uvicorn.Config(asgi, host="127.0.0.1", port=port, log_level="warning", lifespan="off")
    )
    async with anyio.create_task_group() as tg:
        tg.start_soon(server.serve)
        with anyio.fail_after(10):
            while not server.started:  # noqa: ASYNC110 - uvicorn exposes no event
                await anyio.sleep(0.05)
        yield f"http://127.0.0.1:{port}/sse"
        server.should_exit = True


def registry_with(url: str) -> Registry:
    reg = make_registry()
    reg.servers["mslearn"] = UpstreamServer(
        alias="mslearn",
        url=url,
        transport="sse",
        state="approved",
        tier="T4",
        hosting="packaged-run-by-us",
        allowed_hosts=("127.0.0.1",),
        private_network=True,
    )
    return reg


@pytest.mark.req("PROTO-005")
@pytest.mark.parametrize("client_mode", ["2026-07-28", "legacy"])
async def test_clients_reach_sse_upstream(issuer: Issuer, client_mode: str) -> None:
    async with (
        sse_upstream() as url,
        running_gateway(issuer, registry=registry_with(url), real_network=True) as gw,
    ):
        async with gw.client(issuer.token(), mode=client_mode) as c:
            tools = [t.name for t in (await c.list_tools()).tools]
            assert tools == ["mslearn.echo"]
            result = await c.call_tool("mslearn.echo", {"text": "hi"})
            assert result.content[0].text == "echo: hi"  # type: ignore[union-attr]
    call = next(e for e in gw.audit.events if e.method == "tools/call")
    assert call.decision == "allow" and call.detail["upstream_transport"] == "sse"


@pytest.mark.req("SEC-003")
async def test_sse_upstream_still_egress_checked(issuer: Issuer) -> None:
    async with sse_upstream() as url:
        reg = registry_with(url)
        reg.servers["mslearn"] = replace(reg.servers["mslearn"], private_network=False)
        async with running_gateway(issuer, registry=reg, real_network=True) as gw:
            async with gw.client(issuer.token()) as c:
                assert (await c.list_tools()).tools == []  # loopback refused: nothing listed


def test_remote_preference() -> None:
    assert pick_remote([("sse", "a"), ("streamable-http", "b")]) == ("streamable-http", "b")
    assert pick_remote([("sse", "a")]) == ("sse", "a")
    assert pick_remote([]) is None
