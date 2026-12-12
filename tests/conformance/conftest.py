"""Conformance fixtures (M5d): real upstream servers on loopback ports.

- ``everything-http``: server-everything over Streamable HTTP (2026-07-28, stateless).
- ``everything-sse``: server-everything over legacy HTTP+SSE (2024-11-05, session-based).
- ``everything-stdio``: server-everything over stdio, behind the gateway's stdio host.
- ``py-modern``: a Python SDK server (2026-07-28 and the handshake model).

server-everything is the version pinned in docker/stdio-servers/everything (npm ci there,
or set MCPGW_EVERYTHING_JS to its dist/index.js). The tests are skipped when Node.js or
that install is missing.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio
import pytest
import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.types import ASGIApp

from mcpgw.registry.static import Agent, Grant, Registry, UpstreamServer
from mcpgw.stdiohost import StdioHostConfig, create_stdio_host
from tests.conftest import NOACCESS_CLIENT_ID, SAMPLE_CLIENT_ID

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_JS = (
    ROOT
    / "docker/stdio-servers/everything/node_modules/@modelcontextprotocol/server-everything/dist/index.js"
)
UPSTREAMS = ("everything-http", "everything-sse", "everything-stdio", "py-modern")


def everything_js() -> Path:
    js = Path(os.environ.get("MCPGW_EVERYTHING_JS", DEFAULT_JS))
    if shutil.which("node") is None or not js.is_file():
        pytest.skip(
            "needs Node.js and server-everything (npm ci in docker/stdio-servers/everything)"
        )
    return js


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_for_port(port: int, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise TimeoutError(f"nothing listening on 127.0.0.1:{port}")


@pytest.fixture(scope="session")
def node_servers() -> Iterator[dict[str, str]]:
    """server-everything in Streamable HTTP and SSE modes, one process each."""
    js = everything_js()
    urls: dict[str, str] = {}
    procs: list[subprocess.Popen[bytes]] = []
    try:
        for alias, mode, path in (
            ("everything-http", "streamableHttp", "/mcp"),
            ("everything-sse", "sse", "/sse"),
        ):
            port = free_port()
            env = {**os.environ, "PORT": str(port), "HOST": "127.0.0.1"}
            procs.append(
                subprocess.Popen(  # noqa: S603 - pinned local test fixture
                    ["node", str(js), mode],  # noqa: S607
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )
            wait_for_port(port)
            urls[alias] = f"http://127.0.0.1:{port}{path}"
        yield urls
    finally:
        for p in procs:
            p.terminate()
            p.wait(timeout=10)


def py_modern_app(port: int) -> ASGIApp:
    app = MCPServer("py-modern")

    @app.tool()
    def echo(message: str) -> str:
        """Echoes back the input string."""
        return f"Echo: {message}"

    return app.streamable_http_app(
        host="127.0.0.1",
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=[f"127.0.0.1:{port}"]
        ),
    )


@asynccontextmanager
async def serve(app: ASGIApp, port: int) -> AsyncIterator[None]:
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on")
    )
    async with anyio.create_task_group() as tg:
        tg.start_soon(server.serve)
        with anyio.fail_after(30):
            while not server.started:  # noqa: ASYNC110 - uvicorn exposes no event
                await anyio.sleep(0.05)
        yield
        server.should_exit = True


@dataclass(frozen=True)
class Upstreams:
    urls: dict[str, str]

    def registry(self) -> Registry:
        reg = Registry()
        for alias, url in self.urls.items():
            reg.servers[alias] = UpstreamServer(
                alias=alias,
                url=url,
                transport="sse" if alias == "everything-sse" else "streamable-http",
                state="approved",
                tier="T4",
                hosting="packaged-run-by-us",
                allowed_hosts=("127.0.0.1",),
                private_network=True,
            )
        reg.agents_by_client_id[SAMPLE_CLIENT_ID] = Agent(
            name="agent-sample-lab",
            client_id=SAMPLE_CLIENT_ID,
            owner="owners",
            grants=tuple(Grant(a) for a in self.urls),
        )
        reg.agents_by_client_id[NOACCESS_CLIENT_ID] = Agent(
            name="agent-noaccess-lab", client_id=NOACCESS_CLIENT_ID, owner="owners"
        )
        return reg


@pytest.fixture
async def upstreams(node_servers: dict[str, str]) -> AsyncIterator[Upstreams]:
    """All four upstreams; the Python ones run under uvicorn for this test."""
    js = everything_js()
    stdio_port, py_port = free_port(), free_port()
    host_cfg = StdioHostConfig.from_env(
        {
            "MCPGW_STDIO_COMMAND": json.dumps(["node", str(js), "stdio"]),
            "MCPGW_STDIO_ALLOWED_HOSTS": json.dumps([f"127.0.0.1:{stdio_port}"]),
        }
    )
    host_app: Any = create_stdio_host(host_cfg, on_dead=lambda: None)
    async with serve(host_app, stdio_port), serve(py_modern_app(py_port), py_port):
        yield Upstreams(
            {
                **node_servers,
                "everything-stdio": f"http://127.0.0.1:{stdio_port}/mcp",
                "py-modern": f"http://127.0.0.1:{py_port}/mcp",
            }
        )
