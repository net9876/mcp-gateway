"""M5c: stdio servers behind the stdio host (PROTO-006, SEC-008)."""

from __future__ import annotations

import json
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from starlette.applications import Starlette

from mcpgw.stdiohost import StdioHostConfig, create_stdio_host

pytestmark = pytest.mark.anyio

FIXTURE = str(Path(__file__).parent.parent / "fixtures" / "stdio_server.py")
HOST = "stdio-host.test"


def config(**kw: object) -> StdioHostConfig:
    env = {
        "MCPGW_STDIO_COMMAND": json.dumps([sys.executable, FIXTURE]),
        "MCPGW_STDIO_ALLOWED_HOSTS": json.dumps([HOST]),
        "MCPGW_STDIO_PASS_ENV": "FIXTURE_TOKEN",
        **{k: str(v) for k, v in kw.items()},
    }
    return StdioHostConfig.from_env(env)


@asynccontextmanager
async def host(
    cfg: StdioHostConfig, env: dict[str, str], deaths: list[int] | None = None
) -> AsyncIterator[Starlette]:
    record = deaths if deaths is not None else []
    app = create_stdio_host(
        cfg, params=cfg.server_parameters(env), on_dead=lambda: record.append(1)
    )
    async with app.router.lifespan_context(app):
        yield app


def http(app: Starlette, host_header: str = HOST) -> httpx2.AsyncClient:
    return httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url=f"http://{host_header}"
    )


@pytest.mark.req("PROTO-006")
@pytest.mark.parametrize("mode", ["2026-07-28", "legacy"])
async def test_stdio_server_served_over_streamable_http(mode: str) -> None:
    cfg = config()
    async with (
        host(cfg, {"FIXTURE_TOKEN": "from-secret-store"}) as app,
        http(app) as h,
        Client(
            streamable_http_client(f"http://{HOST}/mcp", http_client=h), mode=mode, cache=None
        ) as c,  # type: ignore[arg-type]
    ):
        assert (await h.get("/healthz")).json() == {"status": "ok"}
        assert sorted(t.name for t in (await c.list_tools()).tools) == ["crash", "echo", "env"]
        r = await c.call_tool("echo", {"text": "hi"})
        assert r.content[0].text == "echo: hi"  # type: ignore[union-attr]


@pytest.mark.req("SEC-008")
async def test_server_gets_only_declared_environment() -> None:
    cfg = config()
    env = {"FIXTURE_TOKEN": "declared", "GATEWAY_SECRET": "must-not-leak"}
    async with (
        host(cfg, env) as app,
        http(app) as h,
        Client(streamable_http_client(f"http://{HOST}/mcp", http_client=h), cache=None) as c,
    ):

        async def read(name: str) -> str:
            r = await c.call_tool("env", {"name": name})
            return r.content[0].text  # type: ignore[union-attr]

        assert await read("FIXTURE_TOKEN") == "declared"
        assert await read("GATEWAY_SECRET") == "<unset>"


@pytest.mark.req("PROTO-013")
async def test_unknown_host_header_refused() -> None:
    async with host(config(), {}) as app, http(app, "attacker.example") as h:
        r = await h.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            headers={"Accept": "application/json, text/event-stream"},
        )
    assert r.status_code == 421


@pytest.mark.req("PROTO-006")
async def test_dead_server_makes_host_unhealthy_and_stop() -> None:
    deaths: list[int] = []
    async with (
        host(config(), {}, deaths) as app,
        http(app) as h,
        Client(streamable_http_client(f"http://{HOST}/mcp", http_client=h), cache=None) as c,
    ):
        with pytest.raises(Exception):  # noqa: B017 - the connection error type is the SDK's
            await c.call_tool("crash", {})
        assert deaths == [1]  # the host asked to be stopped (SIGTERM in production)
        r = await h.get("/healthz")
        assert r.status_code == 503 and r.json() == {"status": "unavailable"}
        assert deaths == [1]  # only once


def test_config_validation() -> None:
    with pytest.raises(RuntimeError):
        StdioHostConfig.from_env({})
    with pytest.raises(RuntimeError):
        StdioHostConfig.from_env({"MCPGW_STDIO_COMMAND": '"npx"'})
    cfg = config(MCPGW_STDIO_PORT=9000)
    assert cfg.port == 9000 and cfg.pass_env == ["FIXTURE_TOKEN"]
