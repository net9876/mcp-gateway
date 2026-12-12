"""stdio host (PROTO-006, SEC-008): run one pinned stdio MCP server and serve it over
Streamable HTTP inside the environment, so the gateway reaches it like any other upstream.

One host process runs one server process (container per server instance). The server is
started once and kept for the life of the container. When it stops answering (a failed
call or health check followed by a failed tools/list probe), ``/healthz`` turns 503 and the host asks
itself to stop, so the platform restarts the container. The gateway in front applies identity, policy,
pinning and audit; the host only bridges transports.

The child process gets a minimal environment: the SDK's safe defaults (PATH, HOME, ...)
plus the variables named in ``MCPGW_STDIO_PASS_ENV``. Credentials therefore come from the
container's environment or secret store, never from a client token.

Configuration (environment):

- ``MCPGW_STDIO_COMMAND``: JSON list, the server command and arguments (required).
- ``MCPGW_STDIO_PASS_ENV``: comma-separated variable names passed to the server.
- ``MCPGW_STDIO_ALLOWED_HOSTS``: JSON list of Host header values to accept (DNS rebinding
  protection), e.g. ``["everything-stdio", "everything-stdio:*"]``.
- ``MCPGW_STDIO_PORT``: listen port (default 8080).
"""

from __future__ import annotations

import json
import logging
import os
import signal
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any, TypeVar

import anyio
import mcp_types as types
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

log = logging.getLogger(__name__)
T = TypeVar("T")

MAX_LIST_PAGES = 50
PING_SECONDS = 5.0


@dataclass(frozen=True, slots=True)
class StdioHostConfig:
    command: Sequence[str]
    pass_env: Sequence[str] = ()
    allowed_hosts: Sequence[str] = ()
    port: int = 8080

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> StdioHostConfig:
        env = os.environ if env is None else env
        raw = env.get("MCPGW_STDIO_COMMAND")
        if not raw:
            raise RuntimeError("MCPGW_STDIO_COMMAND must be a JSON list (command and arguments)")
        command = json.loads(raw)
        if not (isinstance(command, list) and command and all(isinstance(c, str) for c in command)):  # pyright: ignore[reportUnknownVariableType]
            raise RuntimeError("MCPGW_STDIO_COMMAND must be a non-empty JSON list of strings")
        hosts = json.loads(env.get("MCPGW_STDIO_ALLOWED_HOSTS", "[]"))
        pass_env = [v.strip() for v in env.get("MCPGW_STDIO_PASS_ENV", "").split(",") if v.strip()]
        return cls(
            command=list(command),  # pyright: ignore[reportUnknownArgumentType]
            pass_env=pass_env,
            allowed_hosts=[str(h) for h in hosts],
            port=int(env.get("MCPGW_STDIO_PORT", "8080")),
        )

    def server_parameters(self, env: Mapping[str, str] | None = None) -> StdioServerParameters:
        env = os.environ if env is None else env
        passed = {name: env[name] for name in self.pass_env if name in env}
        return StdioServerParameters(
            command=self.command[0], args=list(self.command[1:]), env=passed
        )


def _stop_process() -> None:
    log.error("stdio server is gone: stopping the host so the platform restarts it")
    os.kill(os.getpid(), signal.SIGTERM)


@dataclass
class _Child:
    client: Client | None = None
    dead: bool = False


def create_stdio_host(
    config: StdioHostConfig,
    *,
    params: StdioServerParameters | None = None,
    on_dead: Callable[[], None] = _stop_process,
) -> Starlette:
    child = _Child()
    params = params or config.server_parameters()

    def connected() -> Client:
        if child.client is None or child.dead:
            raise RuntimeError("stdio server is not running")
        return child.client

    async def alive() -> bool:
        if child.client is None or child.dead:
            return False
        try:
            with anyio.fail_after(PING_SECONDS):
                await child.client.list_tools()  # ping is gone in 2026-07-28
            return True
        except Exception:
            if not child.dead:
                child.dead = True
                on_dead()
            return False

    async def checked(call: Callable[[Client], Awaitable[T]]) -> T:
        try:
            return await call(connected())
        except Exception:
            await alive()  # tells a server error apart from a dead server
            raise

    async def list_tools(
        _ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        tools: list[types.Tool] = []
        cursor: str | None = None
        for _ in range(MAX_LIST_PAGES):
            page = await checked(lambda c, cur=cursor: c.list_tools(cursor=cur))
            tools.extend(page.tools)
            cursor = page.next_cursor
            if not cursor:
                break
        return types.ListToolsResult(tools=tools)

    async def call_tool(
        _ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        return await checked(lambda c: c.call_tool(params.name, params.arguments))

    server: Server[Any] = Server(
        "mcpgw-stdio-host", on_list_tools=list_tools, on_call_tool=call_tool
    )
    mcp_app = server.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        host="0.0.0.0",  # noqa: S104 - container port; Host header checked below
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=list(config.allowed_hosts)
        ),
    )

    async def healthz(_: Request) -> JSONResponse:
        ok = await alive()
        return JSONResponse(
            {"status": "ok" if ok else "unavailable"}, status_code=200 if ok else 503
        )

    async def run_child(
        *, task_status: anyio.abc.TaskStatus[None] = anyio.TASK_STATUS_IGNORED
    ) -> None:
        async with Client(params, mode="auto", cache=None) as client:
            child.client = client
            log.info("stdio server started: %s", config.command[0])
            task_status.started()
            await anyio.sleep_forever()

    @asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        async with server.session_manager.run(), anyio.create_task_group() as tg:
            await tg.start(run_child)
            yield
            tg.cancel_scope.cancel()
        child.client = None

    return Starlette(
        routes=[Route("/healthz", healthz), Mount("/", app=mcp_app)], lifespan=lifespan
    )


def serve_stdio_host() -> int:
    import uvicorn

    logging.basicConfig(level=logging.INFO)
    config = StdioHostConfig.from_env()
    uvicorn.run(
        create_stdio_host(config),
        host="0.0.0.0",  # noqa: S104 - container port
        port=config.port,
        log_level="info",
        proxy_headers=False,
    )
    return 0
