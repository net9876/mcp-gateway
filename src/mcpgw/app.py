"""ASGI entry point: MCP data plane at /mcp, /healthz, and protected resource metadata.

Run with ``uvicorn mcpgw.app:create_app --factory`` or ``mcpgw serve``.
"""

from __future__ import annotations

import contextvars
import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

import anyio
import httpx2
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from mcpgw.audit.events import AuditEvent, AuditSink, StdoutJsonSink
from mcpgw.config import Settings
from mcpgw.dataplane.egress import TransportFactory
from mcpgw.dataplane.gateway import GatewayDeps, build_server, check_drift
from mcpgw.dataplane.upstream import UpstreamPool
from mcpgw.identity.tokens import AuthFailure, EntraTokenVerifier, JwksCache, JwksFetcher
from mcpgw.policy.opa import OpaPdp
from mcpgw.policy.pdp import PolicyDecisionPoint
from mcpgw.registry.static import Registry, load_registry

log = logging.getLogger(__name__)


@dataclass(slots=True)
class _AuthAttempt:
    failures: list[AuthFailure] = field(default_factory=list[AuthFailure])


_auth_attempt: contextvars.ContextVar[_AuthAttempt | None] = contextvars.ContextVar(
    "mcpgw_auth_attempt", default=None
)


def _record_failure(f: AuthFailure) -> None:
    holder = _auth_attempt.get()
    if holder is not None:
        holder.failures.append(f)


class AuthAuditMiddleware:
    """Emits one audit event for every request rejected with 401 (no/invalid token)."""

    def __init__(self, app: ASGIApp, audit: AuditSink, path_prefix: str = "/mcp"):
        self.app = app
        self.audit = audit
        self.prefix = path_prefix

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not str(scope.get("path", "")).startswith(self.prefix):
            await self.app(scope, receive, send)
            return
        holder = _AuthAttempt()
        token = _auth_attempt.set(holder)
        status: dict[str, int] = {}

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                status["code"] = int(message["status"])
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            _auth_attempt.reset(token)
        if status.get("code") == 401:
            has_header = any(k == b"authorization" for k, _ in scope.get("headers", []))
            failure = holder.failures[-1] if holder.failures else None
            self.audit.emit(
                AuditEvent(
                    method=str(scope.get("method", "")) + " " + str(scope.get("path", "")),
                    decision="deny",
                    agent_id=failure.client_id if failure else None,
                    error_code=failure.code
                    if failure
                    else ("invalid_token" if has_header else "missing_token"),
                    policy_id="gateway.authentication",
                )
            )


def _default_jwks_fetcher(url: str) -> JwksFetcher:
    async def fetch() -> dict[str, Any]:
        async with httpx2.AsyncClient(timeout=10.0, trust_env=False) as c:
            r = await c.get(url)
            r.raise_for_status()
            return r.json()

    return fetch


def _jwks_fetcher_for(settings: Settings) -> JwksFetcher:
    if settings.jwks_file is not None:
        path = settings.jwks_file
        log.warning("using local JWKS file %s: offline development mode, not for production", path)

        async def read_file() -> dict[str, Any]:
            return json.loads(await anyio.Path(path).read_text(encoding="utf-8"))

        return read_file
    return _default_jwks_fetcher(settings.effective_jwks_url)


async def _drift_loop(deps: GatewayDeps, interval: float) -> None:
    """LIFE-002: find changed tool definitions even when no agent is listing tools."""
    while True:
        await anyio.sleep(interval)
        await check_drift(deps)


def create_app(
    settings: Settings | None = None,
    *,
    registry: Registry | None = None,
    pdp: PolicyDecisionPoint | None = None,
    audit: AuditSink | None = None,
    jwks_fetcher: JwksFetcher | None = None,
    upstream_transport: TransportFactory | None = None,
) -> Starlette:
    settings = settings or Settings()
    if not settings.tenant_id and not settings.issuer:
        raise RuntimeError("MCPGW_TENANT_ID (or MCPGW_ISSUER) must be set")
    if not settings.audience:
        raise RuntimeError("MCPGW_AUDIENCE must list the gateway app's client ID / app ID URI")

    reg = registry or load_registry(settings.registry_dir, namespace=settings.governance_namespace)
    audit_sink = audit or StdoutJsonSink()
    policy = pdp or OpaPdp(settings.opa_url, timeout=settings.opa_timeout_seconds)
    upstreams = UpstreamPool(
        timeout=settings.upstream_timeout_seconds,
        tools_cache_seconds=settings.tools_cache_seconds,
        transport_factory=upstream_transport,
    )
    verifier = EntraTokenVerifier(
        jwks=JwksCache(
            jwks_fetcher or _jwks_fetcher_for(settings),
            ttl_seconds=settings.jwks_cache_seconds,
        ),
        issuer=settings.effective_issuer,
        audiences=settings.audience,
        registry=lambda: reg,
        resource_url=settings.resource_url,
        leeway_seconds=settings.clock_skew_seconds,
        on_failure=_record_failure,
    )
    deps = GatewayDeps(
        registry=lambda: reg,
        pdp=policy,
        upstreams=upstreams,
        audit=audit_sink,
        separator=settings.tool_separator,
        governance_namespace=settings.governance_namespace,
    )
    server = build_server(deps)

    async def healthz(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    mcp_app = server.streamable_http_app(
        streamable_http_path="/mcp",
        host=settings.bind_host,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=settings.allowed_hosts,
            allowed_origins=settings.allowed_origins,
        ),
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(settings.authorization_server),
            resource_server_url=AnyHttpUrl(settings.resource_url),
            required_scopes=None,
            validate_token_resource=False,
        ),
        token_verifier=verifier,
    )

    @asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        try:
            await policy.load_data(reg.to_policy_data())
        except Exception as exc:  # PDP may start later; decisions fail closed until it does
            log.warning("could not push registry data to PDP at startup: %s", type(exc).__name__)
        async with server.session_manager.run(), anyio.create_task_group() as tg:
            if settings.drift_check_seconds > 0:
                tg.start_soon(_drift_loop, deps, settings.drift_check_seconds)
            yield
            tg.cancel_scope.cancel()
        await upstreams.aclose()

    app = Starlette(
        routes=[Route("/healthz", healthz), Mount("/", app=mcp_app)],
        lifespan=lifespan,
    )
    app.add_middleware(AuthAuditMiddleware, audit=audit_sink)
    return app
