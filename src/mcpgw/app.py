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
from mcp.server.auth.routes import create_protected_resource_routes
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from mcpgw import telemetry
from mcpgw.admin.api import AdminDeps, admin_routes
from mcpgw.audit.chain import AuditChainWriter, ChainedSink
from mcpgw.audit.events import AuditEvent, AuditSink, StdoutJsonSink
from mcpgw.config import Settings
from mcpgw.credentials.obo import (
    DelegatedTokens,
    EntraOnBehalfOf,
    TokenExchanger,
    managed_identity_assertion,
)
from mcpgw.credentials.store import SecretCache, secret_store_from
from mcpgw.dataplane.admission import AdmissionStore, admission_store_from
from mcpgw.dataplane.breaker import BreakerSettings
from mcpgw.dataplane.dlp import DlpActions
from mcpgw.dataplane.egress import TransportFactory
from mcpgw.dataplane.gateway import (
    SCOPE_KEY,
    GatewayDeps,
    breakers_for,
    build_server,
    check_drift,
)
from mcpgw.dataplane.ingress import IngressLimitMiddleware
from mcpgw.dataplane.limits import GatewayLimits, Rate
from mcpgw.dataplane.metrics import TrafficMetrics
from mcpgw.dataplane.tracing import TraceContextMiddleware
from mcpgw.dataplane.upstream import UpstreamPool
from mcpgw.identity.delegation import DelegationVerifier
from mcpgw.identity.grants import GrantAuthority, HttpGrantAuthority, managed_identity_token
from mcpgw.identity.tokens import AuthFailure, EntraTokenVerifier, JwksCache, JwksFetcher
from mcpgw.policy.opa import OpaPdp
from mcpgw.policy.pdp import PolicyDecisionPoint
from mcpgw.registry.static import Registry, load_registry
from mcpgw.sessions.handshake import HandshakeSessions
from mcpgw.sessions.store import StateStore, state_store_from
from mcpgw.store.db import make_engine
from mcpgw.store.db import sessionmaker as db_sessionmaker
from mcpgw.store.sync import RegistryHolder, bootstrap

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


def _is_mcp_path(path: str) -> bool:
    return path.startswith("/mcp") or path.startswith("/servers/")


class ServerScopeMiddleware:
    """Per-server endpoints: ``/servers/{alias}/mcp`` is served by the same MCP app as
    ``/mcp``, with the alias in the ASGI scope so handlers see only that server."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = str(scope.get("path", ""))
        if scope["type"] == "http" and path.startswith("/servers/"):
            alias, _, rest = path[len("/servers/") :].partition("/")
            if alias and rest.rstrip("/") == "mcp":
                scope = {**scope, "path": "/mcp", "raw_path": b"/mcp", SCOPE_KEY: alias}
            else:
                response = JSONResponse({"error": "not_found"}, status_code=404)
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


class BodyLimitMiddleware:
    """POL-006: refuse MCP HTTP requests whose body exceeds ``limit`` bytes (413)."""

    def __init__(self, app: ASGIApp, limit: int):
        self.app = app
        self.limit = limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not _is_mcp_path(str(scope.get("path", ""))):
            await self.app(scope, receive, send)
            return
        declared = dict(scope.get("headers", [])).get(b"content-length")
        if declared is not None and declared.isdigit() and int(declared) > self.limit:
            await self._too_large(scope, receive, send)
            return
        # No (or a false) Content-Length: read and count the body before the app sees it.
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] != "http.request":
                break
            body += message.get("body", b"")
            if len(body) > self.limit:
                await self._too_large(scope, receive, send)
                return
            if not message.get("more_body", False):
                break
        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await self.app(scope, replay, send)

    async def _too_large(self, scope: Scope, receive: Receive, send: Send) -> None:
        response = JSONResponse(
            {"error": "payload_too_large", "limit_bytes": self.limit}, status_code=413
        )
        await response(scope, receive, send)


class AuthAuditMiddleware:
    """Emits one audit event for every request rejected with 401 (no/invalid token)."""

    def __init__(self, app: ASGIApp, audit: AuditSink):
        self.app = app
        self.audit = audit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not _is_mcp_path(str(scope.get("path", ""))):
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
                    server=scope.get(SCOPE_KEY),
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


def _delegations_for(settings: Settings) -> DelegationVerifier | None:
    parts = (settings.delegation_issuer, settings.delegation_audience, settings.delegation_keys)
    if not any(parts):
        return None
    if not settings.delegation_issuer or not settings.delegation_audience:
        raise RuntimeError("MCPGW_DELEGATION_ISSUER, _AUDIENCE and _KEYS must be set together")
    if not settings.delegation_keys:
        raise RuntimeError("MCPGW_DELEGATION_KEYS must name at least one public key")
    return DelegationVerifier(
        issuer=settings.delegation_issuer,
        audience=settings.delegation_audience,
        keys=settings.delegation_keys,
    )


def create_app(
    settings: Settings | None = None,
    *,
    registry: Registry | None = None,
    pdp: PolicyDecisionPoint | None = None,
    audit: AuditSink | None = None,
    jwks_fetcher: JwksFetcher | None = None,
    upstream_transport: TransportFactory | None = None,
    secrets: SecretCache | None = None,
    state_store: StateStore | None = None,
    admission_store: AdmissionStore | None = None,
    token_exchanger: TokenExchanger | None = None,
    grant_authority: GrantAuthority | None = None,
) -> Starlette:
    settings = settings or Settings()
    # OBS-001 (ADR 0013): before any meter or tracer is used; off without an OTLP endpoint.
    telemetry_shutdown = telemetry.configure()
    if not settings.tenant_id and not settings.issuer:
        raise RuntimeError("MCPGW_TENANT_ID (or MCPGW_ISSUER) must be set")
    if not settings.audience:
        raise RuntimeError("MCPGW_AUDIENCE must list the gateway app's client ID / app ID URI")

    holder = RegistryHolder(
        registry or load_registry(settings.registry_dir, namespace=settings.governance_namespace)
    )
    engine = (
        make_engine(
            settings.database_url,
            entra_auth=settings.database_entra_auth,
            azure_client_id=settings.azure_client_id,
        )
        if settings.database_url
        else None
    )
    serve_mcp = settings.role != "controlplane"
    serve_admin = settings.role != "dataplane"
    sessions = db_sessionmaker(engine) if engine else None
    audit_sink: AuditSink = audit or StdoutJsonSink()
    chain: AuditChainWriter | None = None
    if sessions is not None and settings.audit_chain:  # AUD-003, ADR 0012
        chained = ChainedSink(audit_sink, max_pending=settings.audit_chain_max_pending)
        chain = AuditChainWriter(chained, sessions, batch=settings.audit_chain_batch)
        audit_sink = chained
    policy = pdp or OpaPdp(
        settings.opa_url, timeout=settings.opa_timeout_seconds, shadow=settings.shadow_policy
    )
    upstreams = UpstreamPool(
        timeout=settings.upstream_timeout_seconds,
        tools_cache_seconds=settings.tools_cache_seconds,
        transport_factory=upstream_transport,
        secrets=secrets
        or secret_store_from(
            key_vault_url=settings.key_vault_url,
            azure_client_id=settings.azure_client_id,
            ttl=settings.secret_cache_seconds,
        ),
    )
    if token_exchanger is None and settings.obo_client_id:
        token_exchanger = EntraOnBehalfOf(
            token_url=settings.token_url,
            client_id=settings.obo_client_id,
            client_assertion=managed_identity_assertion(settings.azure_client_id),
            audiences=settings.obo_audiences,
        )
    if grant_authority is None and settings.grant_authority_url:
        if not settings.grant_authority_scope:
            raise RuntimeError("MCPGW_GRANT_AUTHORITY_URL needs MCPGW_GRANT_AUTHORITY_SCOPE")
        grant_authority = HttpGrantAuthority(
            settings.grant_authority_url,
            managed_identity_token(settings.grant_authority_scope, settings.azure_client_id),
        )
    user_tokens = DelegatedTokens(token_exchanger) if token_exchanger is not None else None
    verifier = EntraTokenVerifier(
        jwks=JwksCache(
            jwks_fetcher or _jwks_fetcher_for(settings),
            ttl_seconds=settings.jwks_cache_seconds,
        ),
        issuer=settings.effective_issuer,
        audiences=settings.audience,
        registry=lambda: holder.current,
        resource_url=settings.resource_url,
        leeway_seconds=settings.clock_skew_seconds,
        on_failure=_record_failure,
        user_scope=settings.user_scope,
        user_client_ids=settings.user_client_ids,
    )
    # ADR 0011: counters shared by all replicas; the memory store refuses to run on several.
    admission = admission_store or admission_store_from(
        settings.admission_store, replicas=settings.dataplane_replicas, sessions=sessions
    )
    metrics = TrafficMetrics()
    breakers = breakers_for(
        BreakerSettings(
            failure_threshold=settings.breaker_failure_threshold,
            window_seconds=settings.breaker_window_seconds,
            cooldown_seconds=settings.breaker_cooldown_seconds,
            half_open_probes=settings.breaker_half_open_probes,
        ),
        audit_sink,
        metrics,
    )
    metrics.breaker_states = breakers.states
    deps = GatewayDeps(
        admission=admission,
        breakers=breakers,
        metrics=metrics,
        registry=lambda: holder.current,
        pdp=policy,
        upstreams=upstreams,
        delegations=_delegations_for(settings),
        user_tokens=user_tokens,
        grant_authority=grant_authority,
        audit=audit_sink,
        separator=settings.tool_separator,
        governance_namespace=settings.governance_namespace,
        dlp_actions=DlpActions(settings.dlp_request_action, settings.dlp_response_action),
        limits=GatewayLimits(
            agent_rate=_rate(settings.rate_limit_per_agent),
            agent_server_rate=_rate(settings.rate_limit_per_agent_server),
            agent_calls_per_hour=settings.agent_calls_per_hour,
            agent_calls_per_day=settings.agent_calls_per_day,
            destructive_calls_per_hour=settings.destructive_calls_per_hour,
            destructive_calls_per_day=settings.destructive_calls_per_day,
            agent_concurrency=settings.agent_max_concurrency,
            server_concurrency=settings.server_max_concurrency,
            timeout_seconds=settings.upstream_timeout_seconds,
            max_request_bytes=settings.max_request_bytes,
            max_response_bytes=settings.max_response_bytes,
            max_json_depth=settings.max_json_depth,
        ),
    )
    server = build_server(deps)

    async def healthz(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    # PROTO-003: the SDK serves every request statelessly; HandshakeSessions keeps the
    # 2025-era sessions in a store shared by all replicas (ADR 0009).
    store = state_store or state_store_from(
        settings.state_store,
        idle_seconds=settings.session_idle_seconds,
        max_sessions=settings.max_sessions,
        redis_url=settings.redis_url,
        sessions=sessions,
    )
    mcp_app = server.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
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
    manager = server.session_manager
    # The SDK types this attribute as its body-limit wrapper; any ASGI app works here.
    sessions_layer: Any = HandshakeSessions(
        manager.asgi_app, store, audit_sink, manager.security_settings
    )
    manager.asgi_app = sessions_layer

    async def push_policy_data(reg: Registry) -> None:
        try:
            await policy.load_data(reg.to_policy_data())
        except Exception as exc:  # PDP may start later; decisions fail closed until it does
            log.warning("could not push registry data to PDP: %s", type(exc).__name__)

    async def on_registry_change(reg: Registry) -> None:
        upstreams.invalidate()
        await push_policy_data(reg)

    async def refresh() -> bool:
        assert sessions is not None
        return await holder.refresh(sessions, on_change=on_registry_change)

    async def refresh_loop(interval: float) -> None:
        while True:
            await anyio.sleep(interval)
            # Shielded: shutdown cancels the sleep, never a half-finished database call
            # (a cancelled driver call can leave a pooled connection that dispose() waits on).
            with anyio.CancelScope(shield=True), anyio.move_on_after(max(interval, 5.0) * 3):
                try:
                    await refresh()
                except Exception as exc:  # keep serving the last good registry
                    log.warning("registry refresh failed: %s", type(exc).__name__)

    routes: list[Route | Mount] = [Route("/healthz", healthz)]
    if sessions is not None and serve_admin:
        routes += admin_routes(
            AdminDeps(
                sessions=sessions,
                verifier=verifier,
                registry=lambda: holder.current,
                audit=audit_sink,
                registry_dir=settings.registry_dir,
                registry_release=settings.registry_release,
                namespace=settings.governance_namespace,
                refresh=refresh,
            )
        )
    if serve_mcp:
        if settings.scopes_supported:
            # RFC 9728 scopes_supported: what a host requests for a user (IDN-001, ADR 0016).
            # The SDK only advertises required_scopes, which it would also demand of every
            # token, agents' app-only tokens included; this route answers first instead.
            routes += create_protected_resource_routes(
                resource_url=AnyHttpUrl(settings.resource_url),
                authorization_servers=[AnyHttpUrl(settings.authorization_server)],
                scopes_supported=settings.scopes_supported,
            )
        routes.append(Mount("/", app=mcp_app))

    @asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        if engine is not None:
            if settings.apply_on_start:
                await bootstrap(
                    engine,
                    settings.registry_dir,
                    namespace=settings.governance_namespace,
                    release=settings.registry_release,
                )
            await refresh()  # serve the database registry from the first request
        else:
            await push_policy_data(holder.current)
        async with server.session_manager.run(), anyio.create_task_group() as tg:
            if settings.drift_check_seconds > 0 and serve_admin:  # drift monitor: control plane
                tg.start_soon(_drift_loop, deps, settings.drift_check_seconds)
            if engine is not None and settings.registry_refresh_seconds > 0:
                tg.start_soon(refresh_loop, settings.registry_refresh_seconds)
            if chain is not None:
                tg.start_soon(chain.run, settings.audit_chain_flush_seconds)
            yield
            tg.cancel_scope.cancel()
        await upstreams.aclose()
        if user_tokens is not None:
            await user_tokens.aclose()
        if grant_authority is not None:
            await grant_authority.aclose()
        await store.aclose()
        await admission.aclose()
        if engine is not None:
            await engine.dispose()
        if telemetry_shutdown is not None:  # flush the last spans and metrics
            await anyio.to_thread.run_sync(telemetry_shutdown)

    app = Starlette(routes=routes, lifespan=lifespan)
    app.state.deps = deps  # tests and diagnostics
    app.state.audit_chain = chain
    # Outermost last: scope rewrite, then body limit, then auth audit around the MCP app.
    app.add_middleware(AuthAuditMiddleware, audit=audit_sink)
    app.add_middleware(BodyLimitMiddleware, limit=settings.max_http_body_bytes)
    if settings.ingress_rate_per_client:
        app.add_middleware(
            IngressLimitMiddleware,
            rate=Rate.parse(settings.ingress_rate_per_client),
            trust_forwarded_for=settings.trust_forwarded_for,
            metrics=metrics,
            is_mcp_path=_is_mcp_path,
        )
    app.add_middleware(ServerScopeMiddleware)
    # PROTO-017: a trace context sent only as HTTP headers parents the SDK's request span.
    app.add_middleware(TraceContextMiddleware)
    return app


def _rate(text: str | None) -> Rate | None:
    return Rate.parse(text) if text else None
