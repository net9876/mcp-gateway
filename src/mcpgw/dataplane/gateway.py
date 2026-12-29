"""The data-plane pipeline: authenticate → resolve principal → authorize → route → audit.

Implemented as handlers on the SDK's low-level ``Server``; the SDK owns the client-facing
protocol (revision negotiation, Streamable HTTP, ``Mcp-Method``/``Mcp-Name`` header
checks), the gateway owns governance.
"""

from __future__ import annotations

import contextvars
import json
import logging
import re
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import anyio
import mcp_types as types
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.shared.exceptions import MCPError
from mcp_types.jsonrpc import MISSING_REQUIRED_CLIENT_CAPABILITY
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from mcpgw.audit.events import AuditEvent, AuditSink, argument_hash
from mcpgw.credentials.obo import CallCredential, DelegatedTokens, ExchangeError, Subject
from mcpgw.dataplane import dlp, pins, toolscan, tracing
from mcpgw.dataplane.admission import (
    AdmissionStore,
    AdmissionUnavailable,
    MemoryAdmissionStore,
    Refusal,
    Scope,
)
from mcpgw.dataplane.breaker import Breakers, BreakerSettings, State
from mcpgw.dataplane.egress import HttpOutcome, observe_http
from mcpgw.dataplane.limits import GatewayLimits, Rate, effective, json_depth, json_size
from mcpgw.dataplane.metrics import TrafficMetrics
from mcpgw.dataplane.upstream import UpstreamPool
from mcpgw.identity.delegation import HEADER as DELEGATION_HEADER
from mcpgw.identity.delegation import Delegation, DelegationError, DelegationVerifier
from mcpgw.identity.grants import GrantAuthority, GrantRefused, GrantUnavailable
from mcpgw.identity.tokens import Principal, principal_from
from mcpgw.policy.pdp import SHADOW_UNAVAILABLE, Decision, PolicyDecisionPoint
from mcpgw.registry.static import Registry, UpstreamServer

log = logging.getLogger(__name__)

# JSON-RPC server-defined error codes used by the gateway.
ERR_FORBIDDEN = -32003
ERR_UNKNOWN_TOOL = -32602  # INVALID_PARAMS, as the spec uses for unknown tools
ERR_UPSTREAM = -32002
ERR_UNAUTHENTICATED = -32001
ERR_RATE_LIMITED = -32004
RESULT_FIELDS = "mcpgw.result_fields"
ERR_LIMIT = -32005  # payload size / depth limits (POL-006)
ERR_UNAVAILABLE = -32007  # a gateway dependency (limit store) is down (POL-013)
# Architecture D6: the upstream needs a server-to-client request (elicitation, roots, ...)
# that the gateway does not bridge in R1.
ERR_UNBRIDGEABLE = -32006

# Tool names clients can rely on (MCP tool-name guidance: 1-128 of A-Z a-z 0-9 _ - .).
TOOL_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
SCOPE_KEY = "mcpgw.server"  # ASGI scope key set for /servers/{alias}/mcp


@dataclass(frozen=True, slots=True)
class GatewayDeps:
    registry: Callable[[], Registry]
    pdp: PolicyDecisionPoint
    upstreams: UpstreamPool
    audit: AuditSink
    separator: str = "."
    governance_namespace: str = "io.github.net9876.mcpgw/gateway"
    # (server, tool, live hash) already reported as drifted by this process.
    drift_reported: set[tuple[str, str, str]] = field(default_factory=set[tuple[str, str, str]])
    limits: GatewayLimits = field(default_factory=GatewayLimits)
    admission: AdmissionStore = field(default_factory=MemoryAdmissionStore)
    breakers: Breakers = field(default_factory=Breakers)
    metrics: TrafficMetrics = field(default_factory=TrafficMetrics)
    # (server, exposed name, problem) already reported as a collision by this process.
    collisions_reported: set[tuple[str, str, str]] = field(
        default_factory=set[tuple[str, str, str]]
    )
    dlp_actions: dlp.DlpActions = field(default_factory=dlp.DlpActions)  # SEC-010 defaults
    # ADR 0018. None = not configured: whatever needs it is refused.
    delegations: DelegationVerifier | None = None
    user_tokens: DelegatedTokens | None = None
    # ADR 0019. None = every call under a task grant is refused.
    grant_authority: GrantAuthority | None = None


# Per-request record (NFR-PERF-001, OBS-002): stages add milliseconds here while a request
# runs, the audit event of a tools/call carries them in detail["timing_ms"], and the
# request metric and span take the outcome and the (bounded) server/tool labels.
@dataclass
class _Timing:
    started: float
    stages: dict[str, float] = field(default_factory=dict[str, float])
    server: str | None = None
    tool: str | None = None
    outcome: str | None = None
    error: str | None = None

    def breakdown(self, total_ms: float) -> dict[str, float]:
        """Stages plus ``gateway``: what the gateway itself added (total minus the time
        spent waiting on the upstream)."""
        upstream = self.stages.get("upstream", 0.0) + self.stages.get("tool_lookup", 0.0)
        return {**self.stages, "gateway": round(max(total_ms - upstream, 0.0), 2)}

    def stamp(self, event: AuditEvent) -> None:
        """Set the total latency and the breakdown on the audit event."""
        event.latency_ms = round((time.perf_counter() - self.started) * 1000, 1)
        event.detail["timing_ms"] = {
            **self.breakdown(event.latency_ms),
            "total": event.latency_ms,
        }


_TIMING: contextvars.ContextVar[_Timing | None] = contextvars.ContextVar(
    "mcpgw_timing", default=None
)


def _add_time(stage: str, since: float, *, span: bool = True) -> None:
    timing = _TIMING.get()
    if timing is not None:
        ms = (time.perf_counter() - since) * 1000
        timing.stages[stage] = round(timing.stages.get(stage, 0.0) + ms, 2)
    if span:
        tracing.stage_span(stage, since)


def _mark(decision: str, error: str | None = None) -> None:
    """The request's outcome for its metric and span (the audit event has its own)."""
    timing = _TIMING.get()
    if timing is not None:
        timing.outcome, timing.error = decision, error


def _label(*, server: str | None = None, tool: str | None = None) -> None:
    timing = _TIMING.get()
    if timing is not None:
        if server is not None:
            timing.server = server
        if tool is not None:
            timing.tool = tool


DELEGATION = "mcpgw.delegation"  # ADR 0018
DELEGATION_LIMIT = "mcpgw.delegation_limit"
TASK_GRANT = "mcpgw.task_grant"  # ADR 0019
CALL_ID_META = "io.github.net9876.a2agw/call-id"
"""``_meta`` key: one ID for all attempts of one call. Without it, the same tool with the same
arguments under one grant is the same call."""
USER_REQUIRED = "mcpgw.user_required"
SUSPENDED = "mcpgw.suspended"
RATE_LIMITED = "mcpgw.rate_limited"
QUOTA_EXCEEDED = "mcpgw.quota_exceeded"
STORE_UNAVAILABLE = "mcpgw.limit_store_unavailable"
CONCURRENCY_LIMITED = "mcpgw.concurrency_limited"
CIRCUIT_OPEN = "mcpgw.circuit_open"
BREAKER = "mcpgw.circuit_breaker"
# A lease outlives the tool timeout by this much before a dead replica's slot is freed.
LEASE_MARGIN_SECONDS = 30.0
REFUSAL_POLICY = {"rate": RATE_LIMITED, "quota": QUOTA_EXCEEDED, "concurrency": CONCURRENCY_LIMITED}
COLLISION = "mcpgw.tool_collision"
UNBRIDGEABLE = "mcpgw.unbridgeable"
DLP_REQUEST = "mcpgw.dlp_request"
DLP_RESPONSE = "mcpgw.dlp_response"
MAX_SHADOW_DIFFS = 20  # per tools/list audit event; the counts are always exact
_KIND_WORDS = {"secret": "a secret", "pan": "a card number"}


def _what(found: dlp.Scan) -> str:
    return " and ".join(_KIND_WORDS[k] for k in found.kinds)


def _shadow_result(enforced: Decision, shadow: Decision) -> str:
    """POL-004: how the shadow policy's decision compares with the enforced one."""
    if shadow.policy_id == SHADOW_UNAVAILABLE:
        return "error"
    if shadow.allow == enforced.allow:
        return "match"
    return "would_allow" if shadow.allow else "would_deny"


def endpoint_scope(ctx: ServerRequestContext[Any]) -> str | None:
    """The server alias of a per-server endpoint, or None on the aggregated /mcp."""
    request = ctx.request
    scope = getattr(request, "scope", None)
    return scope.get(SCOPE_KEY) if isinstance(scope, dict) else None  # type: ignore[union-attr]


def report_collision(deps: GatewayDeps, server: str, name: str, problem: str) -> None:
    """SEC-006: audit each name problem once per process; the tool is not served."""
    key = (server, name, problem)
    if key in deps.collisions_reported:
        return
    deps.collisions_reported.add(key)
    log.warning("tool %r of server %s not served: %s", name, server, problem)
    deps.audit.emit(
        AuditEvent(
            method="registry/collision",
            decision="deny",
            request_id=str(uuid.uuid4()),
            server=server,
            tool=name,
            policy_id=COLLISION,
            detail={"problem": problem},
        )
    )


PIN_POLICY = {"drifted": "mcpgw.tool_drift", "unpinned": "mcpgw.tool_not_pinned"}


def report_flagged(
    deps: GatewayDeps, server: UpstreamServer, tool: types.Tool, found: tuple[Any, ...]
) -> None:
    """SEC-004: audit each flagged definition once per process (rules and paths only)."""
    key = (server.alias, tool.name, "flagged:" + pins.definition_hash(tool))
    if key in deps.drift_reported:
        return
    deps.drift_reported.add(key)
    log.warning("tool %s.%s hidden: definition flagged for review", server.alias, tool.name)
    deps.audit.emit(
        AuditEvent(
            method="registry/flagged",
            decision="deny",
            request_id=uuid.uuid4().hex,
            server=server.alias,
            tool=tool.name,
            policy_id=toolscan.FLAGGED,
            detail={"findings": [str(f) for f in found[:20]]},
        )
    )


def pinned_tools(
    deps: GatewayDeps, server: UpstreamServer, tools: list[types.Tool]
) -> list[types.Tool]:
    """Tools the gateway may serve for ``server``; report each new drift once (LIFE-002).

    Without enforced pins, a tool whose definition is flagged (SEC-004) is not served:
    pinning it is the review that lets it through."""
    if not pins.enforced(server):
        out_unpinned: list[types.Tool] = []
        for tool in tools:
            found = toolscan.scan(tool)
            if found:
                report_flagged(deps, server, tool, found)
            else:
                out_unpinned.append(tool)
        return out_unpinned
    assert server.pinned_tools is not None
    out: list[types.Tool] = []
    for tool in tools:
        state, digest = pins.status(server, tool)
        if state == "pinned":
            out.append(tool)
            continue
        key = (server.alias, tool.name, digest)
        if key in deps.drift_reported:
            continue
        deps.drift_reported.add(key)
        log.warning("tool %s.%s hidden: %s", server.alias, tool.name, state)
        deps.audit.emit(
            AuditEvent(
                method="registry/drift",
                decision="deny",
                request_id=uuid.uuid4().hex,
                server=server.alias,
                tool=tool.name,
                policy_id=PIN_POLICY[state],
                detail={"pinned_hash": server.pinned_tools.get(tool.name), "live_hash": digest},
            )
        )
    return out


async def check_drift(deps: GatewayDeps) -> None:
    """Periodic refresh: re-list pinned servers so drift is found without agent traffic."""
    for server in deps.registry().servers.values():
        if not pins.enforced(server):
            continue
        deps.upstreams.invalidate(server.alias)
        try:
            pinned_tools(deps, server, await deps.upstreams.list_tools(server))
        except Exception as exc:
            log.warning("drift check %s failed: %s", server.alias, type(exc).__name__)


def _request_id(ctx: ServerRequestContext[Any]) -> str:
    return str(ctx.request_id) if ctx.request_id is not None else uuid.uuid4().hex


def _trace_id(ctx: ServerRequestContext[Any]) -> str | None:
    """The request span's trace id: the caller's when it sent a valid trace context
    (``_meta`` or ``traceparent`` header), else a new one when tracing is on, else None."""
    return tracing.current_trace_id()


def _policy_input(
    principal: Principal,
    action: str,
    server: UpstreamServer,
    tool: str | None,
    destructive: bool,
    request_id: str,
) -> dict[str, Any]:
    who: dict[str, Any] = {
        "type": principal.kind,
        "id": principal.subject,
        "client_id": principal.client_id,
        "roles": list(principal.roles),
    }
    if principal.agent is not None:
        who["owner"] = principal.agent.owner
    if principal.user_id is not None:
        who["user"] = {"id": principal.user_id}  # IDN-007: actor (agent) and subject (user)
    return {
        "principal": who,
        "action": action,
        "resource": {
            "server": server.alias,
            "tool": tool,
            "tier": server.tier,
            "hosting": server.hosting,
            "state": server.state,
            "destructive": destructive,
        },
        "context": {
            "request_id": request_id,
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
    }


def _identity_detail(principal: Principal, delegation: Delegation | None) -> dict[str, Any]:
    """Who and through what, for correlated audit. IDs only: no tokens, no content."""
    detail: dict[str, Any] = {}
    if principal.tenant_id is not None:
        detail["tenant"] = principal.tenant_id
    if delegation is not None:
        detail["origin"] = delegation.origin
        detail["chain"] = delegation.chain
        if delegation.grant is not None:
            g = delegation.grant
            detail["task_grant"] = {
                "grant": g.grant_id,
                "task": g.task,
                "resource": g.resource,
                "holder": g.holder,
            }
    return detail


def _subject(principal: Principal) -> Subject:
    """The caller as an on-behalf-of subject; fails closed when anything is missing."""
    token = get_access_token()
    if (
        token is None
        or token.expires_at is None
        or principal.user_id is None
        or not principal.tenant_id
    ):
        raise ExchangeError("no_user")
    return Subject(
        tenant_id=principal.tenant_id,
        user_id=principal.user_id,
        actor=principal.client_id,
        expires_at=float(token.expires_at),
        assertion=token.token,
    )


def _identity_limit(
    principal: Principal, delegation: Delegation | None, server: UpstreamServer, tool: str
) -> tuple[str, str] | None:
    """What the call's own identity context rules out before policy (ADR 0018)."""
    if server.user_identity and principal.user_id is None:
        return USER_REQUIRED, "this server is only for a signed-in user"
    if delegation is not None and not delegation.allows(server.alias, tool):
        return DELEGATION_LIMIT, "the tool is outside the limits of this delegation"
    return None


def _is_destructive(server: UpstreamServer, tool: types.Tool | None, name: str) -> bool:
    """Manifest-declared destructive tools, plus upstream hints that say so.

    Upstream hints are untrusted, so they can only make a tool *more* restricted.
    """
    if name in server.destructive_tools:
        return True
    ann = tool.annotations if tool is not None else None
    if ann is None:
        return False
    return ann.destructive_hint is True and ann.read_only_hint is not True


def _required_capabilities(data: Any) -> list[str]:
    caps: Any = data.get("requiredCapabilities") if isinstance(data, dict) else None  # pyright: ignore[reportUnknownMemberType]
    return [str(k) for k in caps] if isinstance(caps, dict) else []  # pyright: ignore[reportUnknownVariableType]


def build_server(deps: GatewayDeps) -> Server[Any]:
    sep = deps.separator

    async def require_principal(method: str, ctx: ServerRequestContext[Any]) -> Principal:
        principal = principal_from(get_access_token(), deps.registry())
        if principal is None:
            _mark("deny", "unauthenticated")
            deps.audit.emit(
                AuditEvent(
                    method=method,
                    decision="deny",
                    request_id=_request_id(ctx),
                    trace_id=_trace_id(ctx),
                    error_code="unauthenticated",
                )
            )
            raise MCPError(ERR_UNAUTHENTICATED, "Unauthenticated")
        reg = deps.registry()
        suspended = (
            principal.agent is not None and reg.suspended("agent", principal.agent.name)
        ) or (principal.user_id is not None and reg.suspended("user", principal.user_id))
        if suspended:
            what = "agent" if principal.kind == "agent" else "caller"
            _mark("deny", "forbidden")
            deps.audit.emit(
                AuditEvent(
                    method=method,
                    decision="deny",
                    request_id=_request_id(ctx),
                    trace_id=_trace_id(ctx),
                    agent_id=principal.client_id,
                    agent_name=principal.agent_name,
                    user_id=principal.user_id,
                    policy_id=SUSPENDED,
                    error_code="forbidden",
                )
            )
            raise MCPError(
                ERR_FORBIDDEN,
                f"Denied by policy {SUSPENDED}: {what} is suspended",
                data={"policy_id": SUSPENDED, "reason": f"{what} is suspended"},
            )
        # POL-005: every request of an agent (listing included) shares one bucket.
        agent_rate = deps.limits.agent_rate
        await admit(
            method,
            ctx,
            principal,
            [Scope("agent", ("agent", principal.subject), (agent_rate,) if agent_rate else ())],
            server=None,
            tool=None,
        )
        return principal

    def delegation_for(
        method: str, ctx: ServerRequestContext[Any], principal: Principal
    ) -> Delegation | None:
        """The verified limits this request inherited. A bad assertion is refused even when
        none is required: ignoring it would widen what the caller was given."""
        request: Any = ctx.request
        values = request.headers.getlist(DELEGATION_HEADER) if request is not None else []
        required = principal.agent is not None and principal.agent.requires_delegation
        code: str | None = None
        if required and principal.user_id is None:
            code = "delegation_user_missing"  # never downgraded to the agent's own rights
        elif not values:
            code = "delegation_missing" if required else None
        elif len(values) > 1:
            code = "delegation_invalid"
        elif deps.delegations is None:
            code = "delegation_untrusted"
        else:
            try:
                found = deps.delegations.verify(values[0], principal)
                needs_grant = principal.agent is not None and principal.agent.requires_grant
                if found.grant is not None or not needs_grant:
                    return found
                code = "grant_missing"
            except DelegationError as exc:
                code = exc.code
        if code is None:
            return None
        _mark("deny", code)
        deps.audit.emit(
            AuditEvent(
                method=method,
                decision="deny",
                request_id=_request_id(ctx),
                trace_id=_trace_id(ctx),
                agent_id=principal.client_id,
                agent_name=principal.agent_name,
                user_id=principal.user_id,
                policy_id=DELEGATION,
                error_code=code,
            )
        )
        raise MCPError(
            ERR_FORBIDDEN,
            f"Denied by policy {DELEGATION}: no valid delegation for this request",
            data={"policy_id": DELEGATION, "reason": code, "request_id": _request_id(ctx)},
        )

    async def check_grant(delegation: Delegation, call: dict[str, str] | None) -> tuple[str, bool]:
        """Asks the A2A gateway. Returns ("", False), or a refusal code and whether it was an
        outage rather than a decision."""
        assert delegation.grant is not None
        t0 = time.perf_counter()
        try:
            if deps.grant_authority is None:
                return "grant_authority_not_configured", True
            await deps.grant_authority.check(delegation.grant.assertion, call)
            return "", False
        except GrantRefused as exc:
            return exc.code, False
        except GrantUnavailable as exc:
            log.warning("grant check failed: %s", exc)
            return "grant_authority_unavailable", True
        finally:
            _add_time("grant", t0)

    async def admit(
        method: str,
        ctx: ServerRequestContext[Any],
        principal: Principal,
        scopes: list[Scope],
        *,
        server: str | None,
        tool: str | None,
        weight: int = 1,
        event: AuditEvent | None = None,
        lease_id: str | None = None,
        lease_ttl: float = 300.0,
    ) -> None:
        """POL-010: all scopes or none. Refusals are audited (POL-013, NFR-SCAL-005)."""
        scopes = [s for s in scopes if s.active]
        if not scopes:
            return
        t0 = time.perf_counter()
        try:
            refusal = await deps.admission.admit(
                scopes, weight, lease_id=lease_id, lease_ttl=lease_ttl
            )
            deps.metrics.store("admit", time.perf_counter() - t0, ok=True)
            _add_time("admission", t0)
        except AdmissionUnavailable as exc:
            deps.metrics.store("admit", time.perf_counter() - t0, ok=False)
            _add_time("admission", t0)
            deps.metrics.decision("unavailable", reason="limit_store_unavailable", server=server)
            detail = {"store_error": str(exc)}
            if event is not None:
                event.detail.update(detail)
            emit_refusal(
                method,
                ctx,
                principal,
                event,
                server,
                tool,
                STORE_UNAVAILABLE,
                "limit_store_unavailable",
                detail,
                decision="error",
            )
            raise MCPError(
                ERR_UNAVAILABLE,
                "Gateway limit store unavailable; the call was not admitted",
                data={"policy_id": STORE_UNAVAILABLE, "request_id": _request_id(ctx)},
            ) from None
        if refusal is not None:
            deps.metrics.decision(
                "refused", scope=refusal.scope, reason=refusal.kind, server=server
            )
            rate_limited(method, ctx, principal, refusal, server=server, tool=tool, event=event)
        deps.metrics.decision("admitted", server=server)

    def emit_refusal(
        method: str,
        ctx: ServerRequestContext[Any],
        principal: Principal,
        event: AuditEvent | None,
        server: str | None,
        tool: str | None,
        policy_id: str,
        error_code: str,
        detail: dict[str, Any],
        *,
        decision: str = "deny",
    ) -> None:
        if event is None:
            event = AuditEvent(
                method=method,
                decision=decision,
                request_id=_request_id(ctx),
                trace_id=_trace_id(ctx),
                agent_id=principal.client_id,
                agent_name=principal.agent_name,
                user_id=principal.user_id,
                server=server,
                tool=tool,
            )
        event.decision = decision
        event.policy_id = policy_id
        event.error_code = error_code
        event.detail.update(detail)
        _mark(decision, error_code)
        timing = _TIMING.get()
        if timing is not None and event.method == "tools/call":
            timing.stamp(event)
        deps.audit.emit(event)

    def rate_limited(
        method: str,
        ctx: ServerRequestContext[Any],
        principal: Principal,
        refusal: Refusal,
        *,
        server: str | None,
        tool: str | None,
        event: AuditEvent | None = None,
    ) -> None:
        policy_id = REFUSAL_POLICY[refusal.kind]
        data: dict[str, Any] = {
            "policy_id": policy_id,
            "scope": refusal.scope,
            "limit": refusal.limit,
            "retry_after_seconds": refusal.retry_after_seconds,
        }
        emit_refusal(
            method,
            ctx,
            principal,
            event,
            server,
            tool,
            policy_id,
            policy_id.removeprefix("mcpgw."),
            {**data, "key": refusal.key},
        )
        what = {"rate": "Rate limit", "quota": "Quota", "concurrency": "Concurrency limit"}[
            refusal.kind
        ]
        raise MCPError(
            ERR_RATE_LIMITED,
            f"{what} exceeded ({refusal.scope} {refusal.limit}); "
            f"retry after {refusal.retry_after_seconds}s",
            data={**data, "request_id": _request_id(ctx)},
        )

    def circuit_open(
        event: AuditEvent, finish: Callable[..., None], alias: str, rid: str, wait: float
    ) -> None:
        retry = max(round(wait, 1), 0.1)
        data = {"policy_id": CIRCUIT_OPEN, "server": alias, "retry_after_seconds": retry}
        event.detail.update(data)
        deps.metrics.decision("refused", reason="circuit_open", server=alias)
        finish("deny", policy_id=CIRCUIT_OPEN, error_code="circuit_open")
        raise MCPError(
            ERR_UPSTREAM,
            f"Upstream server '{alias}' is failing; calls are paused, retry after {retry}s",
            data={**data, "request_id": rid},
        )

    async def release_lease(lease_id: str) -> None:
        """POL-012: free the slots in every case, including cancellation. If the store is
        down the lease expires after its TTL instead."""
        t0 = time.perf_counter()
        with anyio.CancelScope(shield=True):
            try:
                await deps.admission.release(lease_id)
                deps.metrics.store("release", time.perf_counter() - t0, ok=True)
            except AdmissionUnavailable as exc:
                deps.metrics.store("release", time.perf_counter() - t0, ok=False)
                log.warning("lease release failed (%s); it expires after its TTL", exc)

    def record_dlp(
        event: AuditEvent, direction: str, action: str, found: dlp.Scan, server: str
    ) -> None:
        """SEC-010: rules and JSON pointers in the audit event and metrics, never values."""
        event.detail.setdefault("dlp", {})[direction] = found.report(action)
        per_rule: dict[str, int] = {}
        for f in found.findings:
            per_rule[f.rule] = per_rule.get(f.rule, 0) + 1
        for rule, n in per_rule.items():
            deps.metrics.dlp(direction, rule, action, server, n)

    def stamp(tool: types.Tool, server: UpstreamServer, exposed: str) -> types.Tool:
        meta = dict(tool.meta or {})
        meta[deps.governance_namespace] = {
            "server": server.alias,
            "upstream_tool": tool.name,
            "tier": server.tier,
            "hosting": server.hosting,
        }
        return tool.model_copy(update={"name": exposed, "meta": meta})

    async def on_list_tools(
        ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        started = time.perf_counter()
        reg = deps.registry()
        scoped = endpoint_scope(ctx)
        _label(server=scoped if scoped is None or scoped in reg.servers else "(unknown)")
        principal = await require_principal("tools/list", ctx)
        delegation = delegation_for("tools/list", ctx, principal)
        rid = _request_id(ctx)
        if delegation is not None and delegation.grant is not None:
            code, outage = await check_grant(delegation, None)
            if code:
                emit_refusal(
                    "tools/list",
                    ctx,
                    principal,
                    None,
                    None,
                    None,
                    TASK_GRANT,
                    code,
                    _identity_detail(principal, delegation),
                    decision="error" if outage else "deny",
                )
                raise MCPError(
                    ERR_UNAVAILABLE if outage else ERR_FORBIDDEN,
                    f"Denied by policy {TASK_GRANT}: {code}",
                    data={"policy_id": TASK_GRANT, "reason": code, "request_id": rid},
                )
        servers = (
            ([reg.servers[scoped]] if scoped in reg.servers else [])
            if scoped is not None
            else list(reg.servers.values())
        )
        listed: list[UpstreamServer] = []
        for server in servers:
            if server.state == "retired" or reg.suspended("server", server.alias):
                continue
            if scoped is None and sep in server.alias:
                report_collision(deps, server.alias, server.alias, "alias contains the separator")
                continue
            listed.append(server)
        # NFR-PERF-001: all upstreams at once, so a cold listing costs the slowest upstream
        # (e.g. one scaling from zero), not the sum of them. Results keep registry order.
        results: list[list[types.Tool] | Exception] = [[] for _ in listed]

        async def fetch(i: int, server: UpstreamServer) -> None:
            try:
                results[i] = await deps.upstreams.list_tools(server)
            except Exception as exc:  # one broken upstream must not hide the others
                results[i] = exc

        async with anyio.create_task_group() as tg:
            for i, server in enumerate(listed):
                tg.start_soon(fetch, i, server)
        candidates: list[tuple[UpstreamServer, types.Tool]] = []
        upstream_errors: dict[str, str] = {}
        for server, tools in zip(listed, results, strict=True):
            if isinstance(tools, Exception):
                log.warning("upstream %s tools/list failed: %s", server.alias, type(tools).__name__)
                upstream_errors[server.alias] = type(tools).__name__
                continue
            candidates.extend(
                (server, t)
                for t in pinned_tools(deps, server, tools)
                if not reg.suspended("tool", f"{server.alias}.{t.name}")
                and _identity_limit(principal, delegation, server, t.name) is None
            )

        decisions = await deps.pdp.decide_batch(
            [
                _policy_input(
                    principal, "tools/list", s, t.name, _is_destructive(s, t, t.name), rid
                )
                for s, t in candidates
            ]
        )
        allowed = [
            (s, t, t.name if scoped is not None else f"{s.alias}{sep}{t.name}")
            for (s, t), d in zip(candidates, decisions, strict=True)
            if d.allow
        ]
        # SEC-006: never serve two tools under one name, nor a name clients may mangle.
        seen: dict[str, int] = {}
        for _, _, name in allowed:
            seen[name] = seen.get(name, 0) + 1
        visible: list[types.Tool] = []
        for s, t, name in allowed:
            if seen[name] > 1:
                report_collision(deps, s.alias, name, "duplicate tool name")
            elif not TOOL_NAME.match(name):
                report_collision(deps, s.alias, name, "invalid tool name")
            else:
                visible.append(stamp(t, s, name))
        denied_by = sorted({d.policy_id for d in decisions if not d.allow})
        shadow: dict[str, Any] = {}
        for (s, t), d in zip(candidates, decisions, strict=True):
            if d.shadow is None:  # POL-004: recorded, never enforced
                continue
            outcome = _shadow_result(d, d.shadow)
            shadow[outcome] = shadow.get(outcome, 0) + 1
            if outcome != "match" and len(shadow.setdefault("diffs", [])) < MAX_SHADOW_DIFFS:
                shadow["diffs"].append(
                    {
                        "server": s.alias,
                        "tool": t.name,
                        "result": outcome,
                        "enforced": d.policy_id,
                        "shadow": d.shadow.policy_id,
                    }
                )
        for outcome, n in shadow.items():
            if outcome != "diffs":
                deps.metrics.shadow("tools/list", outcome, None, n)
        # A 2026 upstream may describe output with any JSON Schema; 2025-era clients only
        # accept an object schema, and one such tool would fail the whole list for them.
        visible, dropped = _for_client_era(_protocol_version(ctx), visible)
        _mark("allow")
        deps.audit.emit(
            AuditEvent(
                method="tools/list",
                decision="allow",
                request_id=rid,
                trace_id=_trace_id(ctx),
                agent_id=principal.client_id,
                agent_name=principal.agent_name,
                user_id=principal.user_id,
                policy_id=",".join(denied_by) if denied_by else "mcpgw.grant_allows",
                upstream_status="error" if upstream_errors else "ok",
                latency_ms=round((time.perf_counter() - started) * 1000, 1),
                detail={
                    "visible": len(visible),
                    "filtered": len(candidates) - len(visible),
                    **({"upstream_errors": upstream_errors} if upstream_errors else {}),
                    **({"output_schemas_dropped": dropped} if dropped else {}),
                    **({"shadow": shadow} if shadow else {}),
                    **_identity_detail(principal, delegation),
                },
            )
        )
        return types.ListToolsResult(tools=visible)

    async def on_call_tool(
        ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        timing = _TIMING.get() or _Timing(time.perf_counter())
        _TIMING.set(timing)  # set by the instrumented wrapper; this is a fallback
        reg = deps.registry()
        exposed = params.name
        scoped = endpoint_scope(ctx)
        if scoped is not None:
            alias, upstream_tool = scoped, exposed
        else:
            alias, _, upstream_tool = exposed.partition(sep)
        # Metric labels never take raw client input: unknown names get placeholders.
        known = reg.servers.get(alias)
        pinned = known.pinned_tools if known is not None else None
        _label(
            server=alias if known is not None else "(unknown)",
            tool=(
                "(unknown)"
                if known is None
                else upstream_tool
                if pinned is not None and upstream_tool in pinned
                else "(unverified)"
            ),
        )
        principal = await require_principal("tools/call", ctx)
        delegation = delegation_for("tools/call", ctx, principal)
        rid = _request_id(ctx)
        event = AuditEvent(
            method="tools/call",
            decision="deny",
            request_id=rid,
            trace_id=_trace_id(ctx),
            agent_id=principal.client_id,
            agent_name=principal.agent_name,
            user_id=principal.user_id,
            server=alias or None,
            tool=upstream_tool or exposed,
            argument_hash=argument_hash(params.arguments),
        )
        event.detail.update(_identity_detail(principal, delegation))

        def finish(decision: str, **kw: Any) -> None:
            event.decision = decision
            for k, v in kw.items():
                setattr(event, k, v)
            _mark(decision, event.error_code)
            timing.stamp(event)
            deps.audit.emit(event)

        def refuse(code: int, policy_id: str, reason: str, error_code: str = "forbidden") -> None:
            finish("deny", policy_id=policy_id, error_code=error_code)
            raise MCPError(
                code,
                f"Denied by policy {policy_id}: {reason}",
                data={"policy_id": policy_id, "reason": reason, "request_id": rid},
            )

        server = reg.servers.get(alias)
        if server is None or not upstream_tool:
            finish("deny", error_code="unknown_tool", policy_id="gateway.routing")
            raise MCPError(ERR_UNKNOWN_TOOL, f"Unknown tool: {exposed}")
        if server.transport != "streamable-http":
            # PROTO-005: usage of deprecated transports is measured to drive retirement.
            event.detail["upstream_transport"] = server.transport

        # LIFE-003 kill switch: checked before anything reaches the upstream or the PDP.
        if reg.suspended("server", alias) or reg.suspended("tool", f"{alias}.{upstream_tool}"):
            what = "server" if reg.suspended("server", alias) else "tool"
            finish("deny", policy_id=SUSPENDED, error_code="forbidden")
            raise MCPError(
                ERR_FORBIDDEN,
                f"Denied by policy {SUSPENDED}: {what} is suspended",
                data={"policy_id": SUSPENDED, "reason": f"{what} is suspended", "request_id": rid},
            )

        # ADR 0018: inherited limits and user-only servers, before anything is fetched.
        limited = _identity_limit(principal, delegation, server, upstream_tool)
        if limited is not None:
            refuse(ERR_FORBIDDEN, *limited)
        grant = delegation.grant if delegation is not None else None
        if grant is not None:  # ADR 0019: exactly the resource and values of the task
            problem = grant.problem(f"{alias}.{upstream_tool}", params.arguments or {})
            if problem is not None:
                refuse(ERR_FORBIDDEN, TASK_GRANT, problem, "arguments_not_granted")

        # Limits that apply to this tool (manifest values tighten gateway defaults).
        server_rate, tool_limits = effective(
            server.limits,
            upstream_tool,
            timeout_seconds=deps.limits.timeout_seconds,
            max_request_bytes=deps.limits.max_request_bytes,
            max_response_bytes=deps.limits.max_response_bytes,
        )
        # POL-006: argument size and nesting before anything is forwarded.
        arguments = params.arguments or {}
        size = json_size(arguments)
        if size > tool_limits.max_request_bytes:
            refuse(
                ERR_LIMIT,
                "mcpgw.payload_limit",
                f"arguments are {size} bytes, limit {tool_limits.max_request_bytes}",
                "payload_too_large",
            )
        if json_depth(arguments, deps.limits.max_json_depth) > deps.limits.max_json_depth:
            refuse(
                ERR_LIMIT,
                "mcpgw.payload_limit",
                f"arguments nest deeper than {deps.limits.max_json_depth} levels",
                "payload_too_deep",
            )

        # SEC-010: secrets and card numbers in the arguments, before anything is forwarded.
        actions = deps.dlp_actions.for_server(server.dlp)
        if actions.request != "off" and arguments:
            t0 = time.perf_counter()
            found = dlp.scan(arguments)
            _add_time("dlp", t0)
            if found.count:
                record_dlp(event, "request", actions.request, found, alias)
                if actions.request == "block":
                    paths = ", ".join(sorted({f.path for f in found.findings})[:5])
                    refuse(
                        ERR_FORBIDDEN,
                        DLP_REQUEST,
                        f"arguments contain {_what(found)} "
                        f"(rules: {', '.join(found.rules)}; at {paths})",
                        "dlp_blocked",
                    )

        # Look the tool up in the (cached) upstream listing for its annotations; a tool the
        # upstream does not list is still subject to policy, and the upstream decides.
        tool_def: types.Tool | None = None
        t0 = time.perf_counter()
        try:
            matches = [
                t for t in await deps.upstreams.list_tools(server) if t.name == upstream_tool
            ]
        except Exception:
            matches = []
        _add_time("tool_lookup", t0)  # upstream time when the listing cache is cold
        if len(matches) > 1:  # SEC-006: ambiguous definition, never guess which one
            report_collision(deps, alias, exposed, "duplicate tool name")
            refuse(ERR_FORBIDDEN, COLLISION, "the upstream lists this tool name more than once")
        tool_def = matches[0] if matches else None
        if tool_def is not None:
            _label(tool=upstream_tool)  # the upstream lists it: a bounded name

        # LIFE-002: a pinned server serves only tools whose live definition matches the pin.
        if pins.enforced(server):
            pin_state = pins.status(server, tool_def)[0] if tool_def else "unverified"
            if pin_state != "pinned":
                pinned_tools(deps, server, [tool_def] if tool_def else [])
                policy_id = PIN_POLICY.get(pin_state, "mcpgw.tool_unverified")
                reason = {
                    "drifted": "tool definition changed since approval; re-approval required",
                    "unpinned": "tool is not in the approved inventory",
                }.get(pin_state, "tool definition could not be verified against its pin")
                finish("deny", policy_id=policy_id, error_code="forbidden")
                raise MCPError(
                    ERR_FORBIDDEN,
                    f"Denied by policy {policy_id}: {reason}",
                    data={"policy_id": policy_id, "reason": reason, "request_id": rid},
                )
        elif tool_def is not None and (flags := toolscan.scan(tool_def)):
            # SEC-004: an unreviewed definition that looks like poisoning is not callable.
            report_flagged(deps, server, tool_def, flags)
            event.detail["tool_findings"] = [str(f) for f in flags[:20]]
            refuse(
                ERR_FORBIDDEN,
                toolscan.FLAGGED,
                "tool definition is flagged for review "
                f"({', '.join(sorted({f.rule for f in flags}))}); pin it after review",
            )

        t0 = time.perf_counter()
        decision: Decision = await deps.pdp.decide(
            _policy_input(
                principal,
                "tools/call",
                server,
                upstream_tool,
                _is_destructive(server, tool_def, upstream_tool),
                rid,
            )
        )
        _add_time("policy", t0)
        if decision.shadow is not None:  # POL-004: recorded, never enforced
            outcome = _shadow_result(decision, decision.shadow)
            event.detail["shadow"] = {
                "result": outcome,
                "allow": decision.shadow.allow,
                "policy_id": decision.shadow.policy_id,
            }
            deps.metrics.shadow("tools/call", outcome, alias)
        if not decision.allow:
            finish("deny", policy_id=decision.policy_id, error_code="forbidden")
            raise MCPError(
                ERR_FORBIDDEN,
                f"Denied by policy {decision.policy_id}: {decision.reason}",
                data={
                    "policy_id": decision.policy_id,
                    "reason": decision.reason,
                    "request_id": rid,
                },
            )

        # ADR 0019: still valid, and within the budget all branches of the task share? Asked last
        # among the decisions, so a call that is refused anyway spends nothing.
        if delegation is not None and grant is not None:
            sent: Any = (params.meta or {}).get(CALL_ID_META)
            arguments_hash = argument_hash(params.arguments or {}) or ""
            tool_name = f"{alias}.{upstream_tool}"
            call = {
                "tool": tool_name,
                "arguments_sha256": arguments_hash,
                "call_id": sent
                if isinstance(sent, str) and 0 < len(sent) <= 128
                else f"{tool_name}:{arguments_hash}",
            }
            code, outage = await check_grant(delegation, call)
            if code:
                finish("error" if outage else "deny", policy_id=TASK_GRANT, error_code=code)
                raise MCPError(
                    ERR_UNAVAILABLE if outage else ERR_FORBIDDEN,
                    f"Denied by policy {TASK_GRANT}: {code}",
                    data={"policy_id": TASK_GRANT, "reason": code, "request_id": rid},
                )

        # ADR 0018: exchange the user's token after the allow, so a denied call never asks
        # Entra for one. A failure ends the call; there is no app-only fallback.
        credential: CallCredential | None = None
        if server.user_identity:
            scope = (server.credential or {}).get("scope", "")
            t0 = time.perf_counter()
            try:
                if deps.user_tokens is None:
                    raise ExchangeError("not_configured")
                user_tokens, subject = deps.user_tokens, _subject(principal)
                token = await user_tokens.get(subject, scope)
            except ExchangeError as exc:
                event.detail["exchange"] = exc.code
                finish("error", policy_id=decision.policy_id, error_code="user_token_unavailable")
                raise MCPError(
                    ERR_UNAVAILABLE,
                    f"No user token for upstream server '{alias}'",
                    data={"reason": exc.code, "request_id": rid},
                ) from None
            finally:
                _add_time("exchange", t0)
            credential = CallCredential(token, lambda: user_tokens.drop(subject, scope))

        # POL-005 / POL-010 / POL-011: admission runs only after an allow, so a denied call
        # never uses up quota; all scopes are checked and debited together.
        destructive = _is_destructive(server, tool_def, upstream_tool)
        agent = principal.subject
        lim = deps.limits
        scopes = [
            Scope(
                "agent+server",
                ("agent", agent, "server", alias),
                _rates(lim.agent_server_rate, server_rate),
            ),
            Scope(
                "agent+tool",
                ("agent", agent, "tool", alias, upstream_tool),
                _rates(tool_limits.rate_per_agent),
            ),
            Scope(
                "server",
                ("server", alias),
                _rates(tool_limits.rate_total),
                concurrency=_tightest(lim.server_concurrency, tool_limits.max_concurrency),
            ),
            Scope(
                "agent",
                ("agent", agent, "calls"),
                per_hour=lim.agent_calls_per_hour,
                per_day=lim.agent_calls_per_day,
                concurrency=lim.agent_concurrency,
            ),
        ]
        if destructive:
            scopes.append(
                Scope(
                    "agent+destructive",
                    ("agent", agent, "destructive"),
                    per_hour=lim.destructive_calls_per_hour,
                    per_day=lim.destructive_calls_per_day,
                )
            )
        # NFR-AVAIL-006: an open circuit refuses before anything is debited.
        breaker = deps.breakers.for_server(alias)
        wait = breaker.retry_after()
        if wait is not None:
            circuit_open(event, finish, alias, rid, wait)
        lease_id = uuid.uuid4().hex if any(sc.concurrency is not None for sc in scopes) else None
        await admit(
            "tools/call",
            ctx,
            principal,
            scopes,
            server=alias,
            tool=upstream_tool,
            weight=tool_limits.weight,
            event=event,
            lease_id=lease_id,
            lease_ttl=tool_limits.timeout_seconds + LEASE_MARGIN_SECONDS,
        )
        if lease_id is not None:
            deps.metrics.lease(alias, +1)
        permit = None

        try:
            permit = breaker.acquire()
            if permit is None:  # half-open and its probe slots are taken
                circuit_open(event, finish, alias, rid, breaker.retry_after() or 1.0)
            assert permit is not None
            http = HttpOutcome()
            t0 = time.perf_counter()
            try:
                with (
                    anyio.fail_after(tool_limits.timeout_seconds),
                    observe_http(http),
                    tracing.upstream_span(alias, upstream_tool),
                ):
                    try:
                        result = await deps.upstreams.call_tool(
                            server,
                            upstream_tool,
                            params.arguments,
                            reply_timeout=tool_limits.timeout_seconds,
                            credential=credential,
                        )
                    finally:
                        _add_time("upstream", t0, span=False)
            except TimeoutError:
                breaker.failure(permit, reason="timeout")
                finish(
                    "error",
                    policy_id=decision.policy_id,
                    upstream_status="timeout",
                    error_code="upstream_timeout",
                )
                raise MCPError(
                    ERR_UPSTREAM,
                    f"Upstream server '{alias}' did not answer within {tool_limits.timeout_seconds}s",
                    data={"request_id": rid},
                ) from None
            except MCPError as exc:
                # The upstream answered; only an HTTP 5xx/429 behind the error counts.
                if http.overloaded is not None:
                    breaker.failure(
                        permit, retry_after=http.retry_after, reason=f"HTTP {http.overloaded}"
                    )
                else:
                    breaker.success(permit)
                if exc.code == MISSING_REQUIRED_CLIENT_CAPABILITY:
                    # D6: the tool asked the caller for input (elicitation, roots, ...). The
                    # gateway does not relay server-to-client requests yet: say so plainly.
                    needed = sorted(_required_capabilities(exc.data))
                    event.detail["required_capabilities"] = needed
                    finish(
                        "error",
                        policy_id=UNBRIDGEABLE,
                        upstream_status=f"jsonrpc:{exc.code}",
                        error_code="unsupported_feature",
                    )
                    raise MCPError(
                        ERR_UNBRIDGEABLE,
                        f"Tool '{exposed}' needs {', '.join(needed) or 'input'} from the client; "
                        "the gateway does not relay server-to-client requests in this release",
                        data={
                            "policy_id": UNBRIDGEABLE,
                            "required_capabilities": needed,
                            "server": alias,
                            "request_id": rid,
                        },
                    ) from None
                finish(
                    "error",
                    policy_id=decision.policy_id,
                    upstream_status=f"jsonrpc:{exc.code}",
                    error_code="upstream_error",
                )
                raise MCPError(
                    exc.code, exc.message, data={"server": alias, "request_id": rid}
                ) from None
            except Exception as exc:
                breaker.failure(permit, retry_after=http.retry_after, reason=type(exc).__name__)
                finish(
                    "error",
                    policy_id=decision.policy_id,
                    upstream_status=type(exc).__name__,
                    error_code="upstream_unavailable",
                )
                raise MCPError(
                    ERR_UPSTREAM, f"Upstream server '{alias}' failed", data={"request_id": rid}
                ) from None
            breaker.success(permit)  # a tool error (isError) is an answer, not a failure

            doc = result.model_dump(mode="json", by_alias=True, exclude_none=True)
            size = json_size(doc)
            if size > tool_limits.max_response_bytes:
                finish(
                    "error",
                    policy_id="mcpgw.payload_limit",
                    upstream_status="ok",
                    error_code="response_too_large",
                )
                raise MCPError(
                    ERR_LIMIT,
                    f"Tool result is {size} bytes, limit {tool_limits.max_response_bytes}",
                    data={"policy_id": "mcpgw.payload_limit", "request_id": rid},
                )
            # DATA-004: only the fields the manifest names (ADR 0020).
            if tool_limits.result_fields is not None and not result.is_error:
                narrowed = keep_fields(result, tool_limits.result_fields)
                if narrowed is None:
                    finish(
                        "error",
                        policy_id=RESULT_FIELDS,
                        upstream_status="ok",
                        error_code="result_unstructured",
                    )
                    raise MCPError(
                        ERR_UPSTREAM,
                        "The tool's result has no structured content; it was withheld, "
                        "but the tool did run",
                        data={"policy_id": RESULT_FIELDS, "request_id": rid},
                    )
                result, removed = narrowed
                if removed:
                    event.detail["result_fields_removed"] = removed
                doc = result.model_dump(mode="json", by_alias=True, exclude_none=True)
            # SEC-010: the result may carry data the agent must not see.
            if actions.response != "off":
                t0 = time.perf_counter()
                if actions.response == "redact":
                    cleaned, found = dlp.redact(doc)
                else:
                    cleaned, found = doc, dlp.scan(doc)
                _add_time("dlp", t0)
                if found.count:
                    record_dlp(event, "response", actions.response, found, alias)
                    if actions.response == "block":
                        reason = (
                            f"the tool result contains {_what(found)} "
                            f"(rules: {', '.join(found.rules)}); it was withheld, "
                            "but the tool did run"
                        )
                        finish(
                            "deny",
                            policy_id=DLP_RESPONSE,
                            upstream_status="tool_error" if result.is_error else "ok",
                            error_code="dlp_blocked",
                        )
                        raise MCPError(
                            ERR_FORBIDDEN,
                            f"Denied by policy {DLP_RESPONSE}: {reason}",
                            data={"policy_id": DLP_RESPONSE, "reason": reason, "request_id": rid},
                        )
                    if actions.response == "redact":
                        result = types.CallToolResult.model_validate(cleaned)
            result = _result_for_client_era(_protocol_version(ctx), result, event.detail)
            finish(
                "allow",
                policy_id=decision.policy_id,
                upstream_status="tool_error" if result.is_error else "ok",
            )
            return result
        finally:
            if permit is not None:
                breaker.release(permit)
            if lease_id is not None:
                deps.metrics.lease(alias, -1)
                await release_lease(lease_id)

    return Server(
        "mcpgw",
        version="0.1.0",
        title="MCP Gateway",
        instructions=(
            "Governed gateway. On /mcp tool names are '<server><sep><tool>'; "
            "on /servers/<server>/mcp they are the server's own names."
        ),
        on_list_tools=instrumented(deps, "tools/list", on_list_tools),
        on_call_tool=instrumented(deps, "tools/call", on_call_tool),
    )


def keep_fields(
    result: types.CallToolResult, allowed: frozenset[str]
) -> tuple[types.CallToolResult, int] | None:
    """The result with only the allowed top-level fields, and how many were removed. None when
    there is nothing structured to choose from. Text and other content usually repeat the
    structured part, so they are replaced and ``_meta`` is dropped."""
    data = result.structured_content
    if not isinstance(data, dict):
        return None
    kept = {k: v for k, v in data.items() if k in allowed}
    text = types.TextContent(type="text", text=json.dumps(kept, ensure_ascii=False))
    return types.CallToolResult(content=[text], structured_content=kept), len(data) - len(kept)


def instrumented[P, R](
    deps: GatewayDeps,
    method: str,
    handler: Callable[[ServerRequestContext[Any], P], Awaitable[R]],
) -> Callable[[ServerRequestContext[Any], P], Awaitable[R]]:
    """OBS-001/002: record the request metric and add the outcome to the request span
    (opened by the SDK, with the caller's trace context as parent)."""

    async def run(ctx: ServerRequestContext[Any], params: P) -> R:
        timing = _Timing(time.perf_counter())
        _TIMING.set(timing)  # each request runs in its own context: nothing to reset
        try:
            return await handler(ctx, params)
        except MCPError:
            if timing.outcome is None:
                _mark("error", "unhandled")
            raise
        except Exception:
            _mark("error", "internal")
            raise
        finally:
            total_ms = (time.perf_counter() - timing.started) * 1000
            outcome = timing.outcome or "error"
            deps.metrics.request(
                method,
                total_ms / 1000,
                server=timing.server,
                tool=timing.tool,
                outcome=outcome,
                error=timing.error,
                stages_ms=timing.breakdown(total_ms) if method == "tools/call" else None,
            )
            tracing.annotate(
                server=timing.server, tool=timing.tool, outcome=outcome, error=timing.error
            )

    return run


def _rates(*rates: Rate | None) -> tuple[Rate, ...]:
    return tuple(r for r in rates if r is not None)


def _protocol_version(ctx: Any) -> str | None:
    version = getattr(ctx, "protocol_version", None)
    return version if isinstance(version, str) else None


def _legacy(version: str | None) -> bool:
    return version is not None and version not in MODERN_PROTOCOL_VERSIONS


def _for_client_era(version: str | None, tools: list[types.Tool]) -> tuple[list[types.Tool], int]:
    """Drop output schemas a 2025-era client cannot accept (their type must be "object")."""
    if not _legacy(version):
        return tools, 0
    out: list[types.Tool] = []
    dropped = 0
    for t in tools:
        schema = t.output_schema
        if schema is not None and schema.get("type") != "object":
            t = t.model_copy(update={"output_schema": None})
            dropped += 1
        out.append(t)
    return out, dropped


def _result_for_client_era(
    version: str | None, result: types.CallToolResult, detail: dict[str, Any]
) -> types.CallToolResult:
    """2025-era results carry structuredContent only as an object; keep other JSON as text."""
    sc = result.structured_content
    if not _legacy(version) or sc is None or isinstance(sc, dict):
        return result
    content = list(result.content)
    if not content:
        content = [types.TextContent(type="text", text=json.dumps(sc, ensure_ascii=False))]
    detail["structured_content_dropped"] = True
    return result.model_copy(update={"structured_content": None, "content": content})


def _tightest(*values: int | None) -> int | None:
    present = [v for v in values if v is not None]
    return min(present) if present else None


def breakers_for(settings: BreakerSettings, audit: AuditSink, metrics: TrafficMetrics) -> Breakers:
    """Breakers whose transitions are audited and counted (NFR-AVAIL-006, OBS-006)."""

    def on_transition(server: str, old: State, new: State, reason: str) -> None:
        log.warning("circuit for %s: %s -> %s (%s)", server, old, new, reason)
        metrics.transition(server, new)
        audit.emit(
            AuditEvent(
                method="upstream/breaker",
                decision="error" if new == "open" else "allow",
                request_id=uuid.uuid4().hex,
                server=server,
                policy_id=BREAKER,
                detail={"from": old, "to": new, "reason": reason},
            )
        )

    return Breakers(settings, on_transition=on_transition)
