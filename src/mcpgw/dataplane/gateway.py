"""The data-plane pipeline: authenticate → resolve principal → authorize → route → audit.

Implemented as handlers on the SDK's low-level ``Server``; the SDK owns the client-facing
protocol (revision negotiation, Streamable HTTP, ``Mcp-Method``/``Mcp-Name`` header
checks), the gateway owns governance.
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import anyio
import mcp_types as types
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.shared.exceptions import MCPError
from mcp_types.jsonrpc import MISSING_REQUIRED_CLIENT_CAPABILITY

from mcpgw.audit.events import AuditEvent, AuditSink, argument_hash
from mcpgw.dataplane import pins
from mcpgw.dataplane.limits import GatewayLimits, RateLimiter, effective, json_depth, json_size
from mcpgw.dataplane.upstream import UpstreamPool
from mcpgw.identity.tokens import Principal, principal_from
from mcpgw.policy.pdp import Decision, PolicyDecisionPoint
from mcpgw.registry.static import Registry, UpstreamServer

log = logging.getLogger(__name__)

# JSON-RPC server-defined error codes used by the gateway.
ERR_FORBIDDEN = -32003
ERR_UNKNOWN_TOOL = -32602  # INVALID_PARAMS, as the spec uses for unknown tools
ERR_UPSTREAM = -32002
ERR_UNAUTHENTICATED = -32001
ERR_RATE_LIMITED = -32004
ERR_LIMIT = -32005  # payload size / depth limits (POL-006)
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
    limiter: RateLimiter = field(default_factory=RateLimiter)
    # (server, exposed name, problem) already reported as a collision by this process.
    collisions_reported: set[tuple[str, str, str]] = field(
        default_factory=set[tuple[str, str, str]]
    )


SUSPENDED = "mcpgw.suspended"
RATE_LIMITED = "mcpgw.rate_limited"
COLLISION = "mcpgw.tool_collision"
UNBRIDGEABLE = "mcpgw.unbridgeable"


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


def pinned_tools(
    deps: GatewayDeps, server: UpstreamServer, tools: list[types.Tool]
) -> list[types.Tool]:
    """Tools the gateway may serve for ``server``; report each new drift once (LIFE-002)."""
    if not pins.enforced(server):
        return tools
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
    req = ctx.request
    headers = getattr(req, "headers", None)
    if headers is None:
        return None
    tp = headers.get("traceparent")
    if isinstance(tp, str):
        parts = tp.split("-")
        if len(parts) == 4 and len(parts[1]) == 32:
            return parts[1]
    return None


def _policy_input(
    principal: Principal,
    action: str,
    server: UpstreamServer,
    tool: str | None,
    destructive: bool,
    request_id: str,
) -> dict[str, Any]:
    return {
        "principal": {
            "type": "agent",
            "id": principal.agent.name,
            "client_id": principal.client_id,
            "roles": list(principal.roles),
            "owner": principal.agent.owner,
        },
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

    def require_principal(method: str, ctx: ServerRequestContext[Any]) -> Principal:
        principal = principal_from(get_access_token(), deps.registry())
        if principal is None:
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
        if deps.registry().suspended("agent", principal.agent.name):
            deps.audit.emit(
                AuditEvent(
                    method=method,
                    decision="deny",
                    request_id=_request_id(ctx),
                    trace_id=_trace_id(ctx),
                    agent_id=principal.client_id,
                    agent_name=principal.agent.name,
                    policy_id=SUSPENDED,
                    error_code="forbidden",
                )
            )
            raise MCPError(
                ERR_FORBIDDEN,
                f"Denied by policy {SUSPENDED}: agent is suspended",
                data={"policy_id": SUSPENDED, "reason": "agent is suspended"},
            )
        limited = deps.limiter.check([(("agent", principal.agent.name), deps.limits.agent_rate)])
        if limited is not None:
            rate_limited(method, ctx, principal, limited, server=None, tool=None)
        return principal

    def rate_limited(
        method: str,
        ctx: ServerRequestContext[Any],
        principal: Principal,
        limited: tuple[str, float],
        *,
        server: str | None,
        tool: str | None,
    ) -> None:
        key, retry_after = limited
        deps.audit.emit(
            AuditEvent(
                method=method,
                decision="deny",
                request_id=_request_id(ctx),
                trace_id=_trace_id(ctx),
                agent_id=principal.client_id,
                agent_name=principal.agent.name,
                server=server,
                tool=tool,
                policy_id=RATE_LIMITED,
                error_code="rate_limited",
                detail={"limit": key, "retry_after_seconds": retry_after},
            )
        )
        raise MCPError(
            ERR_RATE_LIMITED,
            f"Rate limit exceeded ({key}); retry after {retry_after}s",
            data={
                "policy_id": RATE_LIMITED,
                "limit": key,
                "retry_after_seconds": retry_after,
                "request_id": _request_id(ctx),
            },
        )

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
        principal = require_principal("tools/list", ctx)
        rid = _request_id(ctx)
        reg = deps.registry()
        scoped = endpoint_scope(ctx)
        servers = (
            ([reg.servers[scoped]] if scoped in reg.servers else [])
            if scoped is not None
            else list(reg.servers.values())
        )
        candidates: list[tuple[UpstreamServer, types.Tool]] = []
        upstream_errors: dict[str, str] = {}
        for server in servers:
            if server.state == "retired" or reg.suspended("server", server.alias):
                continue
            if scoped is None and sep in server.alias:
                report_collision(deps, server.alias, server.alias, "alias contains the separator")
                continue
            try:
                tools = await deps.upstreams.list_tools(server)
            except Exception as exc:  # one broken upstream must not hide the others
                log.warning("upstream %s tools/list failed: %s", server.alias, type(exc).__name__)
                upstream_errors[server.alias] = type(exc).__name__
                continue
            candidates.extend(
                (server, t)
                for t in pinned_tools(deps, server, tools)
                if not reg.suspended("tool", f"{server.alias}.{t.name}")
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
        deps.audit.emit(
            AuditEvent(
                method="tools/list",
                decision="allow",
                request_id=rid,
                trace_id=_trace_id(ctx),
                agent_id=principal.client_id,
                agent_name=principal.agent.name,
                policy_id=",".join(denied_by) if denied_by else "mcpgw.grant_allows",
                upstream_status="error" if upstream_errors else "ok",
                latency_ms=round((time.perf_counter() - started) * 1000, 1),
                detail={
                    "visible": len(visible),
                    "filtered": len(candidates) - len(visible),
                    **({"upstream_errors": upstream_errors} if upstream_errors else {}),
                },
            )
        )
        return types.ListToolsResult(tools=visible)

    async def on_call_tool(
        ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        started = time.perf_counter()
        principal = require_principal("tools/call", ctx)
        rid = _request_id(ctx)
        reg = deps.registry()
        exposed = params.name
        scoped = endpoint_scope(ctx)
        if scoped is not None:
            alias, upstream_tool = scoped, exposed
        else:
            alias, _, upstream_tool = exposed.partition(sep)
        event = AuditEvent(
            method="tools/call",
            decision="deny",
            request_id=rid,
            trace_id=_trace_id(ctx),
            agent_id=principal.client_id,
            agent_name=principal.agent.name,
            server=alias or None,
            tool=upstream_tool or exposed,
            argument_hash=argument_hash(params.arguments),
        )

        def finish(decision: str, **kw: Any) -> None:
            event.decision = decision
            for k, v in kw.items():
                setattr(event, k, v)
            event.latency_ms = round((time.perf_counter() - started) * 1000, 1)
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

        # POL-005: per agent and server, then per tool (manifest overrides gateway defaults).
        server_rate, tool_limits = effective(
            server.limits,
            upstream_tool,
            timeout_seconds=deps.limits.timeout_seconds,
            max_request_bytes=deps.limits.max_request_bytes,
            max_response_bytes=deps.limits.max_response_bytes,
        )
        agent = principal.agent.name
        limited = deps.limiter.check(
            [
                (("agent", agent, "server", alias), server_rate or deps.limits.agent_server_rate),
                (("agent", agent, "tool", alias, upstream_tool), tool_limits.rate_per_agent),
            ]
        )
        if limited is not None:
            event.decision = "deny"
            rate_limited("tools/call", ctx, principal, limited, server=alias, tool=upstream_tool)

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

        # Look the tool up in the (cached) upstream listing for its annotations; a tool the
        # upstream does not list is still subject to policy, and the upstream decides.
        tool_def: types.Tool | None = None
        try:
            matches = [
                t for t in await deps.upstreams.list_tools(server) if t.name == upstream_tool
            ]
        except Exception:
            matches = []
        if len(matches) > 1:  # SEC-006: ambiguous definition, never guess which one
            report_collision(deps, alias, exposed, "duplicate tool name")
            refuse(ERR_FORBIDDEN, COLLISION, "the upstream lists this tool name more than once")
        tool_def = matches[0] if matches else None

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

        try:
            with anyio.fail_after(tool_limits.timeout_seconds):
                result = await deps.upstreams.call_tool(server, upstream_tool, params.arguments)
        except TimeoutError:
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
            finish(
                "error",
                policy_id=decision.policy_id,
                upstream_status=type(exc).__name__,
                error_code="upstream_unavailable",
            )
            raise MCPError(
                ERR_UPSTREAM, f"Upstream server '{alias}' failed", data={"request_id": rid}
            ) from None

        size = json_size(result.model_dump(mode="json", by_alias=True, exclude_none=True))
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
        finish(
            "allow",
            policy_id=decision.policy_id,
            upstream_status="tool_error" if result.is_error else "ok",
        )
        return result

    return Server(
        "mcpgw",
        version="0.1.0",
        title="MCP Gateway",
        instructions=(
            "Governed gateway. On /mcp tool names are '<server><sep><tool>'; "
            "on /servers/<server>/mcp they are the server's own names."
        ),
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )
