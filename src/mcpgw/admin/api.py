"""Admin API (``/admin/v1``): kill switch, registry state, manifest apply.

Same Entra token validation as ``/mcp``; the caller must be a registered agent holding
the ``Mcp.Admin`` app role. The audit actor is ``agent:<name>``. Every change is in the
database ``admin_audit`` (AUD-002) and in the gateway audit stream.

    GET    /admin/v1/servers               servers with state, probe and suspension
    GET    /admin/v1/suspensions           active kill-switch entries
    POST   /admin/v1/suspensions           {"kind": "server|tool|agent", "target", "reason"}
    DELETE /admin/v1/suspensions/{id}      reinstate
    POST   /admin/v1/manifests/apply       {"dry_run": bool}: apply the gateway's registry/
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp.server.auth.provider import TokenVerifier
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from mcpgw.audit.events import AuditEvent, AuditSink
from mcpgw.identity.tokens import Principal, principal_from
from mcpgw.registry.static import Registry, RegistryError, pick_remote
from mcpgw.store import admin
from mcpgw.store import models as m
from mcpgw.store.apply import ApplyError, apply_all
from mcpgw.store.db import transaction

ADMIN_ROLE = "Mcp.Admin"
Handler = Callable[[Request, Principal], Awaitable[JSONResponse]]


@dataclass
class AdminDeps:
    sessions: async_sessionmaker[AsyncSession]
    verifier: TokenVerifier
    registry: Callable[[], Registry]
    audit: AuditSink
    registry_dir: Path
    registry_release: int
    namespace: str
    refresh: Callable[[], Awaitable[Any]]


def _transport(row: m.Server) -> str | None:
    remote = pick_remote([(e.transport, e.url) for e in row.endpoints])
    return remote[0] if remote else None


def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse({"error": code, "message": message}, status_code=status)


def admin_routes(deps: AdminDeps) -> list[Route]:
    def guarded(action: str, handler: Handler) -> Callable[[Request], Awaitable[JSONResponse]]:
        async def endpoint(request: Request) -> JSONResponse:
            auth = request.headers.get("authorization", "")
            scheme, _, token = auth.partition(" ")
            if scheme.lower() != "bearer" or not token:
                return _error(401, "unauthenticated", "bearer token required")
            principal = principal_from(await deps.verifier.verify_token(token), deps.registry())
            if principal is None:
                return _error(401, "unauthenticated", "invalid token or unknown client")
            # IDN-012: administration stays with agents acting as themselves; a signed-in
            # user (or an agent acting for one) is refused until PIM-backed admin exists.
            is_agent = principal.kind == "agent"
            allowed = is_agent and ADMIN_ROLE in principal.roles
            deps.audit.emit(
                AuditEvent(
                    method=f"admin/{action}",
                    decision="allow" if allowed else "deny",
                    request_id=request.headers.get("x-request-id", ""),
                    agent_id=principal.client_id,
                    agent_name=principal.agent_name,
                    user_id=principal.user_id,
                    policy_id="mcpgw.admin_role"
                    if allowed
                    else ("mcpgw.role_required" if is_agent else "mcpgw.principal_type"),
                )
            )
            if not allowed:
                msg = (
                    f"the {ADMIN_ROLE} role is required"
                    if is_agent
                    else "the admin API accepts only agents acting as themselves"
                )
                return _error(403, "forbidden", msg)
            try:
                return await handler(request, principal)
            except admin.NotFound as exc:
                return _error(404, "not_found", str(exc))
            except (admin.AdminError, ApplyError, RegistryError) as exc:
                return _error(400, "invalid", str(exc))

        return endpoint

    async def servers(_: Request, __: Principal) -> JSONResponse:
        reg = deps.registry()
        async with deps.sessions() as s:
            rows = (
                await s.scalars(
                    select(m.Server)
                    .options(selectinload(m.Server.endpoints))
                    .order_by(m.Server.alias)
                )
            ).all()
        return JSONResponse(
            [
                {
                    "alias": r.alias,
                    "name": r.name,
                    "lifecycle": r.lifecycle,
                    "suspended": reg.suspended("server", r.alias),
                    "tier": r.tier,
                    "version": r.version,
                    # PROTO-005: the transport the gateway uses; "sse" is deprecated.
                    "transport": (t := _transport(r)),
                    "deprecated_transport": t == "sse",
                    "probe": {
                        "at": r.probe_at.isoformat() if r.probe_at else None,
                        "protocol_version": r.probe_protocol_version,
                        "error": r.probe_error,
                    },
                }
                for r in rows
            ]
        )

    async def list_suspensions(_: Request, __: Principal) -> JSONResponse:
        async with deps.sessions() as s:
            return JSONResponse([admin.view(r) for r in await admin.active(s)])

    async def create_suspension(request: Request, p: Principal) -> JSONResponse:
        body = await request.json()
        async with transaction(deps.sessions) as s:
            row = await admin.suspend(
                s,
                str(body.get("kind", "")),
                str(body.get("target", "")),
                reason=str(body.get("reason", "")),
                actor=f"agent:{p.subject}",
            )
            out = admin.view(row)
        await deps.refresh()  # this replica applies it at once; others on their next poll
        return JSONResponse(out, status_code=201)

    async def delete_suspension(request: Request, p: Principal) -> JSONResponse:
        async with transaction(deps.sessions) as s:
            row = await admin.lift(s, int(request.path_params["id"]), actor=f"agent:{p.subject}")
            out = admin.view(row)
        await deps.refresh()
        return JSONResponse(out)

    async def apply(request: Request, p: Principal) -> JSONResponse:
        body: dict[str, Any] = await request.json() if await request.body() else {}
        dry_run = bool(body.get("dry_run", False))
        async with deps.sessions() as s, s.begin():
            result = await apply_all(
                s,
                deps.registry_dir,
                actor=f"agent:{p.subject}",
                namespace=deps.namespace,
                release=deps.registry_release,
            )
            if dry_run:
                await s.rollback()
        if not dry_run:
            await deps.refresh()
        out: dict[str, Any] = {"dry_run": dry_run, "changes": result.changes}
        if result.skipped:
            out["skipped"] = result.skipped
        return JSONResponse(out)

    return [
        Route("/admin/v1/servers", guarded("servers.list", servers), methods=["GET"]),
        Route(
            "/admin/v1/suspensions",
            guarded("suspensions.list", list_suspensions),
            methods=["GET"],
        ),
        Route(
            "/admin/v1/suspensions",
            guarded("suspensions.create", create_suspension),
            methods=["POST"],
        ),
        Route(
            "/admin/v1/suspensions/{id:int}",
            guarded("suspensions.delete", delete_suspension),
            methods=["DELETE"],
        ),
        Route("/admin/v1/manifests/apply", guarded("manifests.apply", apply), methods=["POST"]),
    ]
