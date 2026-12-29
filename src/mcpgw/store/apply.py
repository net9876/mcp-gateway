"""``mcpgw manifest apply --all``: make the database match the Git manifests.

- Idempotent: a second apply of the same manifests changes nothing, writes no audit
  rows and does not bump the registry generation.
- Atomic: the whole apply is one transaction; any refused change aborts all of it.
- Lifecycle (LIFE-001): a server may only move along the allowed transitions. A server
  that is new to the database (first apply, or a rebuild after destroy, DEC-08) may start
  in any state. A manifest removed from Git retires its server; the record is kept, and
  the server comes back when a manifest names it again.
- Ordered (ADR 0017): a registry with a lower ``release`` than the database has seen is not
  applied, so an old revision that wakes up during a rollout cannot undo the new one.
- Every change is written to ``admin_audit`` with before/after state (AUD-002).
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from mcpgw.audit.events import canonical_json
from mcpgw.registry.manifest import DEFAULT_NAMESPACE, read_document
from mcpgw.registry.static import Grant, UpstreamServer, grant_from, load_registry, load_server
from mcpgw.store import models as m

TRANSITIONS: Mapping[str, frozenset[str]] = {
    "draft": frozenset({"sandbox", "retired"}),
    "sandbox": frozenset({"draft", "pending-approval", "retired"}),
    "pending-approval": frozenset({"sandbox", "approved", "retired"}),
    "approved": frozenset({"pending-approval", "deprecated", "retired"}),
    "deprecated": frozenset({"approved", "retired"}),
    "retired": frozenset(),
}


# What apply writes about a server's own record (suspensions have other actions).
_SERVER_ACTIONS = (
    "server.create",
    "server.update",
    "server.lifecycle",
    "server.retire",
    "server.restore",
)


class ApplyError(ValueError):
    pass


@dataclass
class ApplyResult:
    changes: list[str] = field(default_factory=list[str])
    skipped: str | None = None
    """Why nothing was applied: the database holds a newer registry release."""

    @property
    def changed(self) -> bool:
        return bool(self.changes)


def manifest_hash(doc: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(dict(doc)).encode()).hexdigest()


def _server_row(s: UpstreamServer, doc: Mapping[str, Any], source: str) -> dict[str, Any]:
    return {
        "alias": s.alias,
        "name": s.name,
        "lifecycle": s.state,
        "tier": s.tier,
        "hosting": s.hosting,
        "private_network": s.private_network,
        "egress_hosts": list(s.allowed_hosts),
        "destructive_tools": sorted(s.destructive_tools),
        "test_agents": sorted(s.test_agents),
        "description": s.description,
        "version": s.version,
        "manifest": dict(doc),
        "manifest_hash": manifest_hash(doc),
        "pinned_tools": s.pinned_tools,
        "limits": s.limits,
        "credential": s.credential,
        "upstream_headers": s.headers,
        "dlp": s.dlp,
        "user_roles": sorted(s.user_roles) or None,
        "source": source,
    }


def _endpoints(doc: Mapping[str, Any]) -> list[tuple[str, str]]:
    return [(str(r["type"]), str(r["url"])) for r in doc.get("remotes", [])]


def _server_state(row: m.Server) -> dict[str, Any]:
    """Audit view of a server: governance fields, not the whole manifest."""
    return {
        "name": row.name,
        "lifecycle": row.lifecycle,
        "tier": row.tier,
        "hosting": row.hosting,
        "private_network": row.private_network,
        "egress_hosts": list(row.egress_hosts),
        "destructive_tools": list(row.destructive_tools),
        "test_agents": list(row.test_agents),
        "version": row.version,
        "manifest_hash": row.manifest_hash,
        "pinned_tools": row.pinned_tools,
        "limits": row.limits,
        "credential": row.credential,
        "upstream_headers": row.upstream_headers,
        "dlp": row.dlp,
        "user_roles": row.user_roles,
        "endpoints": [[e.transport, e.url] for e in row.endpoints],
    }


def _agent_state(row: m.Agent) -> dict[str, Any]:
    return {
        "owner": row.owner,
        "purpose": row.purpose,
        "client_id": row.client_id,
        "client_id_env": row.client_id_env,
        "on_behalf_of": row.on_behalf_of,
        "requires_delegation": row.requires_delegation,
        "requires_grant": row.requires_grant,
        "grants": {
            g.server_alias: Grant(
                g.server_alias,
                g.allow_destructive,
                tuple(g.tools) if g.tools is not None else None,
            ).to_doc()
            for g in row.grants
        },
    }


def audit(
    session: AsyncSession, actor: str, action: str, target: str, before: Any, after: Any
) -> None:
    session.add(m.AdminAudit(actor=actor, action=action, target=target, before=before, after=after))


async def bump_generation(session: AsyncSession) -> int:
    state = await session.get(m.RegistryState, 1)
    if state is None:
        state = m.RegistryState(id=1, generation=0)
        session.add(state)
    state.generation += 1
    state.updated_at = m.utcnow()
    return state.generation


async def _claim_release(session: AsyncSession, release: int) -> int | None:
    """Record ``release`` as applied. Returns the newer release if there is one."""
    state = await session.get(m.RegistryState, 1, with_for_update=True)
    if state is None:
        session.add(m.RegistryState(id=1, generation=0, release=release))
        await session.flush()
        return None
    if release < state.release:
        return state.release
    state.release = release
    return None


async def apply_all(
    session: AsyncSession,
    root: Path,
    *,
    actor: str,
    namespace: str = DEFAULT_NAMESPACE,
    release: int | None = None,
) -> ApplyResult:
    """Apply every manifest under ``root``. The caller owns the transaction. With a
    ``release``, an older registry than the last one applied changes nothing; without one
    (an operator at the CLI) the order is not checked."""
    load_registry(root, env={}, namespace=namespace)  # full validation incl. cross-file
    if release is not None and (newer := await _claim_release(session, release)) is not None:
        return ApplyResult(
            skipped=f"registry release {release} is older than {newer}, the last one applied"
        )
    result = ApplyResult()
    await _apply_servers(session, root, actor, namespace, result)
    await _apply_agents(session, root, actor, result)
    if result.changed:
        await bump_generation(session)
    return result


async def _retired_by_absence(session: AsyncSession, alias: str) -> bool:
    """Whether the server was retired because its manifest was missing, not by a manifest
    that says ``lifecycle: retired``. The admin audit tells the two apart."""
    last = await session.scalar(
        select(m.AdminAudit.action)
        .where(m.AdminAudit.target == alias, m.AdminAudit.action.in_(_SERVER_ACTIONS))
        .order_by(m.AdminAudit.id.desc())
        .limit(1)
    )
    return last == "server.retire"


async def _apply_servers(
    session: AsyncSession, root: Path, actor: str, namespace: str, result: ApplyResult
) -> None:
    rows = {
        r.alias: r
        for r in (
            await session.scalars(select(m.Server).options(selectinload(m.Server.endpoints)))
        ).all()
    }
    seen: set[str] = set()
    for path in sorted((root / "servers").glob("*")):
        if path.suffix not in (".yaml", ".yml", ".json"):
            continue
        doc = read_document(path)
        s = load_server(path, namespace=namespace)
        seen.add(s.alias)
        want = _server_row(s, doc, f"servers/{path.name}")
        row = rows.get(s.alias)
        if row is None:
            row = m.Server(**want)
            row.endpoints = [m.Endpoint(transport=t, url=u) for t, u in _endpoints(doc)]
            session.add(row)
            await session.flush()
            session.add(_version(row))
            audit(session, actor, "server.create", s.alias, None, _server_state(row))
            result.changes.append(f"server {s.alias}: created ({s.state})")
            continue
        endpoints = _endpoints(doc)
        current = {k: getattr(row, k) for k in want}
        if current == want and [(e.transport, e.url) for e in row.endpoints] == endpoints:
            continue
        restored = row.lifecycle == "retired" != s.state and await _retired_by_absence(
            session, s.alias
        )
        if not restored and row.lifecycle != s.state and s.state not in TRANSITIONS[row.lifecycle]:
            raise ApplyError(
                f"server {s.alias}: lifecycle {row.lifecycle} -> {s.state} is not allowed "
                f"(allowed: {', '.join(sorted(TRANSITIONS[row.lifecycle])) or 'none'})"
            )
        before = _server_state(row)
        hash_changed = row.manifest_hash != want["manifest_hash"]
        for k, v in want.items():
            setattr(row, k, v)
        row.updated_at = m.utcnow()
        if [(e.transport, e.url) for e in row.endpoints] != endpoints:
            row.endpoints.clear()
            await session.flush()  # delete before insert: (server_id, url) is unique
            row.endpoints.extend(m.Endpoint(transport=t, url=u) for t, u in endpoints)
        await session.flush()
        if hash_changed:
            session.add(_version(row))
        if restored:
            action = "server.restore"
        elif before["lifecycle"] != s.state:
            action = "server.lifecycle"
        else:
            action = "server.update"
        audit(session, actor, action, s.alias, before, _server_state(row))
        result.changes.append(
            f"server {s.alias}: {before['lifecycle']} -> {s.state}"
            if action != "server.update"
            else f"server {s.alias}: updated"
        )
    for alias, row in rows.items():
        if alias in seen or row.lifecycle == "retired":
            continue
        before = _server_state(row)
        row.lifecycle = "retired"
        row.updated_at = m.utcnow()
        audit(session, actor, "server.retire", alias, before, _server_state(row))
        result.changes.append(f"server {alias}: retired (manifest removed)")


def _version(row: m.Server) -> m.ServerVersion:
    return m.ServerVersion(
        server_id=row.id,
        version=row.version,
        manifest_hash=row.manifest_hash,
        manifest=row.manifest,
    )


async def _apply_agents(session: AsyncSession, root: Path, actor: str, result: ApplyResult) -> None:
    rows = {
        r.name: r
        for r in (
            await session.scalars(select(m.Agent).options(selectinload(m.Agent.grants)))
        ).all()
    }
    seen: set[str] = set()
    for path in sorted((root / "agents").glob("*")):
        if path.suffix not in (".yaml", ".yml", ".json"):
            continue
        doc = read_document(path)
        name = str(doc["name"])
        seen.add(name)
        grants = {g.server: g for g in map(grant_from, doc.get("grants", []))}
        want = {
            "owner": str(doc["owner"]),
            "purpose": str(doc.get("purpose", "")),
            "client_id": doc.get("client_id"),
            "client_id_env": doc.get("client_id_env"),
            "on_behalf_of": bool(doc.get("on_behalf_of", False)),
            "requires_delegation": bool(doc.get("requires_delegation", False)),
            "requires_grant": bool(doc.get("requires_grant", False)),
            "grants": {k: g.to_doc() for k, g in sorted(grants.items())},
        }
        row = rows.get(name)
        if row is not None and _agent_state(row) == want:
            continue
        before = _agent_state(row) if row is not None else None
        if row is None:
            row = m.Agent(name=name, owner=want["owner"], grants=[])
            session.add(row)
        row.owner = want["owner"]
        row.purpose = want["purpose"]
        row.client_id = want["client_id"]
        row.client_id_env = want["client_id_env"]
        row.on_behalf_of = want["on_behalf_of"]
        row.requires_delegation = want["requires_delegation"]
        row.requires_grant = want["requires_grant"]
        if before is None or before["grants"] != want["grants"]:
            if before is not None:
                row.grants.clear()
                await session.flush()  # delete before insert: (agent_id, server_alias) is unique
            row.grants.extend(
                m.RoleGrant(
                    server_alias=k,
                    allow_destructive=g.allow_destructive,
                    tools=list(g.tools) if g.tools is not None else None,
                )
                for k, g in sorted(grants.items())
            )
        await session.flush()
        audit(
            session, actor, "agent.create" if before is None else "agent.update", name, before, want
        )
        result.changes.append(f"agent {name}: {'created' if before is None else 'updated'}")
    for name, row in rows.items():
        if name in seen:
            continue
        audit(session, actor, "agent.delete", name, _agent_state(row), None)
        await session.delete(row)
        result.changes.append(f"agent {name}: deleted (manifest removed)")
