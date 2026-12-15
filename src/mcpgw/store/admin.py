"""Kill switch (LIFE-003): suspend and reinstate servers, tools, agents and users.

Every action is audited with before/after state (AUD-002) and bumps the registry
generation, so all replicas pick it up on their next refresh.
"""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mcpgw.store import models as m
from mcpgw.store.apply import audit, bump_generation

_OID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
KINDS = ("server", "tool", "agent", "user")


class AdminError(ValueError):
    pass


class NotFound(AdminError):
    pass


def view(s: m.Suspension) -> dict[str, Any]:
    return {
        "id": s.id,
        "kind": s.kind,
        "target": s.target,
        "reason": s.reason,
        "actor": s.actor,
        "created_at": s.created_at.isoformat(),
        "lifted_at": s.lifted_at.isoformat() if s.lifted_at else None,
        "lifted_by": s.lifted_by,
    }


async def _check_target(session: AsyncSession, kind: str, target: str) -> None:
    if kind not in KINDS:
        raise AdminError(f"kind must be one of {', '.join(KINDS)}")
    if kind == "user":
        # Users are not in the registry; the target is the Entra object ID (oid) of the
        # user, as audited in user_id.
        if not _OID.fullmatch(target):
            raise AdminError("user target must be the user's Entra object ID (a GUID)")
        return
    if kind == "agent":
        found = await session.scalar(select(m.Agent.id).where(m.Agent.name == target))
    else:
        alias = target.split(".", 1)[0] if kind == "tool" else target
        if kind == "tool" and "." not in target:
            raise AdminError("tool target must be '<server alias>.<tool name>'")
        found = await session.scalar(select(m.Server.id).where(m.Server.alias == alias))
    if found is None:
        raise NotFound(f"unknown {kind} '{target}'")


async def active(session: AsyncSession) -> list[m.Suspension]:
    rows = await session.scalars(
        select(m.Suspension).where(m.Suspension.lifted_at.is_(None)).order_by(m.Suspension.id)
    )
    return list(rows)


async def suspend(
    session: AsyncSession, kind: str, target: str, *, reason: str, actor: str
) -> m.Suspension:
    """Idempotent: an already active suspension of the same target is returned as is."""
    if not reason.strip():
        raise AdminError("a reason is required")
    await _check_target(session, kind, target)
    for s in await active(session):
        if (s.kind, s.target) == (kind, target):
            return s
    row = m.Suspension(kind=kind, target=target, reason=reason, actor=actor)
    session.add(row)
    await session.flush()
    audit(session, actor, f"{kind}.suspend", target, None, view(row))
    await bump_generation(session)
    return row


async def lift(session: AsyncSession, suspension_id: int, *, actor: str) -> m.Suspension:
    row = await session.get(m.Suspension, suspension_id)
    if row is None or row.lifted_at is not None:
        raise NotFound(f"no active suspension {suspension_id}")
    before = view(row)
    row.lifted_at = m.utcnow()
    row.lifted_by = actor
    audit(session, actor, f"{row.kind}.reinstate", row.target, before, view(row))
    await bump_generation(session)
    return row
