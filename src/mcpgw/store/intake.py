"""Intake probe: connect to an upstream, detect its protocol revision, capture its tools.

Used at onboarding (``mcpgw probe <alias> --pins`` prints the ``pinned_tools`` block for
the manifest) and by periodic refresh. Results are recorded on the server row (REG-009)
and in the tool inventory with each tool's pin status (REG-004, LIFE-002).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

import mcp_types as types
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from mcpgw.dataplane import pins, toolscan
from mcpgw.dataplane.upstream import MAX_LIST_PAGES, UpstreamPool
from mcpgw.registry.static import UpstreamServer
from mcpgw.store import models as m
from mcpgw.store.apply import audit


@dataclass
class ProbeResult:
    alias: str
    protocol_version: str | None = None
    server_info: dict[str, Any] | None = None
    latency_ms: float | None = None
    error: str | None = None
    tools: list[types.Tool] = field(default_factory=list[types.Tool])

    def hashes(self) -> dict[str, str]:
        return {t.name: pins.definition_hash(t) for t in sorted(self.tools, key=lambda t: t.name)}

    def findings(self) -> dict[str, tuple[toolscan.ToolFinding, ...]]:
        """SEC-004: tools whose definitions need a reviewer's attention before pinning."""
        out = {t.name: toolscan.scan(t) for t in self.tools}
        return {name: found for name, found in sorted(out.items()) if found}

    def pins_yaml(self) -> str:
        """The ``pinned_tools`` block; a flagged tool carries its findings as a comment,
        so the reviewer of the manifest change sees them next to the pin."""
        flagged = self.findings()
        lines = ["    pinned_tools:"]
        for name, digest in self.hashes().items():
            note = ""
            if name in flagged:
                note = "  # REVIEW (SEC-004): " + "; ".join(str(f) for f in flagged[name])
            lines.append(f"      {name}: {digest}{note}")
        return "\n".join(lines)


async def probe(pool: UpstreamPool, server: UpstreamServer) -> ProbeResult:
    """Never raises for upstream problems: the error is part of the result."""
    result = ProbeResult(alias=server.alias)
    started = time.perf_counter()
    try:
        async with pool.session(server) as client:
            result.protocol_version = client.protocol_version
            info = client.server_info
            result.server_info = info.model_dump(mode="json", exclude_none=True) if info else None
            cursor: str | None = None
            for _ in range(MAX_LIST_PAGES):
                page = await client.list_tools(cursor=cursor)
                result.tools.extend(page.tools)
                cursor = page.next_cursor
                if not cursor:
                    break
    except Exception as exc:
        result.error = f"{type(exc).__name__}: {exc}"[:255]
    result.latency_ms = round((time.perf_counter() - started) * 1000, 1)
    return result


async def record(
    session: AsyncSession, server: UpstreamServer, result: ProbeResult, *, actor: str
) -> list[str]:
    """Store the probe on the server row and sync the tool inventory. Returns drift notes."""
    row = (await session.scalars(select(m.Server).where(m.Server.alias == server.alias))).one()
    row.probe_at = m.utcnow()
    row.probe_protocol_version = result.protocol_version
    row.probe_server_info = result.server_info
    row.probe_latency_ms = result.latency_ms
    row.probe_error = result.error
    if result.error:
        return []
    existing = {
        t.name: t for t in (await session.scalars(select(m.Tool).where(m.Tool.server_id == row.id)))
    }
    notes: list[str] = []
    now = m.utcnow()
    live = set()
    for tool in result.tools:
        live.add(tool.name)
        state, digest = pins.status(server, tool)
        new_status = {"pinned": "approved", "not_enforced": "pending"}.get(state, state)
        t = existing.get(tool.name)
        if t is None:
            t = m.Tool(server_id=row.id, name=tool.name, first_seen=now)
            session.add(t)
            old_status, old_hash = None, None
        else:
            old_status, old_hash = t.status, t.definition_hash
        t.definition = pins.definition(tool)
        t.definition_hash = digest
        t.pinned_hash = (server.pinned_tools or {}).get(tool.name)
        t.status = new_status
        t.last_seen = now
        if new_status in ("drifted", "unpinned") and (old_status, old_hash) != (new_status, digest):
            audit(
                session,
                actor,
                f"tool.{new_status}",
                f"{server.alias}.{tool.name}",
                {"status": old_status, "definition_hash": old_hash, "pinned_hash": t.pinned_hash},
                {"status": new_status, "definition_hash": digest},
            )
            notes.append(f"{server.alias}.{tool.name}: {new_status}")
        flags = toolscan.scan(tool)
        if flags and old_hash != digest:  # SEC-004: once per new definition
            audit(
                session,
                actor,
                "tool.flagged",
                f"{server.alias}.{tool.name}",
                None,
                {"definition_hash": digest, "findings": [str(f) for f in flags]},
            )
            notes.append(
                f"{server.alias}.{tool.name}: flagged for review "
                f"({', '.join(sorted({f.rule for f in flags}))})"
            )
    for name, t in existing.items():
        if name not in live and t.status != "removed":
            audit(
                session, actor, "tool.removed", f"{server.alias}.{name}", {"status": t.status}, None
            )
            t.status = "removed"
            notes.append(f"{server.alias}.{name}: removed upstream")
    return notes
