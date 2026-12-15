"""Onboarding evidence bundle for one server (ONB-008, onboarding procedure §12).

``mcpgw evidence <alias>`` reads the registry database and prints one JSON document with
what the procedure requires to be retained for a server version: the manifest and its
hash, every manifest version, the intake probe (protocol revision, server info), the tool
inventory with definition and pin hashes and SEC-004 findings, and the registry's own
admin audit rows for the server and its tools (who changed what, when). Evidence that
lives outside the database (image digest, vulnerability scan and SBOM, approval) is passed
in as references, so the bundle names where to find it.

The bundle contains no secrets: manifests hold secret names, never values (IDN-003).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from mcpgw.dataplane import toolscan
from mcpgw.store import models as m

BUNDLE_VERSION = 1


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


async def bundle(
    session: AsyncSession, alias: str, *, references: dict[str, str] | None = None
) -> dict[str, Any]:
    row = (await session.scalars(select(m.Server).where(m.Server.alias == alias))).one_or_none()
    if row is None:
        raise LookupError(f"server {alias!r} is not in the registry database")
    versions = (
        await session.scalars(
            select(m.ServerVersion)
            .where(m.ServerVersion.server_id == row.id)
            .order_by(m.ServerVersion.id)
        )
    ).all()
    tools = (
        await session.scalars(
            select(m.Tool).where(m.Tool.server_id == row.id).order_by(m.Tool.name)
        )
    ).all()
    audit = (
        await session.scalars(
            select(m.AdminAudit)
            .where(or_(m.AdminAudit.target == alias, m.AdminAudit.target.like(f"{alias}.%")))
            .order_by(m.AdminAudit.id)
        )
    ).all()

    inventory: list[dict[str, Any]] = []
    for t in tools:
        findings = toolscan.scan_definition(t.definition) if t.status != "removed" else []
        inventory.append(
            {
                "name": t.name,
                "status": t.status,
                "definition_hash": t.definition_hash,
                "pinned_hash": t.pinned_hash,
                "pin_matches": t.pinned_hash is not None and t.pinned_hash == t.definition_hash,
                "annotations": t.definition.get("annotations"),
                "findings": [str(f) for f in findings],  # SEC-004
                "first_seen": _iso(t.first_seen),
                "last_seen": _iso(t.last_seen),
            }
        )

    return {
        "bundle_version": BUNDLE_VERSION,
        "server": {
            "alias": row.alias,
            "name": row.name,
            "version": row.version,
            "lifecycle": row.lifecycle,
            "tier": row.tier,
            "hosting": row.hosting,
            "private_network": row.private_network,
            "egress_hosts": row.egress_hosts,
            "destructive_tools": row.destructive_tools,
            "test_agents": row.test_agents,
            "user_roles": row.user_roles,
            "credential": row.credential,  # mode and secret name only
            "dlp": row.dlp,
            "source": row.source,
            "manifest_hash": row.manifest_hash,
            "manifest": row.manifest,
        },
        "manifest_versions": [
            {"version": v.version, "manifest_hash": v.manifest_hash, "at": _iso(v.created_at)}
            for v in versions
        ],
        "probe": {
            "at": _iso(row.probe_at),
            "protocol_version": row.probe_protocol_version,
            "server_info": row.probe_server_info,
            "latency_ms": row.probe_latency_ms,
            "error": row.probe_error,
        },
        "tools": inventory,
        "summary": {
            "tools": sum(1 for t in tools if t.status != "removed"),
            "pinned": sum(1 for i in inventory if i["pin_matches"]),
            "flagged": sum(1 for i in inventory if i["findings"]),
            "drifted_or_unpinned": sum(
                1 for i in inventory if i["status"] in ("drifted", "unpinned")
            ),
        },
        "admin_audit": [
            {
                "at": _iso(a.time),
                "actor": a.actor,
                "action": a.action,
                "target": a.target,
                "after": a.after if a.action.startswith("tool.") else None,
            }
            for a in audit
        ],
        "references": references or {},
    }
