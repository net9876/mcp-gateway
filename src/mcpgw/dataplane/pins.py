"""Tool definition pinning and drift detection (LIFE-002, REG-004, REG-011).

A tool's definition hash is SHA-256 over the canonical JSON of its name, description,
input schema, output schema and annotations. Approval pins these hashes in the server
manifest (``pinned_tools``), so approvals are Git reviews and survive a rebuild (DEC-08).

For servers in ``approved`` or ``deprecated`` state that have pins, the gateway serves a
tool only while its live definition matches the pin. A changed definition (drift) or a
tool that was never pinned is hidden from ``tools/list`` and refused on ``tools/call``
until a manifest change re-approves it. Servers in earlier states (sandbox, pending)
are not pinned: only owners and test agents can reach them anyway.
"""

from __future__ import annotations

import hashlib
from typing import Any, Literal

import mcp_types as types

from mcpgw.audit.events import canonical_json
from mcpgw.registry.static import UpstreamServer

PIN_ENFORCED_STATES = frozenset({"approved", "deprecated"})
PinStatus = Literal["pinned", "not_enforced", "drifted", "unpinned"]


def definition(tool: types.Tool) -> dict[str, Any]:
    doc = tool.model_dump(by_alias=True, exclude_none=True, mode="json")
    return {
        k: doc[k]
        for k in ("name", "description", "inputSchema", "outputSchema", "annotations")
        if k in doc
    }


def definition_hash(tool: types.Tool) -> str:
    return hashlib.sha256(canonical_json(definition(tool)).encode()).hexdigest()


def enforced(server: UpstreamServer) -> bool:
    return server.pinned_tools is not None and server.state in PIN_ENFORCED_STATES


def status(server: UpstreamServer, tool: types.Tool) -> tuple[PinStatus, str]:
    """Return the pin status and the live definition hash."""
    digest = definition_hash(tool)
    if not enforced(server):
        return "not_enforced", digest
    assert server.pinned_tools is not None
    pinned = server.pinned_tools.get(tool.name)
    if pinned is None:
        return "unpinned", digest
    return ("pinned" if pinned == digest else "drifted"), digest
