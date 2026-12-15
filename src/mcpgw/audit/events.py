"""Audit events (AUD-001 subset for R1/M1).

One event per governed request. Events never contain tokens, raw arguments or results:
arguments are represented by the SHA-256 of their canonical JSON (sorted keys, compact
separators, UTF-8), which lets an investigator match a known payload without storing it.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sys
import uuid
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol

AUDIT_LOGGER = "mcpgw.audit"
SCHEMA_VERSION = "mcpgw.audit/1"


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def argument_hash(arguments: Mapping[str, Any] | None) -> str | None:
    if arguments is None:
        return None
    return hashlib.sha256(canonical_json(dict(arguments)).encode("utf-8")).hexdigest()


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass(slots=True)
class AuditEvent:
    method: str
    decision: str  # "allow" | "deny" | "error"
    request_id: str | None = None
    trace_id: str | None = None
    agent_id: str | None = None  # Entra azp / appid of the calling application
    agent_name: str | None = None
    # IDN-007: the signed-in user (Entra oid) when a user calls, directly or through an
    # agent acting for them. Absent for agents acting as themselves.
    user_id: str | None = None
    server: str | None = None
    tool: str | None = None
    argument_hash: str | None = None
    policy_id: str | None = None
    upstream_status: str | None = None
    latency_ms: float | None = None
    error_code: str | None = None
    detail: dict[str, Any] = field(default_factory=dict[str, Any])
    time: str = field(default_factory=_now)
    # Finds the same event in Log Analytics and in the hash chain (AUD-003, ADR 0012).
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    schema: str = SCHEMA_VERSION

    def to_json(self) -> str:
        doc = {k: v for k, v in asdict(self).items() if v is not None and v != {}}
        return canonical_json(doc)


class AuditSink(Protocol):
    def emit(self, event: AuditEvent) -> None: ...


def _print_line(line: str) -> None:
    print(line, file=sys.stdout, flush=True)


class StdoutJsonSink:
    """Writes one JSON line per event to stdout (collected by Container Apps / OTel)."""

    def __init__(self, write: Callable[[str], Any] | None = None) -> None:
        self._write: Callable[[str], Any] = write or _print_line
        self._log = logging.getLogger(AUDIT_LOGGER)

    def emit(self, event: AuditEvent) -> None:
        line = event.to_json()
        self._write(line)
        self._log.debug("audit event emitted", extra={"audit_method": event.method})


class MemorySink:
    """Test sink."""

    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def emit(self, event: AuditEvent) -> None:
        self.events.append(event)
