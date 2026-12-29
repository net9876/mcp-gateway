"""Limit values (POL-005) and payload limits (POL-006).

Rates are written ``"<count>/<period>"`` with period ``s``, ``min`` or ``h``, for example
``"60/min"``: a token bucket with capacity ``count`` (the burst) refilled at ``count`` per
period (the sustained rate). Counting happens in :mod:`mcpgw.dataplane.admission`, in a
store shared by all replicas (ADR 0011).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

_RATE = re.compile(r"^\s*(\d+)\s*/\s*(s|sec|second|min|minute|h|hour)\s*$")
_PERIOD = {"s": 1, "sec": 1, "second": 1, "min": 60, "minute": 60, "h": 3600, "hour": 3600}


@dataclass(frozen=True)
class Rate:
    count: int
    seconds: float

    @classmethod
    def parse(cls, text: str) -> Rate:
        m = _RATE.match(text)
        if not m or int(m.group(1)) <= 0:
            raise ValueError(f"invalid rate '{text}', expected e.g. '60/min'")
        return cls(int(m.group(1)), float(_PERIOD[m.group(2)]))

    def __str__(self) -> str:
        unit = {1: "s", 60: "min", 3600: "h"}.get(int(self.seconds), f"{self.seconds}s")
        return f"{self.count}/{unit}"


def json_size(value: Any) -> int:
    return len(json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str).encode())


def json_depth(value: Any, limit: int) -> int:
    """Nesting depth of a JSON value; stops counting once ``limit`` is exceeded."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    deepest = 0
    while stack:
        node, depth = stack.pop()
        deepest = max(deepest, depth)
        if deepest > limit:
            return deepest
        if isinstance(node, dict):
            stack.extend((v, depth + 1) for v in node.values())  # type: ignore[union-attr]
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node)  # type: ignore[union-attr]
    return deepest


@dataclass(frozen=True)
class ToolLimits:
    """Effective limits for one call: server defaults overridden per tool."""

    rate_per_agent: Rate | None
    timeout_seconds: float
    max_request_bytes: int
    max_response_bytes: int
    rate_total: Rate | None = None  # the server for all agents together (upstream protection)
    weight: int = 1  # units of rate and quota one call consumes (POL-010 e)
    max_concurrency: int | None = None  # calls in flight to the server, all agents (POL-012)
    result_fields: frozenset[str] | None = None  # None = the whole result (DATA-004, ADR 0020)


def effective(
    server_limits: dict[str, Any] | None,
    tool: str,
    *,
    timeout_seconds: float,
    max_request_bytes: int,
    max_response_bytes: int,
) -> tuple[Rate | None, ToolLimits]:
    """Return (per-agent rate for the server, limits for this tool)."""
    s = server_limits or {}
    t = dict((s.get("tools") or {}).get(tool) or {})

    def rate(v: Any) -> Rate | None:
        return Rate.parse(str(v)) if v else None

    fields = t.get("result_fields")
    return rate(s.get("rate_per_agent")), ToolLimits(
        result_fields=frozenset(str(f) for f in fields) if fields is not None else None,
        rate_per_agent=rate(t.get("rate_per_agent")),
        rate_total=rate(s.get("rate_total")),
        weight=int(t.get("weight", 1)),
        max_concurrency=int(s["max_concurrency"]) if s.get("max_concurrency") else None,
        timeout_seconds=float(t.get("timeout_seconds", s.get("timeout_seconds", timeout_seconds))),
        max_request_bytes=int(
            t.get("max_request_bytes", s.get("max_request_bytes", max_request_bytes))
        ),
        max_response_bytes=int(
            t.get("max_response_bytes", s.get("max_response_bytes", max_response_bytes))
        ),
    )


@dataclass(frozen=True)
class GatewayLimits:
    """Gateway-wide defaults (settings); manifests override per server and tool."""

    agent_rate: Rate | None = None
    agent_server_rate: Rate | None = None
    # Hard caps per agent in fixed UTC windows (POL-005, POL-010 b). None = no cap.
    agent_calls_per_hour: int | None = None
    agent_calls_per_day: int | None = None
    destructive_calls_per_hour: int | None = None
    destructive_calls_per_day: int | None = None
    # Calls in flight at once (POL-012). None = no limit.
    agent_concurrency: int | None = None
    server_concurrency: int | None = None
    timeout_seconds: float = 30.0
    max_request_bytes: int = 256 * 1024
    max_response_bytes: int = 4 * 1024 * 1024
    max_json_depth: int = 32
