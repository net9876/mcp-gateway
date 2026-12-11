"""Rate limits (POL-005, in-process for M3) and payload limits (POL-006).

Rates are written ``"<count>/<period>"`` with period ``s``, ``min`` or ``h``, for example
``"60/min"``. Each key (agent; agent+server; agent+server+tool) has a token bucket with
capacity ``count`` that refills continuously, so bursts up to ``count`` are allowed and
the sustained rate is ``count`` per period.

In-process means per replica: with N replicas an agent can reach N times the limit.
A shared store (Redis) replaces this in M5/M6 (ADR 0006).
"""

from __future__ import annotations

import json
import math
import re
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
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


@dataclass
class _Bucket:
    tokens: float
    updated: float


@dataclass
class RateLimiter:
    clock: Callable[[], float] = time.monotonic
    max_keys: int = 100_000
    _buckets: dict[tuple[str, ...], _Bucket] = field(default_factory=dict[tuple[str, ...], _Bucket])

    def check(
        self, limits: Iterable[tuple[tuple[str, ...], Rate | None]]
    ) -> tuple[str, float] | None:
        """Take one token from every bucket, or none if any is empty.

        Returns ``None`` when allowed, else ``(key description, retry_after_seconds)``.
        """
        now = self.clock()
        wanted = [(k, r) for k, r in limits if r is not None]
        refilled: list[tuple[_Bucket, Rate]] = []
        for key, rate in wanted:
            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= self.max_keys:
                    self._buckets.clear()  # crude bound on memory; limits restart
                bucket = self._buckets[key] = _Bucket(float(rate.count), now)
            per_second = rate.count / rate.seconds
            bucket.tokens = min(rate.count, bucket.tokens + (now - bucket.updated) * per_second)
            bucket.updated = now
            if bucket.tokens < 1:
                return "/".join(key), math.ceil((1 - bucket.tokens) / per_second * 10) / 10
            refilled.append((bucket, rate))
        for bucket, _ in refilled:
            bucket.tokens -= 1
        return None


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

    return rate(s.get("rate_per_agent")), ToolLimits(
        rate_per_agent=rate(t.get("rate_per_agent")),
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
    timeout_seconds: float = 30.0
    max_request_bytes: int = 256 * 1024
    max_response_bytes: int = 4 * 1024 * 1024
    max_json_depth: int = 32
