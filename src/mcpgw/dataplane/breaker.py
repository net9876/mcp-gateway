"""Circuit breaker per upstream server (NFR-AVAIL-006, NFR-AVAIL-004, OBS-003).

States: **closed** (calls flow, failures are counted in a rolling window), **open** (calls
are refused at once until the cool-down ends) and **half-open** (a bounded number of probe
calls are let through; a probe that succeeds closes the circuit, one that fails opens it
again).

Only transport-level failures count: connection errors, timeouts, HTTP 5xx and 429 from
the upstream. A tool error (``isError``) or a JSON-RPC error the upstream answered with is
an answer, so it counts as a success. The cool-down is at least the upstream's
``Retry-After``.

R1 keeps the breaker per replica (ADR 0011); shared state is R2. The breaker is temporary
and separate from governance suspension (LIFE-003) and auto-suspension (OBS-003).
"""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

State = Literal["closed", "open", "half_open"]
STATE_VALUE: dict[State, int] = {"closed": 0, "half_open": 1, "open": 2}

# Called on every state change: (server, old state, new state, reason).
TransitionHook = Callable[[str, State, State, str], None]


@dataclass(frozen=True)
class BreakerSettings:
    failure_threshold: int = 5  # failures in the window that open the circuit; 0 = off
    window_seconds: float = 60.0
    cooldown_seconds: float = 30.0
    half_open_probes: int = 1  # probe calls allowed at once while half-open

    @property
    def enabled(self) -> bool:
        return self.failure_threshold > 0


@dataclass
class Permit:
    """One call let through. ``probe`` is true when it tests a half-open circuit."""

    probe: bool = False
    done: bool = False


@dataclass
class CircuitBreaker:
    server: str
    settings: BreakerSettings
    clock: Callable[[], float] = time.monotonic
    on_transition: TransitionHook | None = None
    state: State = "closed"
    _failures: deque[float] = field(default_factory=deque[float])
    _open_until: float = 0.0
    _probes: int = 0

    def retry_after(self) -> float | None:
        """Seconds until a call may go through, or None if one may go now (no side effect)."""
        if not self.settings.enabled or self.state == "closed":
            return None
        now = self.clock()
        if self.state == "open":
            return self._open_until - now if now < self._open_until else None
        return None if self._probes < self.settings.half_open_probes else 1.0

    def acquire(self) -> Permit | None:
        """Let a call through, or return None when the circuit refuses it."""
        if not self.settings.enabled:
            return Permit()
        now = self.clock()
        if self.state == "open":
            if now < self._open_until:
                return None
            self._move("half_open", "cool-down elapsed")
        if self.state == "half_open":
            if self._probes >= self.settings.half_open_probes:
                return None
            self._probes += 1
            return Permit(probe=True)
        return Permit()

    def success(self, permit: Permit) -> None:
        if not self._finish(permit):
            return
        if permit.probe and self.state == "half_open":
            self._failures.clear()
            self._move("closed", "probe succeeded")

    def failure(self, permit: Permit, *, retry_after: float | None = None, reason: str) -> None:
        if not self._finish(permit) or not self.settings.enabled:
            return
        now = self.clock()
        if self.state == "half_open":
            self._open(now, retry_after, f"probe failed: {reason}")
            return
        if self.state == "open":  # a call admitted before the circuit opened
            return
        self._failures.append(now)
        while self._failures and self._failures[0] <= now - self.settings.window_seconds:
            self._failures.popleft()
        if len(self._failures) >= self.settings.failure_threshold:
            self._open(now, retry_after, f"{len(self._failures)} failures: {reason}")

    def release(self, permit: Permit) -> None:
        """The call never reached the upstream (refused later in the pipeline)."""
        self._finish(permit)

    def _finish(self, permit: Permit) -> bool:
        if permit.done:
            return False
        permit.done = True
        if permit.probe and self._probes > 0:
            self._probes -= 1
        return True

    def _open(self, now: float, retry_after: float | None, reason: str) -> None:
        self._open_until = now + max(self.settings.cooldown_seconds, retry_after or 0.0)
        self._failures.clear()
        self._move("open", reason)

    def _move(self, new: State, reason: str) -> None:
        old, self.state = self.state, new
        if new != "half_open":
            self._probes = 0
        if self.on_transition is not None and old != new:
            self.on_transition(self.server, old, new, reason)


@dataclass
class Breakers:
    """One breaker per upstream alias, created on first use."""

    settings: BreakerSettings = field(default_factory=BreakerSettings)
    clock: Callable[[], float] = time.monotonic
    on_transition: TransitionHook | None = None
    _by_server: dict[str, CircuitBreaker] = field(default_factory=dict[str, CircuitBreaker])

    def for_server(self, alias: str) -> CircuitBreaker:
        b = self._by_server.get(alias)
        if b is None:
            b = CircuitBreaker(alias, self.settings, self.clock, self.on_transition)
            self._by_server[alias] = b
        return b

    def states(self) -> dict[str, State]:
        return {alias: b.state for alias, b in self._by_server.items()}
