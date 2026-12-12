"""Shared admission: rate limits and quotas across replicas (POL-005, POL-010, NFR-SCAL-001).

One call to :meth:`AdmissionStore.admit` checks every scope that applies to a request and
debits all of them, or none (POL-010 c). Each scope can carry several rates and two hard
quotas:

- a **rate** is a token bucket (capacity = ``count``, refilled continuously), stored as
  GCRA: one "theoretical arrival time" per counter;
- a **quota** is a hard count in a fixed UTC window: the hour starting at :00 or the day
  starting at 00:00 UTC (epoch seconds are UTC, so windows are ``floor(now / period)``).

A counter's key includes its rate or period, so a gateway default and a stricter manifest
value are two counters and both must pass: configuration can only tighten (POL-011).

Back ends: memory (one replica only; see :func:`admission_store_from`) and PostgreSQL /
SQLite through SQLAlchemy. Redis is R2 (ADR 0011). A store failure raises
:class:`AdmissionUnavailable`; the gateway then refuses the call (NFR-SCAL-005).
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Literal, Protocol

import anyio
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mcpgw.dataplane.limits import Rate
from mcpgw.store.models import AdmissionCounter

HOUR, DAY = 3600.0, 86400.0
_EPS = 1e-9

# State of one counter: (a, b). Rates: a = theoretical arrival time, b unused.
# Quotas: a = window start (epoch seconds), b = units used in that window.
State = tuple[float, float]


@dataclass(frozen=True)
class Scope:
    """One thing being limited, e.g. ``("agent", "a1", "server", "mslearn")``."""

    kind: str  # agent | agent+server | agent+tool | server | agent+destructive
    key: tuple[str, ...]
    rates: tuple[Rate, ...] = ()
    per_hour: int | None = None
    per_day: int | None = None

    @property
    def active(self) -> bool:
        return bool(self.rates) or self.per_hour is not None or self.per_day is not None


@dataclass(frozen=True)
class Refusal:
    kind: Literal["rate", "quota"]
    scope: str
    key: str
    limit: str  # "2/min", "100/hour", "1000/day"
    retry_after_seconds: float


class AdmissionUnavailable(Exception):
    """The shared store could not be reached; nothing was admitted."""


@dataclass(frozen=True)
class _Counter:
    id: str
    scope: Scope
    rate: Rate | None = None
    period: float = 0.0
    cap: int = 0

    @property
    def limit(self) -> str:
        if self.rate is not None:
            return str(self.rate)
        return f"{self.cap}/{'hour' if self.period == HOUR else 'day'}"


def _counters(scopes: Sequence[Scope]) -> list[_Counter]:
    out: list[_Counter] = []
    for s in scopes:
        base = "/".join(s.key)
        for r in s.rates:
            out.append(_Counter(f"r|{base}|{r}", s, rate=r))
        if s.per_hour is not None:
            out.append(_Counter(f"h|{base}", s, period=HOUR, cap=s.per_hour))
        if s.per_day is not None:
            out.append(_Counter(f"d|{base}", s, period=DAY, cap=s.per_day))
    # Sorted, de-duplicated ids: the SQL back end locks rows in this order (no deadlocks).
    unique = {c.id: c for c in out}
    return [unique[k] for k in sorted(unique)]


def _round_up(seconds: float) -> float:
    return math.ceil(max(seconds, 0.0) * 10) / 10


def evaluate(
    counters: Sequence[_Counter], state: dict[str, State], weight: int, now: float
) -> tuple[Refusal | None, dict[str, State]]:
    """Pure admission decision. Returns a refusal, or the new state of every counter."""
    new: dict[str, State] = {}
    refused: list[tuple[_Counter, float]] = []
    for c in counters:
        old = state.get(c.id)
        if c.rate is not None:
            interval = c.rate.seconds / c.rate.count
            tat = max(old[0] if old else now, now) + weight * interval
            wait = tat - now - c.rate.seconds
            if wait > _EPS:
                refused.append((c, wait if weight <= c.rate.count else c.rate.seconds))
            new[c.id] = (tat, 0.0)
        else:
            start = math.floor(now / c.period) * c.period
            used = old[1] if old and old[0] == start else 0.0
            if used + weight > c.cap:
                refused.append((c, start + c.period - now))
            new[c.id] = (start, used + weight)
    if refused:
        first = refused[0][0]
        return (
            Refusal(
                kind="rate" if first.rate is not None else "quota",
                scope=first.scope.kind,
                key="/".join(first.scope.key),
                limit=first.limit,
                retry_after_seconds=_round_up(max(w for _, w in refused)),
            ),
            {},
        )
    return None, new


class AdmissionStore(Protocol):
    async def admit(self, scopes: Sequence[Scope], weight: int = 1) -> Refusal | None: ...

    async def aclose(self) -> None: ...


@dataclass
class MemoryAdmissionStore:
    """Per-process counters. Correct only with one data-plane replica (ADR 0011)."""

    clock: Callable[[], float] = time.time
    max_keys: int = 100_000
    _state: dict[str, State] = field(default_factory=dict[str, State])

    async def admit(self, scopes: Sequence[Scope], weight: int = 1) -> Refusal | None:
        counters = _counters(scopes)
        refusal, new = evaluate(counters, self._state, weight, self.clock())
        if refusal is None:
            if len(self._state) + len(new) > self.max_keys:
                self._state.clear()  # crude memory bound; counters restart
            self._state.update(new)
        return refusal

    async def aclose(self) -> None:
        return None


class SqlAdmissionStore:
    """Table ``admission_counter``; one transaction per admission, rows locked in key order."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        *,
        clock: Callable[[], float] = time.time,
        timeout_seconds: float = 2.0,
    ) -> None:
        self._sessions = sessions
        self._clock = clock
        self._timeout = timeout_seconds

    async def admit(self, scopes: Sequence[Scope], weight: int = 1) -> Refusal | None:
        counters = _counters(scopes)
        if not counters:
            return None
        try:
            with anyio.fail_after(self._timeout):
                return await self._admit(counters, weight)
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            raise AdmissionUnavailable(type(exc).__name__) from exc

    async def _admit(self, counters: list[_Counter], weight: int) -> Refusal | None:
        ids = [c.id for c in counters]
        async with self._sessions.begin() as db:
            dialect = db.get_bind().dialect.name
            insert = _insert_for(dialect)
            await db.execute(
                insert(AdmissionCounter)
                .values([{"key": k, "a": None, "b": 0.0} for k in ids])
                .on_conflict_do_nothing(index_elements=["key"])
            )
            rows = (
                (
                    await db.execute(
                        select(AdmissionCounter)
                        .where(AdmissionCounter.key.in_(ids))
                        .order_by(AdmissionCounter.key)
                        .with_for_update()
                    )
                )
                .scalars()
                .all()
            )
            state = {r.key: (r.a, r.b) for r in rows if r.a is not None}
            # The clock is read after the locks are held, so time never runs backwards
            # between two admissions of the same counter.
            refusal, new = evaluate(counters, state, weight, self._clock())
            if refusal is None:
                for r in rows:
                    r.a, r.b = new[r.key]
            return refusal

    async def aclose(self) -> None:
        return None


def _insert_for(dialect: str):  # type: ignore[no-untyped-def]
    if dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    else:
        from sqlalchemy.dialects.sqlite import insert
    return insert


def admission_store_from(
    kind: Literal["memory", "database"],
    *,
    replicas: int,
    sessions: async_sessionmaker[AsyncSession] | None,
) -> AdmissionStore:
    """NFR-SCAL-001: limits never silently become per replica."""
    if kind == "memory":
        if replicas > 1:
            raise RuntimeError(
                f"MCPGW_ADMISSION_STORE=memory with {replicas} data-plane replicas would make "
                "every limit per replica; use 'database' (ADR 0011)"
            )
        return MemoryAdmissionStore()
    if sessions is None:
        raise RuntimeError("MCPGW_ADMISSION_STORE=database needs MCPGW_DATABASE_URL")
    return SqlAdmissionStore(sessions)
