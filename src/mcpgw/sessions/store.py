"""StateStore port: client session records shared by all data-plane replicas (PROTO-003).

A 2025-era client opens a session with ``initialize`` and sends ``Mcp-Session-Id`` on every
later request, which may land on any replica. The gateway keeps no per-session state in
process memory: the SDK serves each request statelessly and the session record lives here.

Adapters:

- ``MemoryStateStore``: one process only (development, tests, a single replica).
- ``RedisStateStore``: shared, for deployments that run Redis.
- ``SqlStateStore``: shared, in the registry database (no extra service).

``get`` also extends the idle expiry, so a session lives while it is used.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mcpgw.store.models import ClientSession


@dataclass(frozen=True, slots=True)
class SessionRecord:
    owner: str  # client ID of the agent that opened the session
    endpoint: str  # "" for /mcp, else the alias of /servers/{alias}/mcp
    protocol_version: str  # version the client asked for in initialize


class StateStore(Protocol):
    async def create(self, session_id: str, record: SessionRecord) -> bool:
        """Store a new session; False when the store is full."""
        ...

    async def get(self, session_id: str) -> SessionRecord | None:
        """Return the live session (and extend its expiry), or None."""
        ...

    async def delete(self, session_id: str) -> None: ...

    async def aclose(self) -> None: ...


class MemoryStateStore:
    def __init__(
        self,
        idle_seconds: float,
        *,
        max_sessions: int | None = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._idle = idle_seconds
        self._max = max_sessions
        self._clock = clock
        self._items: dict[str, tuple[float, SessionRecord]] = {}

    def _expire(self) -> None:
        now = self._clock()
        for sid in [s for s, (exp, _) in self._items.items() if exp <= now]:
            del self._items[sid]

    async def create(self, session_id: str, record: SessionRecord) -> bool:
        self._expire()
        if self._max is not None and len(self._items) >= self._max:
            return False
        self._items[session_id] = (self._clock() + self._idle, record)
        return True

    async def get(self, session_id: str) -> SessionRecord | None:
        item = self._items.get(session_id)
        if item is None:
            return None
        if item[0] <= self._clock():
            del self._items[session_id]
            return None
        self._items[session_id] = (self._clock() + self._idle, item[1])
        return item[1]

    async def delete(self, session_id: str) -> None:
        self._items.pop(session_id, None)

    async def aclose(self) -> None:
        self._items.clear()


class RedisStateStore:
    """Keys ``<prefix><session id>`` holding the record as JSON, with a sliding TTL."""

    def __init__(self, client: Any, idle_seconds: int, *, prefix: str = "mcpgw:session:") -> None:
        self._r = client
        self._idle = int(idle_seconds)
        self._prefix = prefix

    async def create(self, session_id: str, record: SessionRecord) -> bool:
        await self._r.set(self._prefix + session_id, json.dumps(asdict(record)), ex=self._idle)
        return True

    async def get(self, session_id: str) -> SessionRecord | None:
        raw = await self._r.getex(self._prefix + session_id, ex=self._idle)
        if raw is None:
            return None
        return SessionRecord(**json.loads(raw))

    async def delete(self, session_id: str) -> None:
        await self._r.delete(self._prefix + session_id)

    async def aclose(self) -> None:
        await self._r.aclose()


class SqlStateStore:
    """Table ``client_session``. ``last_seen`` is written at most every ``touch_seconds``
    so that a busy session does not turn every request into a database write."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        idle_seconds: float,
        *,
        touch_seconds: float = 60.0,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._sessions = sessions
        self._idle = timedelta(seconds=idle_seconds)
        self._touch = timedelta(seconds=touch_seconds)
        self._now = now

    async def create(self, session_id: str, record: SessionRecord) -> bool:
        now = self._now()
        async with self._sessions.begin() as db:
            # Expired rows are removed as new sessions open: no separate clean-up job.
            await db.execute(
                delete(ClientSession).where(ClientSession.last_seen < now - self._idle)
            )
            db.add(ClientSession(id=session_id, last_seen=now, created_at=now, **asdict(record)))
        return True

    async def get(self, session_id: str) -> SessionRecord | None:
        now = self._now()
        async with self._sessions.begin() as db:
            row = (
                await db.execute(select(ClientSession).where(ClientSession.id == session_id))
            ).scalar_one_or_none()
            if row is None:
                return None
            last_seen = _aware(row.last_seen)
            if last_seen < now - self._idle:
                await db.delete(row)
                return None
            if now - last_seen >= self._touch:
                row.last_seen = now
            return SessionRecord(
                owner=row.owner, endpoint=row.endpoint, protocol_version=row.protocol_version
            )

    async def delete(self, session_id: str) -> None:
        async with self._sessions.begin() as db:
            await db.execute(delete(ClientSession).where(ClientSession.id == session_id))

    async def aclose(self) -> None:
        return None


def _aware(value: datetime) -> datetime:
    # SQLite returns naive datetimes; PostgreSQL returns aware ones.
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def state_store_from(
    kind: str,
    *,
    idle_seconds: float,
    max_sessions: int | None,
    redis_url: str | None = None,
    sessions: async_sessionmaker[AsyncSession] | None = None,
) -> StateStore:
    if kind == "memory":
        return MemoryStateStore(idle_seconds, max_sessions=max_sessions)
    if kind == "database":
        if sessions is None:
            raise ValueError("MCPGW_STATE_STORE=database needs MCPGW_DATABASE_URL")
        return SqlStateStore(sessions, idle_seconds)
    if kind == "redis":
        if not redis_url:
            raise ValueError("MCPGW_STATE_STORE=redis needs MCPGW_REDIS_URL")
        import redis.asyncio as redis  # only deployments that use Redis need it loaded

        return RedisStateStore(redis.from_url(redis_url), int(idle_seconds))
    raise ValueError(f"unknown state store {kind!r} (memory | database | redis)")
