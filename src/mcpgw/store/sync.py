"""Keep each gateway replica's registry in step with the database (REG-010, LIFE-003).

- ``bootstrap`` runs at start-up: migrations, then ``manifest apply --all`` from the
  image's ``registry/`` (DEC-08: a fresh database is rebuilt from Git with no manual
  step). On PostgreSQL an advisory lock serialises replicas starting together.
- ``RegistryHolder.refresh`` reloads the registry when ``registry_state.generation``
  changed. Replicas poll it every ``registry_refresh_seconds`` (default 10 s), well
  inside the 30 s (REG-010) and 60 s (LIFE-003) targets.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from mcpgw.registry.static import Registry
from mcpgw.store.apply import ApplyResult, apply_all
from mcpgw.store.db import run_migrations
from mcpgw.store.read import generation, load_registry_from_db

log = logging.getLogger(__name__)
BOOTSTRAP_LOCK = 0x6D637067  # "mcpg"


async def bootstrap(
    engine: AsyncEngine,
    root: Path,
    *,
    namespace: str,
    actor: str = "gateway:startup",
    release: int = 0,
) -> ApplyResult:
    async with engine.begin() as conn:
        if conn.dialect.name == "postgresql":
            await conn.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": BOOTSTRAP_LOCK})
        await conn.run_sync(run_migrations)
        session = AsyncSession(bind=conn, expire_on_commit=False)
        result = await apply_all(session, root, actor=actor, namespace=namespace, release=release)
        await session.flush()
        await session.close()
    if result.skipped:
        log.warning("registry not applied at start-up: %s", result.skipped)
    for change in result.changes:
        log.info("registry bootstrap: %s", change)
    return result


class RegistryHolder:
    def __init__(self, initial: Registry):
        self.current = initial
        self.generation = -1

    async def refresh(
        self,
        factory: async_sessionmaker[AsyncSession],
        *,
        env: Mapping[str, str] | None = None,
        on_change: Callable[[Registry], Awaitable[None]] | None = None,
    ) -> bool:
        """Reload when the generation moved. Returns True when the registry changed."""
        async with factory() as session:
            gen = await generation(session)
            if gen == self.generation:
                return False
            reg = await load_registry_from_db(session, env)
        self.current, self.generation = reg, gen
        log.info("registry generation %s loaded (%s servers)", gen, len(reg.servers))
        if on_change is not None:
            await on_change(reg)
        return True
