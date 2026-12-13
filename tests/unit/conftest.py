"""Fixtures shared by the unit tests."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from sqlalchemy import delete, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mcpgw.store.db import make_engine, sessionmaker, upgrade
from mcpgw.store.models import AdmissionCounter, AdmissionLease, AuditChainHead, AuditRecord


@pytest.fixture
async def admission_sql(tmp_path: Path) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """SQLite by default; CI runs these on PostgreSQL (MCPGW_TEST_DATABASE_URL), where row
    locks (taken by the counter upsert) are what keep two replicas consistent."""
    url = os.environ.get("MCPGW_TEST_DATABASE_URL") or (
        f"sqlite+aiosqlite:///{tmp_path / 'admission.db'}"
    )
    engine = make_engine(url)
    await upgrade(engine)
    async with engine.begin() as conn:  # a shared PostgreSQL keeps rows between tests
        await conn.execute(delete(AdmissionLease))
        await conn.execute(delete(AdmissionCounter))
    yield sessionmaker(engine)
    await engine.dispose()


@pytest.fixture
async def audit_sql(tmp_path: Path) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """An empty audit chain; PostgreSQL in CI (MCPGW_TEST_DATABASE_URL), where the
    append-only trigger has to be switched off to reset the shared table."""
    url = os.environ.get("MCPGW_TEST_DATABASE_URL") or (
        f"sqlite+aiosqlite:///{tmp_path / 'audit.db'}"
    )
    engine = make_engine(url)
    await upgrade(engine)
    async with engine.begin() as conn:
        pg = conn.dialect.name == "postgresql"
        if pg:
            await conn.execute(text("ALTER TABLE audit_record DISABLE TRIGGER USER"))
        await conn.execute(delete(AuditRecord))
        if pg:
            await conn.execute(text("ALTER TABLE audit_record ENABLE TRIGGER USER"))
        await conn.execute(update(AuditChainHead).values(seq=0, hash="0" * 64))
    yield sessionmaker(engine)
    await engine.dispose()
