"""Intake probe (REG-004, REG-009) and inventory drift records (LIFE-002, AUD-002)."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import httpx2
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mcpgw.dataplane import pins
from mcpgw.dataplane.upstream import UpstreamPool
from mcpgw.store import models as m
from mcpgw.store.db import transaction
from mcpgw.store.intake import probe, record
from tests.conftest import make_registry, make_upstream
from tests.unit.test_store import apply, db  # noqa: F401 - fixture

pytestmark = pytest.mark.anyio
ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.req("REG-009")
async def test_probe_records_revision_inventory_and_drift(
    db: async_sessionmaker[AsyncSession],  # noqa: F811
) -> None:
    await apply(db, ROOT / "registry")
    upstream = make_upstream()
    server = dataclasses.replace(
        make_registry().servers["mslearn"],
        pinned_tools={t.name: pins.definition_hash(t) for t in upstream.tools},
    )
    pool = UpstreamPool(
        timeout=10,
        tools_cache_seconds=0,
        transport_factory=lambda: httpx2.ASGITransport(app=upstream.app),
    )
    async with upstream.server.session_manager.run():
        first = await probe(pool, server)
        upstream.tools[0] = upstream.tools[0].model_copy(update={"description": "changed"})
        second = await probe(pool, server)
    await pool.aclose()

    assert first.error is None and first.protocol_version
    assert [t.name for t in first.tools] == ["microsoft_docs_search", "delete_everything"]
    assert "      microsoft_docs_search: " in first.pins_yaml()

    async with transaction(db) as s:
        assert await record(s, server, first, actor="probe") == []
    async with transaction(db) as s:
        notes = await record(s, server, second, actor="probe")
    assert notes == ["mslearn.microsoft_docs_search: drifted"]
    async with transaction(db) as s:  # same drift again: no new audit row
        assert await record(s, server, second, actor="probe") == []

    async with db() as s:
        row = (await s.scalars(select(m.Server).where(m.Server.alias == "mslearn"))).one()
        tools = {t.name: t for t in await s.scalars(select(m.Tool))}
        drift_audits = (
            await s.scalars(select(m.AdminAudit).where(m.AdminAudit.action == "tool.drifted"))
        ).all()
    assert row.probe_protocol_version == first.protocol_version and row.probe_error is None
    assert tools["microsoft_docs_search"].status == "drifted"
    assert tools["delete_everything"].status == "approved"
    assert len(drift_audits) == 1 and drift_audits[0].target == "mslearn.microsoft_docs_search"


async def test_probe_failure_is_recorded_not_raised(
    db: async_sessionmaker[AsyncSession],  # noqa: F811
) -> None:
    await apply(db, ROOT / "registry")
    server = make_registry().servers["mslearn"]
    pool = UpstreamPool(
        timeout=5,
        tools_cache_seconds=0,
        transport_factory=lambda: httpx2.MockTransport(lambda r: httpx2.Response(503)),
    )
    result = await probe(pool, server)
    await pool.aclose()
    assert result.error and not result.tools
    async with transaction(db) as s:
        await record(s, server, result, actor="probe")
    async with db() as s:
        row = (await s.scalars(select(m.Server).where(m.Server.alias == "mslearn"))).one()
    assert row.probe_error and row.probe_at is not None
