"""Audit hash chain (AUD-003, ADR 0012): requirements §11 criterion 7.

Runs on SQLite locally and on PostgreSQL in CI (MCPGW_TEST_DATABASE_URL), where the
row lock on the chain head and the append-only trigger are what these tests prove.
"""

from __future__ import annotations

import json
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

import anyio
import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mcpgw.audit.chain import (
    GAP_SCHEMA,
    GENESIS,
    SEGMENT_SCHEMA,
    AuditChainWriter,
    ChainedSink,
    link,
    verify,
)
from mcpgw.audit.events import AuditEvent, MemorySink
from mcpgw.cli import main
from mcpgw.store.db import make_engine, sessionmaker
from mcpgw.store.models import AuditChainHead, AuditRecord
from tests.conftest import Issuer, make_upstream
from tests.unit.test_kill_switch import call, replica, write_registry

pytestmark = pytest.mark.anyio

Sessions = async_sessionmaker[AsyncSession]


def writer(
    sessions: Sessions, *, instance: str = "r1", batch: int = 500, max_pending: int = 1000
) -> tuple[AuditChainWriter, MemorySink, list[str]]:
    inner, published = MemorySink(), list[str]()
    sink = ChainedSink(inner, max_pending=max_pending)
    return (
        AuditChainWriter(sink, sessions, instance=instance, batch=batch, publish=published.append),
        inner,
        published,
    )


def event(i: int) -> AuditEvent:
    return AuditEvent(method="tools/call", decision="allow", request_id=str(i), tool="echo")


async def lines(sessions: Sessions) -> list[str]:
    async with sessions() as s:
        return list((await s.scalars(select(AuditRecord.line).order_by(AuditRecord.seq))).all())


async def tamper(sessions: Sessions, statement: str, **params: Any) -> None:
    """What someone with database access would do (the trigger is off for the moment)."""
    async with sessions() as s, s.begin():
        pg = sessions.kw["bind"].dialect.name == "postgresql"
        if pg:
            await s.execute(text("ALTER TABLE audit_record DISABLE TRIGGER USER"))
        await s.execute(text(statement), params)
        if pg:
            await s.execute(text("ALTER TABLE audit_record ENABLE TRIGGER USER"))


@pytest.mark.req("AUD-003")
async def test_chain_links_the_exact_stdout_lines(audit_sql: Sessions) -> None:
    w, inner, published = writer(audit_sql)
    for i in range(3):
        w.sink.emit(event(i))
    assert w.sink.pending == 3 and len(inner.events) == 3  # stdout is not delayed

    assert await w.flush() == 3
    stored = await lines(audit_sql)
    assert stored == [e.to_json() for e in inner.events]
    assert len({json.loads(x)["event_id"] for x in stored}) == 3

    expected = GENESIS
    for line in stored:
        expected = link(expected, line)
    report = await verify(audit_sql)
    assert report.ok and report.checked == 3 and report.last_hash == expected

    segment = json.loads(published[-1])
    assert segment["schema"] == SEGMENT_SCHEMA
    assert (segment["first_seq"], segment["last_seq"], segment["hash"]) == (1, 3, expected)
    assert await w.flush() == 0 and len(published) == 1  # nothing queued, nothing printed


@pytest.mark.req("AUD-003")
async def test_two_replicas_append_to_one_chain(audit_sql: Sessions) -> None:
    a, _, _ = writer(audit_sql, instance="replica-a", batch=7)
    b, _, _ = writer(audit_sql, instance="replica-b", batch=7)
    for i in range(60):
        (a if i % 2 else b).sink.emit(event(i))

    with anyio.fail_after(30):
        while a.sink.pending or b.sink.pending:  # SQLite may refuse one of two writers
            async with anyio.create_task_group() as tg:
                tg.start_soon(a.flush)
                tg.start_soon(b.flush)

    report = await verify(audit_sql)
    assert report.ok, report.problem
    assert report.checked == 60
    async with audit_sql() as s:
        seqs = list((await s.scalars(select(AuditRecord.seq).order_by(AuditRecord.seq))).all())
        instances = set((await s.scalars(select(AuditRecord.instance))).all())
    assert seqs == list(range(1, 61))
    assert instances == {"replica-a", "replica-b"}


@pytest.mark.req("AUD-003")
async def test_changed_or_removed_records_are_found(audit_sql: Sessions) -> None:
    w, _, _ = writer(audit_sql)
    for i in range(5):
        w.sink.emit(event(i))
    await w.flush()

    await tamper(
        audit_sql,
        'UPDATE audit_record SET line = replace(line, \'"decision":"allow"\', '
        '\'"decision":"deny"\') WHERE seq = 3',
    )
    report = await verify(audit_sql)
    assert not report.ok
    assert report.last_seq == 2 and "seq 3" in (report.problem or "")

    await tamper(audit_sql, "DELETE FROM audit_record WHERE seq = 3")
    report = await verify(audit_sql)
    assert not report.ok and "seq 3 missing" in (report.problem or "")


@pytest.mark.req("AUD-003")
async def test_a_rewritten_chain_fails_against_its_anchor(audit_sql: Sessions) -> None:
    """Rewriting every later hash hides the change from the database alone; the head
    already published in a segment line (Log Analytics) still exposes it."""
    w, _, published = writer(audit_sql)
    for i in range(4):
        w.sink.emit(event(i))
    await w.flush()
    anchor = json.loads(published[-1])
    stored = await lines(audit_sql)

    forged = [stored[0], stored[1].replace('"allow"', '"deny"'), *stored[2:]]
    previous = GENESIS
    for seq, line in enumerate(forged, start=1):
        previous = link(previous, line)
        await tamper(
            audit_sql,
            "UPDATE audit_record SET line = :line, hash = :hash WHERE seq = :seq",
            line=line,
            hash=previous,
            seq=seq,
        )
    async with audit_sql() as s, s.begin():
        head = await s.get(AuditChainHead, 1)
        assert head is not None
        head.hash = previous

    assert (await verify(audit_sql)).ok  # internally consistent again
    report = await verify(audit_sql, anchors=[(anchor["last_seq"], anchor["hash"])])
    assert not report.ok and "anchor" in (report.problem or "")


@pytest.mark.req("AUD-003")
async def test_records_cannot_be_changed_on_postgresql(audit_sql: Sessions) -> None:
    if audit_sql.kw["bind"].dialect.name != "postgresql":
        pytest.skip("the append-only trigger exists on PostgreSQL only")
    w, _, _ = writer(audit_sql)
    w.sink.emit(event(1))
    await w.flush()
    for statement in (
        "UPDATE audit_record SET line = 'x'",
        "DELETE FROM audit_record",
        "TRUNCATE audit_record",
    ):
        with pytest.raises(Exception, match="append-only"):
            async with audit_sql() as s, s.begin():
                await s.execute(text(statement))
    assert (await verify(audit_sql)).ok


@pytest.mark.req("AUD-003")
async def test_lines_wait_in_order_while_the_database_is_down(
    audit_sql: Sessions, tmp_path: Path
) -> None:
    w, inner, published = writer(audit_sql)
    broken = make_engine(f"sqlite+aiosqlite:///{tmp_path / 'missing' / 'x.db'}")
    good, w.sessions = w.sessions, sessionmaker(broken)
    for i in range(3):
        w.sink.emit(event(i))
    assert await w.flush() == 0
    assert w.failures == 1 and w.sink.pending == 3 and not published
    w.sink.emit(event(3))
    await broken.dispose()

    w.sessions = good
    assert await w.flush() == 4
    assert await lines(audit_sql) == [e.to_json() for e in inner.events]


@pytest.mark.req("AUD-003")
async def test_overflow_leaves_an_explicit_gap(audit_sql: Sessions) -> None:
    w, inner, _ = writer(audit_sql, max_pending=2)
    for i in range(5):
        w.sink.emit(event(i))
    assert len(inner.events) == 5 and w.sink.pending == 2 and w.sink.dropped == 3

    await w.flush()
    stored = [json.loads(x) for x in await lines(audit_sql)]
    assert stored[0]["schema"] == GAP_SCHEMA and stored[0]["dropped"] == 3
    assert [x["request_id"] for x in stored[1:]] == ["0", "1"]
    assert (await verify(audit_sql)).ok


@pytest.mark.req("AUD-003")
async def test_verify_command(audit_sql: Sessions, capsys: pytest.CaptureFixture[str]) -> None:
    w, _, published = writer(audit_sql)
    for i in range(3):
        w.sink.emit(event(i))
    await w.flush()
    seg = json.loads(published[-1])
    url = audit_sql.kw["bind"].url.render_as_string(hide_password=False)

    def run(*extra: str) -> tuple[int, dict[str, Any]]:
        code = main(["audit", "verify", "--database-url", url, *extra])
        return code, json.loads(capsys.readouterr().out)

    code, out = await anyio.to_thread.run_sync(lambda: run("--anchor", f"3:{seg['hash']}"))
    assert code == 0 and out["ok"] and out["checked"] == 3
    code, out = await anyio.to_thread.run_sync(lambda: run("--from-seq", "2"))
    assert code == 0 and out["checked"] == 2
    code, out = await anyio.to_thread.run_sync(lambda: run("--anchor", f"2:{'f' * 64}"))
    assert code == 1 and not out["ok"]


@pytest.mark.req("AUD-003")
async def test_gateway_calls_land_in_the_chain(issuer: Issuer, tmp_path: Path) -> None:
    """Two replicas on one database: every audit event of both ends up in one chain."""
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'registry.db'}"
    registry_dir = write_registry(tmp_path / "registry")
    upstream = make_upstream()
    a = replica(issuer, db_url, registry_dir, upstream)
    b = replica(issuer, db_url, registry_dir, upstream)
    token = issuer.token()
    async with AsyncExitStack() as stack:
        await stack.enter_async_context(upstream.server.session_manager.run())
        await stack.enter_async_context(a.router.lifespan_context(a))
        await stack.enter_async_context(b.router.lifespan_context(b))
        assert await call(a, token) == "ok"
        assert await call(b, token) == "ok"
    # lifespans closed: each writer flushed what it still had

    emitted = [
        e
        for app in (a, b)
        for e in app.state.audit_chain.sink.inner.events  # the MemorySink behind the chain
    ]
    engine = make_engine(db_url)
    try:
        sessions = sessionmaker(engine)
        report = await verify(sessions)
        stored = await lines(sessions)
    finally:
        await engine.dispose()
    assert report.ok, report.problem
    assert sorted(json.loads(x)["event_id"] for x in stored) == sorted(e.event_id for e in emitted)
    assert sum(e.method == "tools/call" for e in emitted) == 2
