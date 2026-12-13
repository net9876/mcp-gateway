"""M6c: shared admission (POL-005, POL-010, POL-011, POL-013, NFR-SCAL-001, NFR-SCAL-005).

Deterministic clocks for bucket refill, UTC window boundaries and weights; the same cases
run on the memory and the SQL store. Two gateways sharing one SQL store stand in for two
replicas.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import anyio
import pytest
from mcp.shared.exceptions import MCPError
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mcpgw.dataplane.admission import (
    DAY,
    HOUR,
    AdmissionStore,
    AdmissionUnavailable,
    MemoryAdmissionStore,
    Scope,
    SqlAdmissionStore,
    admission_store_from,
)
from mcpgw.dataplane.limits import Rate
from mcpgw.registry.static import Grant, Registry
from mcpgw.store.db import make_engine, sessionmaker
from tests.conftest import SAMPLE_CLIENT_ID, Issuer, make_registry, running_gateway

pytestmark = pytest.mark.anyio

T0 = 1_800_000_000.0  # 2027-01-15T08:00:00Z, an exact hour boundary
assert T0 % HOUR == 0


class Clock:
    def __init__(self, now: float = T0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.fixture(params=["memory", "database"])
def store_and_clock(
    request: pytest.FixtureRequest, admission_sql: async_sessionmaker[AsyncSession]
) -> tuple[AdmissionStore, Clock]:
    clock = Clock()
    if request.param == "memory":
        return MemoryAdmissionStore(clock=clock), clock
    return SqlAdmissionStore(admission_sql, clock=clock), clock


def rate(text: str) -> tuple[Rate, ...]:
    return (Rate.parse(text),)


@pytest.mark.req("POL-010")
async def test_token_bucket_burst_and_refill(store_and_clock: tuple[AdmissionStore, Clock]) -> None:
    store, clock = store_and_clock
    s = [Scope("agent", ("agent", "a"), rate("2/s"))]
    assert await store.admit(s) is None and await store.admit(s) is None  # burst of 2
    refused = await store.admit(s)
    assert refused is not None and refused.kind == "rate" and refused.limit == "2/s"
    assert 0 < refused.retry_after_seconds <= 0.5
    clock.now += 0.5  # one token back
    assert await store.admit(s) is None
    assert await store.admit(s) is not None


@pytest.mark.req("POL-010")
async def test_all_or_nothing(store_and_clock: tuple[AdmissionStore, Clock]) -> None:
    store, _ = store_and_clock
    wide = Scope("agent", ("agent", "a"), rate("10/s"))
    narrow = Scope("agent+tool", ("agent", "a", "tool", "t"), rate("1/s"))
    assert await store.admit([wide, narrow]) is None
    for _ in range(5):  # the narrow scope refuses: the wide one must not be charged
        refused = await store.admit([wide, narrow])
        assert refused is not None and refused.scope == "agent+tool"
    assert all([await store.admit([wide]) is None for _ in range(9)])
    assert await store.admit([wide]) is not None


@pytest.mark.req("POL-010")
async def test_hour_and_day_quotas_use_fixed_utc_windows(
    store_and_clock: tuple[AdmissionStore, Clock],
) -> None:
    store, clock = store_and_clock
    s = [Scope("agent", ("agent", "a", "calls"), per_hour=2, per_day=3)]
    clock.now = T0 + HOUR - 10  # 10 s before the hour ends
    assert await store.admit(s) is None and await store.admit(s) is None
    refused = await store.admit(s)
    assert refused is not None and refused.kind == "quota" and refused.limit == "2/hour"
    assert refused.retry_after_seconds == 10.0  # until :00, not one hour from now
    clock.now = T0 + HOUR  # new hour: hourly count resets, the daily one does not
    assert await store.admit(s) is None
    refused = await store.admit(s)
    assert refused is not None and refused.limit == "3/day"
    day_end = (T0 // DAY + 1) * DAY
    assert refused.retry_after_seconds == day_end - clock.now
    clock.now = day_end
    assert await store.admit(s) is None


@pytest.mark.req("POL-010")
async def test_weights_and_stricter_rates_both_apply(
    store_and_clock: tuple[AdmissionStore, Clock],
) -> None:
    store, _ = store_and_clock
    # Gateway default 100/min and a manifest value 3/min on the same scope: both count.
    both = [Scope("agent+server", ("agent", "a", "server", "s"), (Rate(100, 60), Rate(3, 60)))]
    assert await store.admit(both, weight=2) is None
    refused = await store.admit(both, weight=2)
    assert refused is not None and refused.limit == "3/min"
    assert await store.admit(both, weight=1) is None
    quota = [Scope("agent", ("agent", "b"), per_hour=5)]
    assert await store.admit(quota, weight=5) is None
    assert await store.admit(quota) is not None


@pytest.mark.req("NFR-SCAL-001")
async def test_two_replicas_share_one_cap(admission_sql: async_sessionmaker[AsyncSession]) -> None:
    clock = Clock()
    replicas = [
        SqlAdmissionStore(admission_sql, clock=clock),
        SqlAdmissionStore(admission_sql, clock=clock),
    ]
    s = [Scope("agent", ("agent", "a", "calls"), per_hour=10)]
    admitted = 0

    async def worker(store: AdmissionStore) -> None:
        nonlocal admitted
        for _ in range(10):
            if await store.admit(s) is None:
                admitted += 1

    async with anyio.create_task_group() as tg:
        for r in replicas:
            tg.start_soon(worker, r)
    assert admitted == 10  # 20 attempts across two replicas, never more than the cap


@pytest.mark.req("NFR-SCAL-001")
def test_memory_store_refused_with_several_replicas() -> None:
    assert isinstance(
        admission_store_from("memory", replicas=1, sessions=None), MemoryAdmissionStore
    )
    with pytest.raises(RuntimeError, match="per replica"):
        admission_store_from("memory", replicas=3, sessions=None)
    with pytest.raises(RuntimeError, match="DATABASE_URL"):
        admission_store_from("database", replicas=3, sessions=None)


@pytest.mark.req("NFR-SCAL-005")
async def test_store_failure_is_reported(tmp_path: Path) -> None:
    engine = make_engine(f"sqlite+aiosqlite:///{tmp_path / 'empty.db'}")  # no tables
    store = SqlAdmissionStore(sessionmaker(engine))
    with pytest.raises(AdmissionUnavailable):
        await store.admit([Scope("agent", ("agent", "a"), per_hour=1)])
    await engine.dispose()


# --- Through the gateway ---------------------------------------------------------------


def registry(*, allow_destructive: bool = False, limits: dict[str, Any] | None = None) -> Registry:
    reg = make_registry()
    agent = reg.agents_by_client_id[SAMPLE_CLIENT_ID]
    reg.agents_by_client_id[SAMPLE_CLIENT_ID] = dataclasses.replace(
        agent, grants=(Grant("mslearn", allow_destructive=allow_destructive),)
    )
    if limits:
        reg.servers["mslearn"] = dataclasses.replace(reg.servers["mslearn"], limits=limits)
    return reg


@pytest.mark.req("POL-011")
@pytest.mark.req("POL-013")
async def test_policy_denial_uses_no_quota_and_quota_refusal_is_explained(
    issuer: Issuer,
) -> None:
    async with running_gateway(issuer, registry=registry(), agent_calls_per_hour=1) as gw:
        async with gw.client(issuer.token()) as c:
            for _ in range(3):  # denied by policy (destructive, not granted): not counted
                with pytest.raises(MCPError) as exc:
                    await c.call_tool("mslearn.delete_everything", {})
                assert exc.value.code == -32003
            await c.call_tool("mslearn.microsoft_docs_search", {"query": "q"})
            with pytest.raises(MCPError) as exc:
                await c.call_tool("mslearn.microsoft_docs_search", {"query": "q"})
        assert exc.value.code == -32004
        data: dict[str, Any] = exc.value.data  # type: ignore[assignment]
        assert data["policy_id"] == "mcpgw.quota_exceeded"
        assert (data["scope"], data["limit"]) == ("agent", "1/hour")
        assert 0 < data["retry_after_seconds"] <= HOUR
        refused = [e for e in gw.audit.events if e.policy_id == "mcpgw.quota_exceeded"]
        assert len(refused) == 1 and refused[0].error_code == "quota_exceeded"
        assert refused[0].server == "mslearn" and refused[0].tool == "microsoft_docs_search"
        assert len(gw.upstream.calls) == 1


@pytest.mark.req("POL-005")
async def test_destructive_cap_and_tool_weight(issuer: Issuer) -> None:
    limits = {"tools": {"microsoft_docs_search": {"weight": 3}}}
    reg = registry(allow_destructive=True, limits=limits)
    async with running_gateway(
        issuer, registry=reg, destructive_calls_per_day=1, agent_calls_per_hour=4
    ) as gw:
        async with gw.client(issuer.token()) as c:
            await c.call_tool("mslearn.delete_everything", {})
            with pytest.raises(MCPError) as exc:
                await c.call_tool("mslearn.delete_everything", {})
            assert exc.value.data["scope"] == "agent+destructive"  # type: ignore[index]
            await c.call_tool("mslearn.microsoft_docs_search", {"query": "q"})  # 1 + 3 = 4
            with pytest.raises(MCPError) as exc:
                await c.call_tool("mslearn.microsoft_docs_search", {"query": "q"})
            assert exc.value.data["limit"] == "4/hour"  # type: ignore[index]


@pytest.mark.req("POL-005")
async def test_server_total_rate_covers_all_agents(issuer: Issuer) -> None:
    reg = registry(limits={"rate_total": "1/min"})
    async with running_gateway(issuer, registry=reg) as gw:
        async with gw.client(issuer.token()) as c:
            await c.call_tool("mslearn.microsoft_docs_search", {"query": "q"})
            with pytest.raises(MCPError) as exc:
                await c.call_tool("mslearn.microsoft_docs_search", {"query": "q"})
            assert exc.value.data["scope"] == "server"  # type: ignore[index]


@pytest.mark.req("NFR-SCAL-001")
async def test_two_gateways_share_the_cap(
    issuer: Issuer, admission_sql: async_sessionmaker[AsyncSession]
) -> None:
    shared = SqlAdmissionStore(admission_sql)
    async with (
        running_gateway(issuer, admission_store=shared, agent_calls_per_hour=2) as a,
        running_gateway(issuer, admission_store=shared, agent_calls_per_hour=2) as b,
    ):
        async with a.client(issuer.token()) as ca, b.client(issuer.token()) as cb:
            await ca.call_tool("mslearn.microsoft_docs_search", {"query": "q"})
            await cb.call_tool("mslearn.microsoft_docs_search", {"query": "q"})
            for c in (ca, cb):
                with pytest.raises(MCPError) as exc:
                    await c.call_tool("mslearn.microsoft_docs_search", {"query": "q"})
                assert exc.value.code == -32004


class BrokenStore:
    async def admit(self, scopes: Any, weight: int = 1, **_: Any) -> None:
        raise AdmissionUnavailable("OperationalError")

    async def release(self, lease_id: str) -> None:
        raise AdmissionUnavailable("OperationalError")

    async def aclose(self) -> None:
        return None


@pytest.mark.req("NFR-SCAL-005")
@pytest.mark.req("POL-013")
async def test_store_outage_fails_closed(issuer: Issuer) -> None:
    async with running_gateway(issuer, admission_store=BrokenStore()) as gw:
        async with gw.client(issuer.token()) as c:
            with pytest.raises(MCPError) as exc:
                await c.list_tools()
        assert exc.value.code == -32007
        assert exc.value.data["policy_id"] == "mcpgw.limit_store_unavailable"  # type: ignore[index]
        event = gw.audit.events[-1]
        assert (event.decision, event.error_code) == ("error", "limit_store_unavailable")
        assert gw.upstream.calls == []


# --- M6d: concurrency leases (POL-012) --------------------------------------------------


@pytest.mark.req("POL-012")
async def test_concurrency_lease_is_held_until_release(
    store_and_clock: tuple[AdmissionStore, Clock],
) -> None:
    store, _ = store_and_clock
    scope = [Scope("agent", ("agent", "a1", "calls"), concurrency=2)]
    assert await store.admit(scope, lease_id="l1") is None
    assert await store.admit(scope, lease_id="l2") is None
    refusal = await store.admit(scope, lease_id="l3")
    assert refusal is not None
    assert (refusal.kind, refusal.scope, refusal.limit) == ("concurrency", "agent", "2 in flight")
    await store.release("l1")
    await store.release("l1")  # idempotent: a double release frees nothing extra
    assert await store.admit(scope, lease_id="l4") is None
    assert await store.admit(scope, lease_id="l5") is not None


@pytest.mark.req("POL-012")
async def test_expired_lease_frees_its_slot(store_and_clock: tuple[AdmissionStore, Clock]) -> None:
    store, clock = store_and_clock
    scope = [Scope("server", ("server", "s"), concurrency=1)]
    assert await store.admit(scope, lease_id="crashed", lease_ttl=60) is None
    assert await store.admit(scope, lease_id="next", lease_ttl=60) is not None
    clock.now += 60  # the replica holding "crashed" died; its TTL ran out
    assert await store.admit(scope, lease_id="next", lease_ttl=60) is None


@pytest.mark.req("POL-010")
@pytest.mark.req("POL-012")
async def test_concurrency_refusal_debits_no_rate(
    store_and_clock: tuple[AdmissionStore, Clock],
) -> None:
    store, _ = store_and_clock
    scopes = [
        Scope("agent+server", ("agent", "a1", "server", "s"), (Rate(2, 60),)),
        Scope("agent", ("agent", "a1", "calls"), concurrency=1),
    ]
    assert await store.admit(scopes, lease_id="l1") is None
    refused = await store.admit(scopes, lease_id="l2")
    assert refused is not None and refused.kind == "concurrency"
    await store.release("l1")
    assert await store.admit(scopes, lease_id="l3") is None  # the refusal used no token
    await store.release("l3")
    refused = await store.admit(scopes, lease_id="l4")
    assert refused is not None and refused.kind == "rate"


async def test_concurrency_needs_a_lease_id(store_and_clock: tuple[AdmissionStore, Clock]) -> None:
    store, _ = store_and_clock
    with pytest.raises(ValueError, match="lease_id"):
        await store.admit([Scope("agent", ("agent", "a1", "calls"), concurrency=1)])


@pytest.mark.req("POL-012")
@pytest.mark.req("NFR-SCAL-001")
async def test_two_replicas_share_concurrency(
    admission_sql: async_sessionmaker[AsyncSession],
) -> None:
    """Many calls race on two stores sharing one database; never more than the limit."""
    clock = Clock()
    replicas = [SqlAdmissionStore(admission_sql, clock=clock) for _ in range(2)]
    scope = [Scope("agent", ("agent", "a1", "calls"), concurrency=3)]
    admitted: list[str] = []

    async def attempt(i: int) -> None:
        lease = f"l{i}"
        if await replicas[i % 2].admit(scope, lease_id=lease) is None:
            admitted.append(lease)

    async with anyio.create_task_group() as tg:
        for i in range(12):
            tg.start_soon(attempt, i)
    assert len(admitted) == 3


def _statements(sessions: async_sessionmaker[AsyncSession]) -> list[str]:
    """Collect every SQL statement the store sends (one per round trip, BEGIN/COMMIT aside)."""
    seen: list[str] = []
    engine = sessions.kw["bind"]

    @event.listens_for(engine.sync_engine, "before_cursor_execute")
    def _record(_c: Any, _cur: Any, statement: str, *_: Any) -> None:  # pyright: ignore[reportUnusedFunction]
        seen.append(statement.split(None, 1)[0].upper())

    return seen


@pytest.mark.req("NFR-PERF-001")
async def test_sql_admission_round_trips(admission_sql: async_sessionmaker[AsyncSession]) -> None:
    """The tools/call shape (a rate and two concurrency limits) costs an upsert that locks,
    one lease count, one counter update and one lease insert; a rate-only scope (the
    per-request agent bucket) costs two. Was 6 and 3 before (insert, select for update,
    delete, count, update, insert)."""
    clock = Clock()
    store = SqlAdmissionStore(admission_sql, clock=clock)
    seen = _statements(admission_sql)
    call = [
        Scope("agent+server", ("agent", "a1", "server", "s"), (Rate(120, 60),)),
        Scope("server", ("server", "s"), concurrency=64),
        Scope("agent", ("agent", "a1", "calls"), concurrency=16),
    ]
    for i in range(3):  # first call creates the rows; later ones find them
        seen.clear()
        assert await store.admit(call, lease_id=f"l{i}", lease_ttl=60) is None
        assert seen == ["INSERT", "SELECT", "UPDATE", "INSERT"]
    seen.clear()
    assert await store.admit([Scope("agent", ("agent", "a1"), (Rate(300, 60),))]) is None
    assert seen == ["INSERT", "UPDATE"]
    seen.clear()
    await store.release("l0")
    assert seen == ["DELETE"]


@pytest.mark.req("POL-012")
async def test_expired_leases_are_deleted_only_when_found(
    admission_sql: async_sessionmaker[AsyncSession],
) -> None:
    clock = Clock()
    store = SqlAdmissionStore(admission_sql, clock=clock)
    seen = _statements(admission_sql)
    scope = [Scope("server", ("server", "s"), concurrency=2)]
    assert await store.admit(scope, lease_id="crashed", lease_ttl=60) is None
    clock.now += 61
    seen.clear()
    assert await store.admit(scope, lease_id="a", lease_ttl=60) is None
    assert seen == ["INSERT", "SELECT", "DELETE", "INSERT"]  # no counter update: no rate
    seen.clear()
    assert await store.admit(scope, lease_id="b", lease_ttl=60) is None  # 2 live, limit 2
    assert seen == ["INSERT", "SELECT", "INSERT"]
    assert await store.admit(scope, lease_id="c", lease_ttl=60) is not None
