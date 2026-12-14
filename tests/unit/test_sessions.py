"""M5a: 2025-era client sessions shared across replicas (PROTO-001, PROTO-003)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import fakeredis
import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mcpgw.sessions.store import (
    MemoryStateStore,
    RedisStateStore,
    SessionRecord,
    SqlStateStore,
    StateStore,
)
from mcpgw.store.db import make_engine, sessionmaker, upgrade
from tests.conftest import GATEWAY_URL, NOACCESS_CLIENT_ID, Harness, Issuer, running_gateway

pytestmark = pytest.mark.anyio

INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "t", "version": "1"},
    },
}
LIST = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
ACCEPT = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25"}


class RoundRobin(httpx2.AsyncBaseTransport):
    """Sends each request to the next replica, like a load balancer without affinity."""

    def __init__(self, *apps: Harness) -> None:
        self.transports = [httpx2.ASGITransport(app=h.app) for h in apps]
        self.count = 0

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        transport = self.transports[self.count % len(self.transports)]
        self.count += 1
        return await transport.handle_async_request(request)


async def open_session(gw: Harness, token: str, path: str = "/mcp") -> str:
    async with gw.http(token) as http:
        r = await http.post(path, json=INIT, headers=ACCEPT)
    assert r.status_code == 200
    return r.headers["mcp-session-id"]


@pytest.mark.req("PROTO-003")
async def test_handshake_client_across_two_replicas(issuer: Issuer) -> None:
    store = MemoryStateStore(600)
    async with (
        running_gateway(issuer, state_store=store) as a,
        running_gateway(issuer, state_store=store) as b,
    ):
        rr = RoundRobin(a, b)
        headers = {"Authorization": f"Bearer {issuer.token()}"}
        async with (
            httpx2.AsyncClient(
                transport=rr, base_url="http://gateway.test", headers=headers
            ) as http,
            Client(
                streamable_http_client(GATEWAY_URL, http_client=http),
                mode="legacy",
                cache=None,
            ) as c,
        ):
            tools = await c.list_tools()
            assert next(t.name for t in tools.tools).startswith("mslearn.")
            result = await c.call_tool("mslearn.microsoft_docs_search", {"query": "aca"})
            assert result.content[0].text == "results for aca"  # type: ignore[union-attr]
        assert rr.count >= 4  # both replicas served this session
    opened = [e for e in a.audit.events + b.audit.events if e.method == "session/open"]
    assert len(opened) == 1 and opened[0].agent_id == "client-sample"


@pytest.mark.req("PROTO-001")
@pytest.mark.parametrize("version", ["2025-03-26", "2025-06-18", "2025-11-25"])
async def test_each_handshake_revision_across_replicas(issuer: Issuer, version: str) -> None:
    store = MemoryStateStore(600)
    async with (
        running_gateway(issuer, state_store=store) as a,
        running_gateway(issuer, state_store=store) as b,
    ):
        headers = {"Authorization": f"Bearer {issuer.token()}", "Accept": ACCEPT["Accept"]}
        init = {**INIT, "params": {**INIT["params"], "protocolVersion": version}}
        async with httpx2.AsyncClient(
            transport=RoundRobin(a, b), base_url="http://gateway.test", headers=headers
        ) as http:
            r = await http.post("/mcp", json=init)
            assert r.status_code == 200 and version in r.text
            sid = r.headers["mcp-session-id"]
            later = {"Mcp-Session-Id": sid}
            if version != "2025-03-26":  # the header exists from 2025-06-18 on
                later["MCP-Protocol-Version"] = version
            note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
            assert (await http.post("/mcp", json=note, headers=later)).status_code == 202
            listed = await http.post("/mcp", json=LIST, headers=later)
            assert listed.status_code == 200 and "mslearn." in listed.text


@pytest.mark.req("PROTO-002")
async def test_modern_client_gets_no_session(gw: Harness, issuer: Issuer) -> None:
    async with gw.client(issuer.token(), mode="2026-07-28") as c:
        assert (await c.list_tools()).tools
    assert not [e for e in gw.audit.events if e.method.startswith("session/")]


@pytest.mark.req("PROTO-003")
@pytest.mark.req("SEC-007")  # bound to the agent and endpoint that opened it
async def test_session_rules(gw: Harness, issuer: Issuer) -> None:
    token = issuer.token()
    sid = await open_session(gw, token)
    async with gw.http(token) as http:
        ok = await http.post("/mcp", json=LIST, headers={**ACCEPT, "Mcp-Session-Id": sid})
        assert ok.status_code == 200
        missing = await http.post("/mcp", json=LIST, headers=ACCEPT)
        assert missing.status_code == 400
        unknown = await http.post("/mcp", json=LIST, headers={**ACCEPT, "Mcp-Session-Id": "x"})
        assert unknown.status_code == 404
        # same session on another endpoint: not found
        other = await http.post(
            "/servers/mslearn/mcp", json=LIST, headers={**ACCEPT, "Mcp-Session-Id": sid}
        )
        assert other.status_code == 404
    # another agent presenting the session ID: not found
    async with gw.http(issuer.token(azp=NOACCESS_CLIENT_ID)) as http:
        stolen = await http.post("/mcp", json=LIST, headers={**ACCEPT, "Mcp-Session-Id": sid})
        assert stolen.status_code == 404
    async with gw.http(token) as http:
        assert (
            await http.delete("/mcp", headers={**ACCEPT, "Mcp-Session-Id": sid})
        ).status_code == 200
        after = await http.post("/mcp", json=LIST, headers={**ACCEPT, "Mcp-Session-Id": sid})
        assert after.status_code == 404
    methods = [e.method for e in gw.audit.events if e.method.startswith("session/")]
    assert methods.count("session/open") == 1 and "session/close" in methods
    denied = [e for e in gw.audit.events if e.error_code == "session_not_found"]
    assert len(denied) == 4 and all(e.policy_id == "gateway.session" for e in denied)


@pytest.mark.req("PROTO-013")
async def test_refused_initialize_leaves_no_session(issuer: Issuer) -> None:
    store = MemoryStateStore(600)
    async with running_gateway(issuer, state_store=store) as gw, gw.http(issuer.token()) as http:
        r = await http.post("/mcp", json=INIT, headers={**ACCEPT, "Origin": "https://evil.example"})
    assert r.status_code == 403 and "mcp-session-id" not in r.headers
    assert store._items == {}  # pyright: ignore[reportPrivateUsage]
    assert not [e for e in gw.audit.events if e.method == "session/open"]


async def test_memory_store_expiry_and_cap() -> None:
    now = [0.0]
    store = MemoryStateStore(10, max_sessions=1, clock=lambda: now[0])
    rec = SessionRecord(owner="a", endpoint="", protocol_version="2025-11-25")
    assert await store.create("s1", rec)
    assert not await store.create("s2", rec)  # full
    now[0] = 8
    assert await store.get("s1") == rec  # used: expiry extended to 18
    now[0] = 17
    assert await store.get("s1") == rec
    now[0] = 40
    assert await store.get("s1") is None
    assert await store.create("s2", rec)  # room again


@pytest.fixture
async def sql(tmp_path: Path) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = make_engine(f"sqlite+aiosqlite:///{tmp_path / 'sessions.db'}")
    await upgrade(engine)
    yield sessionmaker(engine)
    await engine.dispose()


@pytest.mark.parametrize("kind", ["redis", "database"])
async def test_shared_stores(kind: str, sql: async_sessionmaker[AsyncSession]) -> None:
    store: StateStore
    if kind == "redis":
        store = RedisStateStore(fakeredis.FakeAsyncRedis(), 60)
    else:
        store = SqlStateStore(sql, 60)
    rec = SessionRecord(owner="a", endpoint="deepwiki", protocol_version="2025-06-18")
    assert await store.create("s1", rec)
    assert await store.get("s1") == rec
    assert await store.get("nope") is None
    await store.delete("s1")
    assert await store.get("s1") is None
    await store.aclose()


async def test_sql_store_expires_idle_sessions(sql: async_sessionmaker[AsyncSession]) -> None:
    from datetime import UTC, datetime, timedelta

    now = [datetime(2026, 12, 11, tzinfo=UTC)]
    store = SqlStateStore(sql, 60, touch_seconds=10, now=lambda: now[0])
    rec = SessionRecord(owner="a", endpoint="", protocol_version="2025-11-25")
    await store.create("s1", rec)
    now[0] += timedelta(seconds=50)
    assert await store.get("s1") == rec  # touched: last_seen = +50
    now[0] += timedelta(seconds=50)
    assert await store.get("s1") == rec
    now[0] += timedelta(seconds=61)
    assert await store.get("s1") is None
