"""Kill switch and replica propagation (LIFE-003, REG-010): requirements §11 criterion 6.

Two gateway replicas share one registry database. Suspending the server through the
admin API on one replica makes calls fail on both within the refresh interval
(the test uses 0.1 s; the default is 10 s against a 60 s target).
"""

from __future__ import annotations

import time
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from typing import Any

import anyio
import httpx2
import pytest
import yaml
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError
from sqlalchemy import select
from starlette.applications import Starlette

from mcpgw.app import create_app
from mcpgw.audit.events import MemorySink
from mcpgw.cli import main
from mcpgw.config import Settings
from mcpgw.registry.manifest import DEFAULT_NAMESPACE
from mcpgw.store import models as m
from mcpgw.store.db import make_engine, sessionmaker
from tests.conftest import (
    AUDIENCE,
    GATEWAY_URL,
    ISSUER,
    SAMPLE_CLIENT_ID,
    TENANT,
    FakePdp,
    Issuer,
    Upstream,
    make_upstream,
)

pytestmark = pytest.mark.anyio
ADMIN_CLIENT_ID = "client-admin"
TOOL = "stub.microsoft_docs_search"


def write_registry(root: Path) -> Path:
    (root / "servers").mkdir(parents=True)
    (root / "agents").mkdir()
    server = {
        "name": "test.example/stub",
        "description": "In-process stub upstream",
        "version": "1.0.0",
        "remotes": [{"type": "streamable-http", "url": "http://upstream.test/api/mcp"}],
        "_meta": {
            DEFAULT_NAMESPACE: {
                "alias": "stub",
                "lifecycle": "approved",
                "tier": "T4",
                "hosting": "internal",
                "owner_team": "team-a",
                "egress_hosts": ["upstream.test"],
                "private_network": True,
            }
        },
    }
    (root / "servers" / "stub.yaml").write_text(yaml.safe_dump(server))
    agents = {
        "agent-sample": {"client_id": SAMPLE_CLIENT_ID, "grants": [{"server": "stub"}]},
        "agent-admin": {"client_id": ADMIN_CLIENT_ID, "grants": []},
    }
    for name, extra in agents.items():
        doc = {"name": name, "owner": "team-a", **extra}
        (root / "agents" / f"{name}.yaml").write_text(yaml.safe_dump(doc))
    return root


def replica(
    issuer: Issuer, db_url: str, registry_dir: Path, upstream: Upstream, role: str = "all"
) -> Starlette:
    async def jwks() -> dict[str, Any]:
        return issuer.jwks()

    settings = Settings(
        tenant_id=TENANT,
        issuer=ISSUER,
        audience=[AUDIENCE],
        resource_url=GATEWAY_URL,
        allowed_hosts=["gateway.test"],
        tools_cache_seconds=0,
        drift_check_seconds=0,
        registry_dir=registry_dir,
        database_url=db_url,
        registry_refresh_seconds=0.1,
        role=role,  # type: ignore[arg-type]
    )
    return create_app(
        settings,
        pdp=FakePdp(),
        audit=MemorySink(),
        jwks_fetcher=jwks,
        upstream_transport=lambda: httpx2.ASGITransport(app=upstream.app),
    )


def http(app: Starlette, token: str) -> httpx2.AsyncClient:
    return httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app),
        base_url="http://gateway.test",
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )


async def call(app: Starlette, token: str) -> str:
    """'ok' or the denying policy id."""
    async with (
        http(app, token) as h,
        Client(streamable_http_client(GATEWAY_URL, http_client=h), cache=None) as c,
    ):
        try:
            await c.call_tool(TOOL, {"query": "q"})
        except MCPError as exc:
            return str((exc.data or {}).get("policy_id", exc.message))
    return "ok"


async def visible(app: Starlette, token: str) -> set[str]:
    async with (
        http(app, token) as h,
        Client(streamable_http_client(GATEWAY_URL, http_client=h), cache=None) as c,
    ):
        return {t.name for t in (await c.list_tools()).tools}


async def wait_for(app: Starlette, token: str, expected: str, limit: float = 10) -> float:
    started = time.monotonic()
    with anyio.fail_after(limit):
        while await call(app, token) != expected:  # noqa: ASYNC110 - a client retrying, by design
            await anyio.sleep(0.05)
    return time.monotonic() - started


@asynccontextmanager
async def cluster(
    issuer: Issuer, tmp_path: Path
) -> AsyncIterator[tuple[Starlette, Starlette, str]]:
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'registry.db'}"
    registry_dir = write_registry(tmp_path / "registry")
    upstream = make_upstream()
    a = replica(issuer, db_url, registry_dir, upstream)
    b = replica(issuer, db_url, registry_dir, upstream)
    async with AsyncExitStack() as stack:
        await stack.enter_async_context(upstream.server.session_manager.run())
        await stack.enter_async_context(a.router.lifespan_context(a))
        await stack.enter_async_context(b.router.lifespan_context(b))
        yield a, b, db_url


@pytest.mark.req("LIFE-003")
@pytest.mark.req("REG-010")
async def test_suspend_server_fails_calls_on_both_replicas(issuer: Issuer, tmp_path: Path) -> None:
    agent, admin = issuer.token(), issuer.token(azp=ADMIN_CLIENT_ID, roles=("Mcp.Admin",))
    async with cluster(issuer, tmp_path) as (a, b, db_url):
        assert await call(a, agent) == "ok" and await call(b, agent) == "ok"

        async with http(a, admin) as h:
            r = await h.post(
                "/admin/v1/suspensions",
                json={"kind": "server", "target": "stub", "reason": "incident 42"},
            )
        assert r.status_code == 201, r.text
        suspension_id = r.json()["id"]

        assert await call(a, agent) == "mcpgw.suspended"  # the replica that took the request
        assert await wait_for(b, agent, "mcpgw.suspended") < 60  # the other one, by polling
        assert TOOL not in await visible(b, agent)

        async with http(b, admin) as h:
            listed = (await h.get("/admin/v1/suspensions")).json()
            assert [s["target"] for s in listed] == ["stub"]
            assert (await h.delete(f"/admin/v1/suspensions/{suspension_id}")).status_code == 200
        assert await call(b, agent) == "ok"
        await wait_for(a, agent, "ok")

        engine = make_engine(db_url)
        async with sessionmaker(engine)() as s:
            rows = (await s.scalars(select(m.AdminAudit).order_by(m.AdminAudit.id))).all()
        await engine.dispose()
        kill = [
            (r.action, r.actor)
            for r in rows
            if r.action.startswith("server.s") or "reinstate" in r.action
        ]
        assert kill == [
            ("server.suspend", "agent:agent-admin"),
            ("server.reinstate", "agent:agent-admin"),
        ]


@pytest.mark.req("LIFE-003")
async def test_suspend_tool_and_agent(issuer: Issuer, tmp_path: Path) -> None:
    agent, admin = issuer.token(), issuer.token(azp=ADMIN_CLIENT_ID, roles=("Mcp.Admin",))
    async with cluster(issuer, tmp_path) as (a, _, __):
        async with http(a, admin) as h:
            r = await h.post(
                "/admin/v1/suspensions",
                json={"kind": "tool", "target": TOOL, "reason": "bad output"},
            )
            assert r.status_code == 201
        assert TOOL not in await visible(a, agent)
        assert "stub.delete_everything" in await visible(a, agent)
        assert await call(a, agent) == "mcpgw.suspended"

        async with http(a, admin) as h:
            r = await h.post(
                "/admin/v1/suspensions",
                json={"kind": "agent", "target": "agent-sample", "reason": "leaked secret"},
            )
            assert r.status_code == 201
        assert await call(a, agent) == "mcpgw.suspended"


async def test_admin_api_requires_admin_role(issuer: Issuer, tmp_path: Path) -> None:
    async with cluster(issuer, tmp_path) as (a, _, __):
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=a), base_url="http://gateway.test"
        ) as anon:
            assert (await anon.get("/admin/v1/servers")).status_code == 401
        async with http(a, issuer.token()) as h:  # registered agent without Mcp.Admin
            r = await h.post(
                "/admin/v1/suspensions", json={"kind": "server", "target": "stub", "reason": "x"}
            )
            assert r.status_code == 403
        async with http(a, issuer.token(azp=ADMIN_CLIENT_ID, roles=("Mcp.Admin",))) as h:
            servers = (await h.get("/admin/v1/servers")).json()
            assert [(s["alias"], s["suspended"]) for s in servers] == [("stub", False)]
            assert servers[0]["transport"] == "streamable-http"
            assert servers[0]["deprecated_transport"] is False
            bad = await h.post(
                "/admin/v1/suspensions", json={"kind": "server", "target": "nope", "reason": "x"}
            )
            assert bad.status_code == 404
            no_reason = await h.post(
                "/admin/v1/suspensions", json={"kind": "server", "target": "stub", "reason": ""}
            )
            assert no_reason.status_code == 400
            applied = await h.post("/admin/v1/manifests/apply", json={"dry_run": True})
            assert applied.json() == {"dry_run": True, "changes": []}


def test_cli_kill_switch(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    url = f"sqlite+aiosqlite:///{tmp_path / 'cli.db'}"
    root = write_registry(tmp_path / "registry")
    assert main(["db", "upgrade", "--database-url", url]) == 0
    assert (
        main(["manifest", "apply", "--all", "--database-url", url, "--registry-dir", str(root)])
        == 0
    )
    capsys.readouterr()
    assert main(["suspend", "server", "stub", "--reason", "drill", "--database-url", url]) == 0
    assert '"target": "stub"' in capsys.readouterr().out
    assert main(["suspend", "server", "ghost", "--reason", "x", "--database-url", url]) == 1
    assert main(["reinstate", "1", "--database-url", url]) == 0
    assert main(["suspensions", "--database-url", url]) == 0
    assert capsys.readouterr().out.strip().endswith("[]")


async def test_roles_split_data_and_control_plane(issuer: Issuer, tmp_path: Path) -> None:
    """M4: one image, two Container Apps: /mcp on the data plane, /admin on the control plane."""
    db_url = f"sqlite+aiosqlite:///{tmp_path / 'roles.db'}"
    registry_dir = write_registry(tmp_path / "registry")
    upstream = make_upstream()
    data = replica(issuer, db_url, registry_dir, upstream, role="dataplane")
    control = replica(issuer, db_url, registry_dir, upstream, role="controlplane")
    admin = issuer.token(azp=ADMIN_CLIENT_ID, roles=("Mcp.Admin",))
    async with AsyncExitStack() as stack:
        await stack.enter_async_context(upstream.server.session_manager.run())
        await stack.enter_async_context(data.router.lifespan_context(data))
        await stack.enter_async_context(control.router.lifespan_context(control))
        assert await call(data, issuer.token()) == "ok"
        async with http(data, admin) as h:
            assert (await h.get("/admin/v1/servers")).status_code == 404
        async with http(control, admin) as h:
            assert (await h.get("/admin/v1/servers")).status_code == 200
            assert (await h.post("/mcp", json={})).status_code == 404
            assert (await h.get("/healthz")).status_code == 200
