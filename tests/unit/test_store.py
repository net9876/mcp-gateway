"""Registry database: migrations, idempotent apply, lifecycle rules, admin audit.

Runs on SQLite by default; CI also runs it on PostgreSQL via MCPGW_TEST_DATABASE_URL.
"""

from __future__ import annotations

import os
import shutil
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from mcpgw.cli import main
from mcpgw.registry.static import Grant, load_registry
from mcpgw.store import models as m
from mcpgw.store.apply import ApplyError, apply_all
from mcpgw.store.db import make_engine, sessionmaker, transaction, upgrade
from mcpgw.store.read import generation, load_registry_from_db

pytestmark = pytest.mark.anyio
ROOT = Path(__file__).resolve().parents[2]
ENV = {"MCPGW_AGENT_SAMPLE_LAB_CLIENT_ID": "a", "MCPGW_AGENT_NOACCESS_LAB_CLIENT_ID": "b"}


def _url(tmp_path: Path) -> str:
    return os.environ.get("MCPGW_TEST_DATABASE_URL") or f"sqlite+aiosqlite:///{tmp_path / 'reg.db'}"


async def _reset(engine: AsyncEngine) -> None:
    async with engine.begin() as conn:
        await conn.run_sync(m.Base.metadata.drop_all)
        await conn.execute(text("DROP TABLE IF EXISTS alembic_version"))


@pytest.fixture
async def db(tmp_path: Path) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = make_engine(_url(tmp_path))
    await _reset(engine)
    await upgrade(engine)
    yield sessionmaker(engine)
    await engine.dispose()


@pytest.fixture
def registry_copy(tmp_path: Path) -> Path:
    dst = tmp_path / "registry"
    shutil.copytree(ROOT / "registry", dst)
    return dst


def edit(path: Path, fn: Any) -> None:
    doc = yaml.safe_load(path.read_text())
    fn(doc)
    path.write_text(yaml.safe_dump(doc))


def aliases(root: Path) -> set[str]:
    """Server aliases declared by the manifests in ``root``/servers."""
    return {gov(yaml.safe_load(f.read_text()))["alias"] for f in (root / "servers").glob("*.yaml")}


def grants(root: Path, *servers: str) -> None:
    """Give agent-sample-lab exactly these servers."""
    edit(
        root / "agents" / "agent-sample-lab.yaml",
        lambda d: d.update(grants=[{"server": s} for s in servers]),
    )


def gov(doc: dict[str, Any]) -> dict[str, Any]:
    return doc["_meta"]["io.github.net9876.mcpgw/gateway"]


async def apply(db: async_sessionmaker[AsyncSession], root: Path, actor: str = "test") -> list[str]:
    async with transaction(db) as s:
        return (await apply_all(s, root, actor=actor)).changes


async def count(db: async_sessionmaker[AsyncSession], model: type[m.Base]) -> int:
    async with db() as s:
        return int(await s.scalar(select(func.count()).select_from(model)) or 0)


async def test_migrations_match_models(tmp_path: Path) -> None:
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    engine = make_engine(_url(tmp_path))
    await _reset(engine)
    await upgrade(engine)
    async with engine.connect() as conn:
        diff = await conn.run_sync(
            lambda c: compare_metadata(MigrationContext.configure(c), m.Base.metadata)
        )
    await engine.dispose()
    assert diff == []


@pytest.mark.req("REG-001")
async def test_apply_twice_is_a_noop(db: async_sessionmaker[AsyncSession]) -> None:
    first = await apply(db, ROOT / "registry")
    assert "server mslearn: created (approved)" in first
    audits, gen = await count(db, m.AdminAudit), await _gen(db)
    assert await apply(db, ROOT / "registry") == []
    assert await count(db, m.AdminAudit) == audits
    assert await _gen(db) == gen == 1


async def _gen(db: async_sessionmaker[AsyncSession]) -> int:
    async with db() as s:
        return await generation(s)


@pytest.mark.req("AUD-002")
async def test_update_is_audited_with_before_and_after(
    db: async_sessionmaker[AsyncSession], registry_copy: Path
) -> None:
    await apply(db, registry_copy, actor="git:abc")
    edit(registry_copy / "servers" / "mslearn.yaml", lambda d: d.update(description="Changed."))
    assert await apply(db, registry_copy, actor="git:def") == ["server mslearn: updated"]
    async with db() as s:
        row = (
            await s.scalars(select(m.AdminAudit).where(m.AdminAudit.action == "server.update"))
        ).one()
        versions = await s.scalar(select(func.count()).select_from(m.ServerVersion))
    assert row.actor == "git:def" and row.target == "mslearn"
    assert row.before is not None and row.after is not None
    assert row.before["manifest_hash"] != row.after["manifest_hash"]
    assert versions == 1 + len(list((registry_copy / "servers").glob("*.yaml")))  # mslearn x2


@pytest.mark.req("LIFE-001")
async def test_lifecycle_transitions_enforced_and_atomic(
    db: async_sessionmaker[AsyncSession], registry_copy: Path
) -> None:
    await apply(db, registry_copy)
    learn = registry_copy / "servers" / "mslearn.yaml"
    edit(learn, lambda d: gov(d).update(lifecycle="draft", tier="T2"))
    audits = await count(db, m.AdminAudit)
    with pytest.raises(ApplyError, match="approved -> draft is not allowed"):
        await apply(db, registry_copy)
    async with db() as s:
        row = (await s.scalars(select(m.Server).where(m.Server.alias == "mslearn"))).one()
    assert (row.lifecycle, row.tier) == ("approved", "T3")  # nothing applied
    assert await count(db, m.AdminAudit) == audits

    edit(learn, lambda d: gov(d).update(lifecycle="deprecated", tier="T3"))
    assert await apply(db, registry_copy) == ["server mslearn: approved -> deprecated"]
    async with db() as s:
        actions = (await s.scalars(select(m.AdminAudit.action))).all()
    assert "server.lifecycle" in actions


@pytest.mark.req("LIFE-001")
async def test_removed_manifests_retire_server_and_delete_agent(
    db: async_sessionmaker[AsyncSession], registry_copy: Path
) -> None:
    await apply(db, registry_copy)
    (registry_copy / "servers" / "everything.yaml").unlink()
    edit(
        registry_copy / "agents" / "agent-sample-lab.yaml",
        lambda d: d.update(grants=[{"server": "mslearn"}]),
    )
    (registry_copy / "agents" / "agent-noaccess-lab.yaml").unlink()
    changes = await apply(db, registry_copy)
    assert set(changes) == {
        "server everything: retired (manifest removed)",
        "agent agent-sample-lab: updated",
        "agent agent-noaccess-lab: deleted (manifest removed)",
    }
    async with db() as s:
        reg = await load_registry_from_db(s, ENV)
    assert set(reg.servers) == aliases(registry_copy)
    assert "everything" not in reg.servers
    assert [g.server for g in reg.agents_by_client_id["a"].grants] == ["mslearn"]


@pytest.mark.req("REG-010")
async def test_db_registry_matches_file_registry(db: async_sessionmaker[AsyncSession]) -> None:
    await apply(db, ROOT / "registry")
    async with db() as s:
        from_db = await load_registry_from_db(s, ENV)
    from_files = load_registry(ROOT / "registry", ENV)
    assert from_db.servers == from_files.servers
    assert from_db.to_policy_data() == from_files.to_policy_data()


@pytest.mark.req("AUZ-003")
async def test_tool_limited_grant_round_trips(
    db: async_sessionmaker[AsyncSession], registry_copy: Path
) -> None:
    await apply(db, registry_copy)
    agent = registry_copy / "agents" / "agent-sample-lab.yaml"

    async def stored() -> Grant:
        async with db() as s:
            (grant,) = (await load_registry_from_db(s, ENV)).agents_by_client_id["a"].grants
        return grant

    edit(agent, lambda d: d.update(grants=[{"server": "mslearn", "tools": ["b", "a"]}]))
    assert await apply(db, registry_copy) == ["agent agent-sample-lab: updated"]
    assert await stored() == Grant("mslearn", tools=("a", "b"))
    assert await apply(db, registry_copy) == []  # idempotent
    edit(agent, lambda d: d.update(grants=[{"server": "mslearn"}]))
    assert await apply(db, registry_copy) == ["agent agent-sample-lab: updated"]
    assert await stored() == Grant("mslearn")  # the whole server again


def test_cli_upgrade_and_apply(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    if os.environ.get("MCPGW_TEST_DATABASE_URL"):
        pytest.skip("CLI path is covered on SQLite")
    url = f"sqlite+aiosqlite:///{tmp_path / 'cli.db'}"
    assert main(["db", "upgrade", "--database-url", url]) == 0
    args = [
        "manifest",
        "apply",
        "--all",
        "--database-url",
        url,
        "--registry-dir",
        str(ROOT / "registry"),
    ]
    assert main([*args, "--dry-run"]) == 0
    assert "dry run" in capsys.readouterr().out
    assert main(args) == 0
    assert "server mslearn: created" in capsys.readouterr().out
    assert main(args) == 0
    assert "ok: no changes" in capsys.readouterr().out


@pytest.mark.req("REG-010")
async def test_bootstrap_migrates_and_rebuilds_from_git(tmp_path: Path) -> None:
    """DEC-08: an empty database is rebuilt from registry/ at start-up, then a no-op."""
    from mcpgw.store.sync import bootstrap

    engine = make_engine(_url(tmp_path))
    await _reset(engine)
    first = await bootstrap(engine, ROOT / "registry", namespace="io.github.net9876.mcpgw/gateway")
    again = await bootstrap(engine, ROOT / "registry", namespace="io.github.net9876.mcpgw/gateway")
    async with sessionmaker(engine)() as s:
        reg = await load_registry_from_db(s, ENV)
    await engine.dispose()
    assert first.changed and not again.changed
    assert set(reg.servers) == aliases(ROOT / "registry")


@pytest.mark.req("REG-010")
async def test_an_older_image_does_not_roll_the_registry_back(
    tmp_path: Path, registry_copy: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """ADR 0017: the old revision wakes up in the middle of a rollout."""
    from mcpgw.store.sync import bootstrap

    ns = "io.github.net9876.mcpgw/gateway"
    grants(registry_copy, "mslearn", "minibank-policy-mcp")
    old = tmp_path / "old"
    shutil.copytree(registry_copy, old)
    (old / "servers" / "everything.yaml").unlink()  # added by the new image
    grants(registry_copy, "mslearn")  # narrowed by the new image

    engine = make_engine(_url(tmp_path))
    await _reset(engine)
    await bootstrap(engine, old, namespace=ns, release=100)
    assert (await bootstrap(engine, registry_copy, namespace=ns, release=200)).changed
    db = sessionmaker(engine)
    audits, gen = await count(db, m.AdminAudit), await _gen(db)

    late = await bootstrap(engine, old, namespace=ns, release=100)
    assert late.skipped and not late.changed
    assert "registry not applied at start-up" in caplog.text
    assert (await count(db, m.AdminAudit), await _gen(db)) == (audits, gen)
    async with db() as s:
        reg = await load_registry_from_db(s, ENV)
    assert "everything" in reg.servers
    assert [g.server for g in reg.agents_by_client_id["a"].grants] == ["mslearn"]

    again = await bootstrap(engine, registry_copy, namespace=ns, release=200)  # a restart
    assert not again.changed and not again.skipped
    await engine.dispose()


@pytest.mark.req("LIFE-001")
async def test_retired_by_absence_comes_back_retired_by_manifest_does_not(
    db: async_sessionmaker[AsyncSession], registry_copy: Path
) -> None:
    grants(registry_copy, "mslearn")
    await apply(db, registry_copy)
    path = registry_copy / "servers" / "everything.yaml"
    manifest = path.read_text()
    path.unlink()
    assert await apply(db, registry_copy) == ["server everything: retired (manifest removed)"]
    path.write_text(manifest)
    assert await apply(db, registry_copy) == ["server everything: retired -> sandbox"]
    async with db() as s:
        actions = (
            await s.scalars(select(m.AdminAudit.action).where(m.AdminAudit.target == "everything"))
        ).all()
    assert actions[-1] == "server.restore"

    edit(path, lambda d: gov(d).update(lifecycle="retired"))
    assert await apply(db, registry_copy) == ["server everything: sandbox -> retired"]
    path.unlink()
    assert await apply(db, registry_copy) == []  # retired already: its absence changes nothing
    path.write_text(manifest)
    with pytest.raises(ApplyError, match="retired -> sandbox is not allowed"):
        await apply(db, registry_copy)


async def test_entra_database_password() -> None:
    """M4: PostgreSQL sign-in uses an Entra token for the managed identity, no password."""
    from mcpgw.store.db import PG_ENTRA_SCOPE, entra_password

    class Token:
        token = "entra-token"  # gitleaks:allow - synthetic

    scopes: list[str] = []

    class Credential:
        def get_token(self, scope: str) -> Token:
            scopes.append(scope)
            return Token()

    assert await entra_password(credential=Credential())() == "entra-token"
    assert scopes == [PG_ENTRA_SCOPE]
    with pytest.raises(ValueError, match="postgresql"):
        make_engine("sqlite+aiosqlite:///x.db", entra_auth=True)
    engine = make_engine("postgresql+asyncpg://id-mcpgw@db.example:5432/mcpgw", entra_auth=True)
    await engine.dispose()


@pytest.mark.req("NFR-PERF-001")
async def test_only_idle_connections_are_pinged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No ping round trip on a connection used moments ago; a connection idle past the
    threshold is pinged, and one that fails its ping is replaced before use."""
    from sqlalchemy import text as sql_text

    from mcpgw.store import db as dbmod

    now = [0.0]
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'ping.db'}")
    dbmod.ping_when_idle(engine, 30.0, clock=lambda: now[0])
    pings: list[bool] = []
    fail_next = [False]

    def do_ping(_conn: Any) -> bool:
        pings.append(True)
        if fail_next[0]:
            fail_next[0] = False
            raise OSError("connection reset")
        return True

    monkeypatch.setattr(engine.dialect, "do_ping", do_ping)

    async def use() -> int:
        async with engine.connect() as conn:
            return (await conn.execute(sql_text("SELECT 1"))).scalar_one()

    assert await use() == 1  # new connection: no ping
    now[0] += 5
    assert await use() == 1  # idle 5 s: no ping
    assert pings == []
    now[0] += 31
    assert await use() == 1  # idle 31 s: pinged
    assert len(pings) == 1
    now[0] += 31
    fail_next[0] = True
    assert await use() == 1  # the ping fails: the pool reconnects and the query still runs
    assert len(pings) == 2
    await engine.dispose()
