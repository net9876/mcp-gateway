"""Build the data plane's in-memory ``Registry`` from the database (REG-010)."""

from __future__ import annotations

import os
from collections.abc import Mapping

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from mcpgw.registry.static import Agent, Grant, Registry, UpstreamServer, pick_remote
from mcpgw.store import models as m


async def generation(session: AsyncSession) -> int:
    state = await session.get(m.RegistryState, 1)
    return state.generation if state else 0


async def load_registry_from_db(
    session: AsyncSession, env: Mapping[str, str] | None = None
) -> Registry:
    """Servers that are not retired, and agents whose client ID is configured here."""
    env = os.environ if env is None else env
    active = await session.execute(
        select(m.Suspension.kind, m.Suspension.target).where(m.Suspension.lifted_at.is_(None))
    )
    reg = Registry(suspensions=frozenset((k, t) for k, t in active.all()))
    servers = await session.scalars(
        select(m.Server)
        .where(m.Server.lifecycle != "retired")
        .options(selectinload(m.Server.endpoints))
        .order_by(m.Server.alias)
    )
    for row in servers:
        remote = pick_remote([(e.transport, e.url) for e in row.endpoints])
        if remote is None:
            continue
        reg.servers[row.alias] = UpstreamServer(
            alias=row.alias,
            url=remote[1],
            transport=remote[0],
            # A suspended server is also "suspended" for the policy engine (defence in depth).
            state="suspended" if reg.suspended("server", row.alias) else row.lifecycle,  # type: ignore[arg-type]
            tier=row.tier,
            hosting=row.hosting,
            allowed_hosts=tuple(row.egress_hosts),
            destructive_tools=frozenset(row.destructive_tools),
            test_agents=frozenset(row.test_agents),
            description=row.description,
            name=row.name,
            version=row.version,
            private_network=row.private_network,
            pinned_tools=dict(row.pinned_tools) if row.pinned_tools is not None else None,
            limits=dict(row.limits) if row.limits is not None else None,
            credential=dict(row.credential) if row.credential is not None else None,
            headers=dict(row.upstream_headers) if row.upstream_headers is not None else None,
            dlp=dict(row.dlp) if row.dlp is not None else None,
            user_roles=frozenset(row.user_roles or ()),
        )
    agents = await session.scalars(
        select(m.Agent).options(selectinload(m.Agent.grants)).order_by(m.Agent.name)
    )
    for a in agents:
        client_id = a.client_id or (env.get(a.client_id_env) if a.client_id_env else None)
        if not client_id:
            continue
        reg.agents_by_client_id[client_id] = Agent(
            name=a.name,
            client_id=client_id,
            owner=a.owner,
            purpose=a.purpose,
            grants=tuple(
                Grant(
                    g.server_alias,
                    g.allow_destructive,
                    tuple(g.tools) if g.tools is not None else None,
                )
                for g in a.grants
            ),
            on_behalf_of=a.on_behalf_of,
            requires_delegation=a.requires_delegation,
            requires_grant=a.requires_grant,
        )
    return reg
