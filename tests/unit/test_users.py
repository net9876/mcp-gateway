"""Users and agents acting for users (R2; ADR 0016).

A user signs in through a pre-registered MCP host (delegated token, ``scp`` carries the
gateway's user scope). An agent that may act for users presents a delegated token issued to
it (Entra on-behalf-of); policy then checks the agent's grants *and* the user's access.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from mcp.shared.exceptions import MCPError

from mcpgw.audit.events import AuditEvent
from mcpgw.registry.static import Registry, load_registry
from mcpgw.store import admin
from mcpgw.store.apply import apply_all
from mcpgw.store.db import make_engine, sessionmaker, transaction, upgrade
from mcpgw.store.read import load_registry_from_db
from tests.conftest import (
    DELEGATE_CLIENT_ID,
    GATEWAY_URL,
    HOST_CLIENT_ID,
    SAMPLE_CLIENT_ID,
    USER_OID,
    USER_ROLES,
    USER_SCOPE,
    Harness,
    Issuer,
    make_registry,
    running_gateway,
)

pytestmark = pytest.mark.anyio
REGISTRY = Path(__file__).resolve().parents[2] / "registry"

SEARCH = "mslearn.microsoft_docs_search"
LIST = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def user_token(
    issuer: Issuer,
    *,
    azp: str = HOST_CLIENT_ID,
    roles: tuple[str, ...] = USER_ROLES,
    scp: str = USER_SCOPE,
) -> str:
    return issuer.token(azp=azp, roles=roles, scp=scp, user_oid=USER_OID)


def calls(gw: Harness) -> list[AuditEvent]:
    return [e for e in gw.audit.events if e.method == "tools/call"]


async def status_of(gw: Harness, token: str) -> int:
    async with gw.http(token) as http:
        r = await http.post("/mcp", json=LIST, headers=HEADERS)
        return r.status_code


def last_auth_failure(gw: Harness) -> str | None:
    ev = [e for e in gw.audit.events if e.policy_id == "gateway.authentication"]
    return ev[-1].error_code if ev else None


# --- Users through a host ------------------------------------------------------------------


@pytest.mark.req("IDN-005")
@pytest.mark.req("AUZ-002")
async def test_user_through_host_lists_and_calls(gw: Harness, issuer: Issuer) -> None:
    async with gw.client(user_token(issuer)) as c:
        names = {t.name for t in (await c.list_tools()).tools}
        assert SEARCH in names
        result = await c.call_tool(SEARCH, {"query": "q"})
    assert not result.is_error
    ev = calls(gw)[-1]
    assert ev.decision == "allow"
    assert ev.user_id == USER_OID
    assert ev.agent_id == HOST_CLIENT_ID and ev.agent_name is None
    principal = gw.pdp.requests[-1]["principal"]
    assert principal["type"] == "user"
    assert principal["id"] == f"user:{USER_OID}"
    assert principal["user"] == {"id": USER_OID}


@pytest.mark.req("AUZ-005")
async def test_user_without_server_role_sees_nothing(gw: Harness, issuer: Issuer) -> None:
    token = user_token(issuer, roles=("Mcp.Tools.Invoke",))
    async with gw.client(token) as c:
        assert (await c.list_tools()).tools == []
        with pytest.raises(MCPError) as exc:
            await c.call_tool(SEARCH, {"query": "q"})
    assert "mcpgw.user_access_required" in exc.value.message
    assert gw.upstream.calls == []


@pytest.mark.req("AUZ-005")
async def test_user_cannot_call_destructive_tool(gw: Harness, issuer: Issuer) -> None:
    async with gw.client(user_token(issuer)) as c:
        with pytest.raises(MCPError) as exc:
            await c.call_tool("mslearn.delete_everything", {})
    assert "mcpgw.destructive_tool" in exc.value.message


@pytest.mark.req("IDN-005")
@pytest.mark.parametrize(
    ("kwargs", "code"),
    [
        ({"scp": "User.Read"}, "missing_user_scope"),
        ({"azp": "client-unregistered-host"}, "unknown_client"),
        ({"azp": SAMPLE_CLIENT_ID}, "agent_not_delegated"),
    ],
)
async def test_delegated_tokens_rejected(
    gw: Harness, issuer: Issuer, kwargs: dict[str, str], code: str
) -> None:
    assert await status_of(gw, user_token(issuer, **kwargs)) == 401  # type: ignore[arg-type]
    assert last_auth_failure(gw) == code


@pytest.mark.req("IDN-001")
async def test_metadata_advertises_user_scope(gw: Harness) -> None:
    async with gw.http() as http:
        r = await http.get("/.well-known/oauth-protected-resource/mcp")
    doc = r.json()
    assert doc["resource"] == GATEWAY_URL
    assert doc["scopes_supported"] == ["api://mcpgw-test/Mcp.Access"]


@pytest.mark.req("IDN-003")
async def test_user_token_never_forwarded(gw: Harness, issuer: Issuer) -> None:
    token = user_token(issuer)
    async with gw.client(token) as c:
        await c.call_tool(SEARCH, {"query": "q"})
    assert gw.upstream.seen_headers
    for headers in gw.upstream.seen_headers:
        assert "authorization" not in headers
        assert all(token not in v for v in headers.values())


@pytest.mark.req("LIFE-003")
async def test_suspended_user_denied(issuer: Issuer) -> None:
    reg: Registry = make_registry()
    reg.suspensions = frozenset({("user", USER_OID)})
    async with running_gateway(issuer, registry=reg) as h:
        async with h.client(user_token(issuer)) as c:
            with pytest.raises(MCPError) as exc:
                await c.list_tools()
        assert "caller is suspended" in exc.value.message
        assert h.audit.events[-1].user_id == USER_OID


# --- Agents acting for users (intersection rule) ---------------------------------------


@pytest.mark.req("IDN-007")
@pytest.mark.req("AUD-001")
async def test_agent_for_user_carries_both_identities(gw: Harness, issuer: Issuer) -> None:
    async with gw.client(user_token(issuer, azp=DELEGATE_CLIENT_ID)) as c:
        result = await c.call_tool(SEARCH, {"query": "q"})
    assert not result.is_error
    ev = calls(gw)[-1]
    assert ev.agent_name == "agent-delegate-lab" and ev.agent_id == DELEGATE_CLIENT_ID
    assert ev.user_id == USER_OID
    principal = gw.pdp.requests[-1]["principal"]
    assert principal["type"] == "agent_for_user"
    assert principal["id"] == "agent-delegate-lab"
    assert principal["user"] == {"id": USER_OID}
    assert principal["roles"] == list(USER_ROLES)  # the user's roles, not the agent's


@pytest.mark.req("AUZ-005")
async def test_agent_for_user_limited_by_the_user(gw: Harness, issuer: Issuer) -> None:
    """The agent has a grant for mslearn; the user it acts for has no role that opens it."""
    token = user_token(issuer, azp=DELEGATE_CLIENT_ID, roles=("Mcp.Tools.Invoke",))
    async with gw.client(token) as c:
        assert (await c.list_tools()).tools == []
        with pytest.raises(MCPError) as exc:
            await c.call_tool(SEARCH, {"query": "q"})
    assert "mcpgw.user_access_required" in exc.value.message
    assert gw.upstream.calls == []


@pytest.mark.req("AUZ-005")
async def test_destructive_grant_does_not_carry_over_to_users(gw: Harness, issuer: Issuer) -> None:
    """The delegate agent may call the destructive tool as itself, not for a user."""
    async with gw.client(issuer.token(azp=DELEGATE_CLIENT_ID)) as c:
        result = await c.call_tool("mslearn.delete_everything", {})
    assert not result.is_error
    async with gw.client(user_token(issuer, azp=DELEGATE_CLIENT_ID)) as c:
        with pytest.raises(MCPError) as exc:
            await c.call_tool("mslearn.delete_everything", {})
    assert "mcpgw.destructive_tool" in exc.value.message


@pytest.mark.req("IDN-007")
async def test_agent_that_loses_delegation_is_refused(issuer: Issuer) -> None:
    """Re-resolved per request: a token verified while delegation was on stops working."""
    reg = make_registry()
    async with running_gateway(issuer, registry=reg) as h:
        token = user_token(issuer, azp=DELEGATE_CLIENT_ID)
        assert await status_of(h, token) != 401  # authenticated (400: no MCP session)
        agent = reg.agents_by_client_id[DELEGATE_CLIENT_ID]
        reg.agents_by_client_id[DELEGATE_CLIENT_ID] = agent.__class__(
            name=agent.name,
            client_id=agent.client_id,
            owner=agent.owner,
            grants=agent.grants,
            on_behalf_of=False,
        )
        assert await status_of(h, token) == 401


# --- Registry database (migration 0010) ----------------------------------------------------


@pytest.mark.req("IDN-007")
@pytest.mark.req("LIFE-003")
async def test_user_fields_round_trip_through_the_database(tmp_path: Path) -> None:
    root = REGISTRY
    env = {
        "MCPGW_AGENT_SAMPLE_LAB_CLIENT_ID": "a",
        "MCPGW_AGENT_NOACCESS_LAB_CLIENT_ID": "b",
        "MCPGW_AGENT_DELEGATE_LAB_CLIENT_ID": "c",
    }
    engine = make_engine(f"sqlite+aiosqlite:///{tmp_path / 'users.db'}")
    await upgrade(engine)
    sessions = sessionmaker(engine)
    try:
        async with transaction(sessions) as s:
            await apply_all(s, root, actor="test")
        async with transaction(sessions) as s:
            again = await apply_all(s, root, actor="test")
            assert again.changes == []  # idempotent with the new fields
            with pytest.raises(admin.AdminError):
                await admin.suspend(s, "user", "not-an-oid", reason="r", actor="test")
            await admin.suspend(s, "user", USER_OID, reason="r", actor="test")
        async with sessions() as s:
            reg = await load_registry_from_db(s, env)
        assert reg.agent_for("c") is not None and reg.agent_for("c").on_behalf_of  # type: ignore[union-attr]
        assert not reg.agent_for("a").on_behalf_of  # type: ignore[union-attr]
        assert reg.servers["mslearn"].user_roles == {"Mcp.Users.Lab"}
        assert reg.servers["minibank-mcp-l2"].user_roles == frozenset()
        assert reg.suspended("user", USER_OID)
        files = load_registry(root, env).to_policy_data()
        assert reg.to_policy_data()["agents"] == files["agents"]
        assert reg.to_policy_data()["servers"]["mslearn"]["user_roles"] == ["Mcp.Users.Lab"]
    finally:
        await engine.dispose()
