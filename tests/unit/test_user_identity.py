"""The signed-in user all the way to the payment record (ADR 0018).

The upstream here runs the payment server's own access rules (servers/minibank-payments/
access.py), and the exchange stands in for Entra: it accepts only a token made for the
gateway and issues one made for the payment API.
"""

from __future__ import annotations

import base64
import importlib.util
import sys
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import anyio
import anyio.lowlevel
import httpx2
import jwt
import mcp_types as types
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.shared.exceptions import MCPError

from mcpgw.credentials.obo import (
    DelegatedTokens,
    EntraOnBehalfOf,
    Exchanged,
    ExchangeError,
    Subject,
)
from mcpgw.identity.delegation import HEADER, TOKEN_TYPE
from mcpgw.registry.manifest import ManifestError, validate_server
from mcpgw.registry.static import Agent, Grant, Registry, UpstreamServer, load_registry
from tests.conftest import (
    AUDIENCE,
    GATEWAY_URL,
    HOST_CLIENT_ID,
    ISSUER,
    TENANT,
    USER_SCOPE,
    Harness,
    Issuer,
    Upstream,
    running_gateway,
)

pytestmark = pytest.mark.anyio

ROOT = Path(__file__).resolve().parents[2]
ALICE = "11111111-0000-0000-0000-00000000a11c"  # gitleaks:allow - synthetic user
BOB = "22222222-0000-0000-0000-000000000b0b"  # gitleaks:allow - synthetic user
AGENT = "client-payment-hold-user"
MACHINE = "client-payment-hold"
GATEWAY_APP = "client-mcp-gateway"
PAYMENTS = "api://payments-test"
SCOPE = f"{PAYMENTS}/Payments.Read"
ROLES = ("Mcp.Tools.Invoke", "Mcp.Payments.Lab")
A2A = "https://a2a-gateway.test"
TOOL = "minibank-payments.get_payment"
PAYMENT = {"payment_id": "PAY-1042"}
SECRET_REASON = "BEN_VERIFICATION"

SIGNER = Ed25519PrivateKey.generate()


def public_key(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def load_access() -> Any:
    path = ROOT / "servers" / "minibank-payments" / "access.py"
    spec = importlib.util.spec_from_file_location("minibank_payments_access", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


access = load_access()


def delegation(
    user: str = ALICE,
    *,
    tools: tuple[str, ...] = (TOOL,),
    signed_by: Ed25519PrivateKey = SIGNER,
    kid: str = "a2a-1",
    typ: str = TOKEN_TYPE,
    lifetime: int = 300,
    age: int = 0,
    **claims: Any,
) -> str:
    now = int(time.time()) - age
    body = {
        "iss": A2A,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + lifetime,
        "jti": "j1",
        "tid": TENANT,
        "sub": user,
        "actor": AGENT,
        "origin": "chat-app",
        "chain": "chain-1",
        "tools": list(tools),
    } | claims
    return jwt.encode(body, signed_by, algorithm="EdDSA", headers={"kid": kid, "typ": typ})


class FakeEntra:
    """What Entra does in the on-behalf-of flow, for the claims that matter here."""

    def __init__(self, issuer: Issuer) -> None:
        self.issuer = issuer
        self.exchanged: list[tuple[str, str]] = []
        self.fail: str | None = None

    async def exchange(self, assertion: str, scope: str) -> Exchanged:
        if self.fail:
            raise ExchangeError(self.fail)
        claims = jwt.decode(
            assertion, self.issuer.key.public_key(), algorithms=["RS256"], audience=AUDIENCE
        )
        assert "scp" in claims, "an app-only token cannot be exchanged"
        await anyio.lowlevel.checkpoint()  # let concurrent calls interleave
        self.exchanged.append((claims["oid"], scope))
        aud, _, name = scope.rpartition("/")
        token = self.issuer.token(azp=GATEWAY_APP, aud=aud, scp=name, user_oid=claims["oid"])
        return Exchanged(token, time.time() + 3600)


def payments_upstream(issuer: Issuer, seen: list[dict[str, str]]) -> Upstream:
    settings = access.Settings(
        issuer=ISSUER,
        audience=PAYMENTS,
        actors=frozenset({GATEWAY_APP}),
        readers={"PAY-1042": frozenset({f"{TENANT}/{ALICE}"})},
    )
    tool = types.Tool(name="get_payment", description="A payment", input_schema={"type": "object"})

    def record(ctx: ServerRequestContext[Any]) -> None:
        request: Any = ctx.request
        seen.append({k.lower(): v for k, v in request.headers.items()})

    async def list_tools(
        ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        record(ctx)
        return types.ListToolsResult(tools=[tool])

    async def call_tool(
        ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        record(ctx)
        payment = str((params.arguments or {}).get("payment_id"))
        await anyio.lowlevel.checkpoint()
        ok = access.may_read(settings, payment)
        text = f"{payment} held {SECRET_REASON}" if ok else "No such payment"
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=text)], is_error=not ok
        )

    server: Server[Any] = Server("payments", on_list_tools=list_tools, on_call_tool=call_tool)
    inner = server.streamable_http_app(streamable_http_path="/api/mcp", host="upstream.test")
    auth = access.Authenticator(settings, key_for=lambda _: issuer.key.public_key())
    app: Any = access.RequireValidToken(inner, auth)
    return Upstream(app=app, server=server, seen_headers=seen, calls=[], tools=[tool])


def registry() -> Registry:
    reg = Registry()
    reg.servers["minibank-payments"] = UpstreamServer(
        alias="minibank-payments",
        url="http://upstream.test/api/mcp",
        state="approved",
        tier="T2",
        hosting="internal",
        allowed_hosts=("upstream.test",),
        user_roles=frozenset({"Mcp.Payments.Lab"}),
        credential={"mode": "obo", "scope": SCOPE},
    )
    grants = (Grant("minibank-payments"),)
    reg.agents_by_client_id[AGENT] = Agent(
        "agent-payment-hold-user",
        AGENT,
        "owners",
        grants=grants,
        on_behalf_of=True,
        requires_delegation=True,
    )
    reg.agents_by_client_id[MACHINE] = Agent("agent-payment-hold", MACHINE, "o", grants=grants)
    return reg


class World:
    def __init__(self, gw: Harness, entra: FakeEntra, issuer: Issuer) -> None:
        self.gw, self.entra, self.issuer = gw, entra, issuer

    def token(self, user: str = ALICE, *, azp: str = AGENT, roles: tuple[str, ...] = ROLES) -> str:
        return self.issuer.token(azp=azp, roles=roles, scp=USER_SCOPE, user_oid=user)

    @asynccontextmanager
    async def client(
        self, token: str, *assertions: str, mode: str = "auto"
    ) -> AsyncIterator[Client]:
        async with self.gw.http(token) as http:
            http.headers = httpx2.Headers(
                [*http.headers.items(), *((HEADER, a) for a in assertions)]
            )
            transport = streamable_http_client(GATEWAY_URL, http_client=http)
            async with Client(transport, mode=mode, cache=None) as c:
                yield c

    async def read(self, user: str = ALICE, assertion: str | None = None, **kw: Any) -> str:
        limits = delegation(user) if assertion is None else assertion
        async with self.client(self.token(user, **kw), *([limits] if limits else [])) as c:
            result = await c.call_tool(TOOL, PAYMENT)
        return "".join(p.text for p in result.content if isinstance(p, types.TextContent))

    async def refused(self, user: str = ALICE, assertion: str | None = None, **kw: Any) -> str:
        """The reason; and proof that nothing reached the payment server with a token."""
        limits = delegation(user) if assertion is None else assertion
        async with self.client(self.token(user, **kw), *([limits] if limits else [])) as c:
            with pytest.raises(MCPError) as exc:
                await c.call_tool(TOOL, PAYMENT)
        assert SECRET_REASON not in str(exc.value)
        assert not [h for h in self.gw.upstream.seen_headers if "authorization" in h]
        data: Any = exc.value.error.data
        return f"{data.get('policy_id')}:{data['reason']}"


@asynccontextmanager
async def world(issuer: Issuer, **overrides: Any) -> AsyncIterator[World]:
    entra = FakeEntra(issuer)
    settings: dict[str, Any] = {
        "delegation_issuer": A2A,
        "delegation_audience": AUDIENCE,
        "delegation_keys": {"a2a-1": public_key(SIGNER)},
    } | overrides
    async with running_gateway(
        issuer,
        registry=registry(),
        upstream=payments_upstream(issuer, []),
        token_exchanger=entra,
        **settings,
    ) as gw:
        yield World(gw, entra, issuer)


@pytest.fixture
async def w(issuer: Issuer) -> AsyncIterator[World]:
    async with world(issuer) as made:
        yield made


# --- The record decides on the user -----------------------------------------------------


@pytest.mark.req("IDN-003", "IDN-007", "IDN-011", "AUZ-005")
async def test_same_agent_and_tool_but_only_one_user_reads_the_payment(w: World) -> None:
    assert SECRET_REASON in await w.read(ALICE)
    denied = await w.read(BOB, delegation(BOB))
    assert denied == "No such payment"

    calls = [e for e in w.gw.audit.events if e.method == "tools/call"]
    assert [(e.user_id, e.decision) for e in calls] == [(ALICE, "allow"), (BOB, "allow")]
    assert calls[0].detail["tenant"] == TENANT
    assert (calls[0].detail["origin"], calls[0].detail["chain"]) == ("chat-app", "chain-1")


@pytest.mark.req("IDN-003", "AUD-001")
async def test_upstream_gets_its_own_token_and_audit_gets_none(w: World) -> None:
    token, limits = w.token(), delegation()
    async with w.client(token, limits) as c:
        await c.list_tools()
        await c.call_tool(TOOL, PAYMENT)
    sent = [
        h["authorization"].split()[1] for h in w.gw.upstream.seen_headers if "authorization" in h
    ]
    assert sent and token not in sent
    claims = jwt.decode(sent[0], options={"verify_signature": False})
    assert (claims["aud"], claims["azp"], claims["oid"]) == (PAYMENTS, GATEWAY_APP, ALICE)
    assert all(HEADER not in h for h in w.gw.upstream.seen_headers)
    audit = " ".join(repr(e) for e in w.gw.audit.events)
    for secret in (token, limits, sent[0], SECRET_REASON):
        assert secret not in audit


@pytest.mark.req("IDN-011")
async def test_concurrent_users_never_share_a_token_or_result(w: World) -> None:
    results: list[tuple[str, str]] = []

    async def one(user: str) -> None:
        results.append((user, await w.read(user, delegation(user))))

    async with anyio.create_task_group() as tg:
        for _ in range(10):
            tg.start_soon(one, ALICE)
            tg.start_soon(one, BOB)
    assert len(results) == 20
    assert all((SECRET_REASON in text) == (user == ALICE) for user, text in results)


async def test_session_of_one_user_is_not_another_users(w: World) -> None:
    init = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "t", "version": "1"},
        },
    }
    headers = {
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-06-18",
    }
    async with w.gw.http(w.token(ALICE)) as alice, w.gw.http(w.token(BOB)) as bob:
        opened = await alice.post("/mcp", json=init, headers=headers)
        headers["Mcp-Session-Id"] = opened.headers["mcp-session-id"]
        ping = {"jsonrpc": "2.0", "id": 2, "method": "ping"}
        assert (await bob.post("/mcp", json=ping, headers=headers)).status_code == 404
        assert (await alice.post("/mcp", json=ping, headers=headers)).status_code == 200


# --- Intersection: every party must allow ------------------------------------------------


async def test_user_without_access_sees_and_calls_nothing(w: World) -> None:
    roles = ("Mcp.Tools.Invoke", "Mcp.Users.Lab")
    async with w.client(w.token(BOB, roles=roles), delegation(BOB)) as c:
        assert (await c.list_tools()).tools == []
    reason = await w.refused(BOB, delegation(BOB), roles=roles)
    assert reason.startswith("mcpgw.user_access_required")


async def test_allowed_user_through_an_unknown_app_is_refused(w: World) -> None:
    async with w.gw.http(w.token(azp="some-other-app")) as http:
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        assert (await http.post("/mcp", json=body)).status_code == 401


async def test_narrowed_delegation_hides_and_blocks_the_tool(w: World) -> None:
    narrowed = delegation(tools=("minibank-policy-mcp.get_hold_policy",))
    async with w.client(w.token(), narrowed) as c:
        assert (await c.list_tools()).tools == []
    assert (await w.refused(assertion=narrowed)).startswith("mcpgw.delegation_limit")
    assert w.entra.exchanged == []


@pytest.mark.parametrize(
    ("assertion", "reason"),
    [
        (lambda: "", "delegation_missing"),
        (lambda: "not-a-jwt", "delegation_invalid"),
        (lambda: delegation(age=600), "delegation_expired"),
        (lambda: delegation(lifetime=3600), "delegation_invalid"),
        (lambda: delegation(signed_by=Ed25519PrivateKey.generate()), "delegation_invalid"),
        (lambda: delegation(kid="other"), "delegation_untrusted"),
        (lambda: delegation(typ="JWT"), "delegation_untrusted"),
        (lambda: delegation(aud="api://elsewhere"), "delegation_invalid"),
        (lambda: delegation(iss="https://evil.test"), "delegation_invalid"),
        (lambda: delegation(BOB), "delegation_not_bound"),
        (lambda: delegation(tid="other-tenant"), "delegation_not_bound"),
        (lambda: delegation(actor=HOST_CLIENT_ID), "delegation_not_bound"),
        (lambda: delegation(tools=(), chain=7), "delegation_invalid"),
    ],
)
async def test_bad_delegation_is_refused(w: World, assertion: Any, reason: str) -> None:
    value = assertion()
    async with w.client(w.token(), *([value] if value else [])) as c:
        with pytest.raises(MCPError, match=r"mcpgw\.delegation"):
            await c.list_tools()
    assert await w.refused(assertion=value) == f"mcpgw.delegation:{reason}"
    assert w.gw.upstream.seen_headers == []
    assert {e.error_code for e in w.gw.audit.events} == {reason}


async def test_two_assertions_are_refused(w: World) -> None:
    async with w.client(w.token(), delegation(), delegation(tools=("x.y",))) as c:
        with pytest.raises(MCPError) as exc:
            await c.list_tools()
    assert exc.value.error.data["reason"] == "delegation_invalid"


# --- Never downgraded to app-only --------------------------------------------------------


async def test_delegated_agent_cannot_come_without_a_user(w: World) -> None:
    app_only = w.issuer.token(azp=AGENT, roles=ROLES)
    async with w.client(app_only, delegation()) as c:
        with pytest.raises(MCPError) as exc:
            await c.call_tool(TOOL, PAYMENT)
    assert exc.value.error.data["reason"] == "delegation_user_missing"
    assert w.gw.upstream.seen_headers == []


async def test_machine_agent_cannot_use_a_user_only_server(w: World) -> None:
    app_only = w.issuer.token(azp=MACHINE, roles=ROLES)
    async with w.client(app_only) as c:
        assert (await c.list_tools()).tools == []
        with pytest.raises(MCPError) as exc:
            await c.call_tool(TOOL, PAYMENT)
    assert exc.value.error.data["policy_id"] == "mcpgw.user_required"


async def test_failed_exchange_ends_the_call(w: World) -> None:
    w.entra.fail = "interaction_required"
    assert (await w.refused()).endswith("interaction_required")
    event = w.gw.audit.events[-1]
    assert (event.decision, event.error_code) == ("error", "user_token_unavailable")


async def test_without_configuration_everything_is_refused(issuer: Issuer) -> None:
    none: dict[str, Any] = {
        "delegation_issuer": None,
        "delegation_audience": None,
        "delegation_keys": {},
    }
    async with world(issuer, **none) as w:
        assert (await w.refused()).endswith("delegation_untrusted")


# --- The exchange itself -----------------------------------------------------------------


def subject(user: str = ALICE, *, actor: str = AGENT, expires: float = 5000.0) -> Subject:
    return Subject(TENANT, user, actor, expires, assertion=f"assertion-{user}")


class Counting:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def exchange(self, assertion: str, scope: str) -> Exchanged:
        self.calls.append((assertion, scope))
        return Exchanged(f"token-{len(self.calls)}", 1000.0 + 9999)


@pytest.mark.req("IDN-011")
async def test_cache_is_per_user_actor_and_scope_and_bounded_in_time() -> None:
    now = 1000.0
    source = Counting()
    tokens = DelegatedTokens(source, clock=lambda: now)
    first = await tokens.get(subject(), SCOPE)
    assert await tokens.get(subject(), SCOPE) == first
    others = [
        await tokens.get(subject(BOB), SCOPE),
        await tokens.get(subject(actor="other"), SCOPE),
        await tokens.get(subject(), "api://x/Y"),
    ]
    assert len({first, *others}) == 4
    now = 1000.0 + 3601  # an hour at most
    assert await tokens.get(subject(expires=9000.0), SCOPE) != first
    with pytest.raises(ExchangeError, match="token_expired"):
        await tokens.get(subject(expires=now - 1), SCOPE)


async def test_entra_request_and_errors_carry_no_secrets() -> None:
    forms: list[dict[str, list[str]]] = []
    answers = [
        httpx2.Response(200, json={"access_token": "new", "expires_in": 600}),
        httpx2.Response(400, json={"error": "invalid_grant", "error_description": "AADSTS user x"}),
        httpx2.Response(502, text="oops"),
    ]

    def handle(request: httpx2.Request) -> httpx2.Response:
        forms.append(parse_qs(request.content.decode()))
        return answers.pop(0)

    async def proof() -> str:
        return "managed-identity-token"

    entra = EntraOnBehalfOf(
        token_url="https://login.example.test/t/oauth2/v2.0/token",
        client_id=GATEWAY_APP,
        client_assertion=proof,
        transport=httpx2.MockTransport(handle),
        clock=lambda: 100.0,
    )
    assert await entra.exchange("user-token", SCOPE) == Exchanged("new", 700.0)
    assert forms[0]["requested_token_use"] == ["on_behalf_of"]
    assert forms[0]["assertion"] == ["user-token"]
    assert forms[0]["client_assertion"] == ["managed-identity-token"]
    for code in ("invalid_grant", "identity_provider_unavailable"):
        with pytest.raises(ExchangeError) as exc:
            await entra.exchange("user-token", SCOPE)
        assert exc.value.code == code
        assert "user" not in str(exc.value) and "AADSTS" not in str(exc.value)
    await entra.aclose()
    assert "assertion-" not in repr(subject())


# --- Registry ------------------------------------------------------------------------------


def test_obo_needs_an_internal_server_with_user_roles() -> None:
    import yaml

    path = ROOT / "registry" / "servers" / "minibank-payments.yaml"
    namespace = "io.github.net9876.mcpgw/gateway"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    validate_server(doc, namespace=namespace, source="x")
    gov = doc["_meta"][namespace]
    del gov["user_roles"]
    gov["hosting"] = "third-party-remote"
    with pytest.raises(ManifestError) as exc:
        validate_server(doc, namespace=namespace, source="x")
    assert "never called app-only" in str(exc.value) and "internal servers only" in str(exc.value)
    gov["credential"] = {"mode": "obo"}
    with pytest.raises(ManifestError, match="scope"):
        validate_server(doc, namespace=namespace, source="x")


@pytest.mark.req("AUZ-001")
def test_payment_users_reach_every_server_their_agent_needs() -> None:
    registry = load_registry(Path("registry"), {"MCPGW_AGENT_PAYMENT_HOLD_USER_CLIENT_ID": "c"})
    agent = registry.agent_for("c")
    assert agent is not None
    for grant in agent.grants:
        assert "Mcp.Payments.Lab" in registry.servers[grant.server].user_roles, grant.server
