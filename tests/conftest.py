"""Shared fixtures: local JWT issuer + fake JWKS, stub upstream MCP server, in-process gateway."""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import AsyncIterator, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, ClassVar

import anyio
import httpx2
import jwt
import mcp_types as types
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.shared.exceptions import MCPError
from starlette.applications import Starlette

from mcpgw.app import create_app
from mcpgw.audit.events import MemorySink
from mcpgw.config import Settings
from mcpgw.credentials.obo import TokenExchanger
from mcpgw.credentials.store import SecretCache
from mcpgw.dataplane.admission import AdmissionStore
from mcpgw.identity.grants import GrantAuthority
from mcpgw.policy.pdp import Decision
from mcpgw.registry.static import Agent, Grant, Registry, UpstreamServer
from mcpgw.sessions.store import StateStore

TENANT = "00000000-0000-0000-0000-00000000test"  # gitleaks:allow - synthetic, not a real tenant
ISSUER = f"https://login.example.test/{TENANT}/v2.0"
AUDIENCE = "api://mcpgw-test"
GATEWAY_URL = "http://gateway.test/mcp"
SAMPLE_CLIENT_ID = "client-sample"
NOACCESS_CLIENT_ID = "client-noaccess"
DELEGATE_CLIENT_ID = "client-delegate"  # agent allowed to act for users (IDN-007)
HOST_CLIENT_ID = "client-host"  # pre-registered MCP host users sign in through
USER_OID = "11111111-2222-3333-4444-555555555555"  # gitleaks:allow - synthetic user
USER_SCOPE = "Mcp.Access"
USER_ROLES = ("Mcp.Tools.Invoke", "Mcp.Users.Lab")
KID = "test-key-1"


@pytest.fixture(scope="session")
def anyio_backend() -> str:
    return "asyncio"


# --- Token issuer --------------------------------------------------------------------


@dataclass
class Issuer:
    key: rsa.RSAPrivateKey = field(
        default_factory=lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048)
    )
    kid: str = KID

    def jwks(self) -> dict[str, Any]:
        jwk = json.loads(RSAAlgorithm.to_jwk(self.key.public_key()))
        jwk.update({"kid": self.kid, "use": "sig", "alg": "RS256"})
        return {"keys": [jwk]}

    def token(
        self,
        *,
        azp: str = SAMPLE_CLIENT_ID,
        roles: Sequence[str] = ("Mcp.Tools.Invoke",),
        aud: str = AUDIENCE,
        iss: str = ISSUER,
        exp_in: int = 3600,
        nbf_in: int = 0,
        kid: str | None = None,
        key: rsa.RSAPrivateKey | None = None,
        scp: str | None = None,
        user_oid: str | None = None,
    ) -> str:
        """App-only token by default; with ``scp`` a delegated (user) token for ``user_oid``."""
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": iss,
            "aud": aud,
            "azp": azp,
            "tid": TENANT,
            "sub": f"sp-{azp}",
            "oid": f"sp-{azp}",
            "roles": list(roles),
            "iat": now,
            "nbf": now + nbf_in,
            "exp": now + exp_in,
            "ver": "2.0",
        }
        if scp is not None:
            claims["scp"] = scp
            claims["oid"] = user_oid or USER_OID
            claims["sub"] = f"pairwise-{claims['oid']}"
        return jwt.encode(
            claims, key or self.key, algorithm="RS256", headers={"kid": kid or self.kid}
        )


@pytest.fixture(scope="session")
def issuer() -> Issuer:
    return Issuer()


# --- Policy: Python mirror of policies/mcpgw/authz.rego for unit tests ----------------


class FakePdp:
    """Implements the same rules as the Rego baseline (verified separately by `opa test`)."""

    ROLES: ClassVar[dict[str, set[str]]] = {
        "tools/list": {"Mcp.Tools.Read", "Mcp.Tools.Invoke"},
        "tools/call": {"Mcp.Tools.Invoke"},
    }

    def __init__(self) -> None:
        self.data: dict[str, Any] | None = None
        self.requests: list[dict[str, Any]] = []

    async def load_data(self, data: dict[str, Any]) -> None:
        self.data = data

    def _decide(self, req: dict[str, Any]) -> Decision:
        self.requests.append(req)
        if self.data is None:
            return Decision(False, "mcpgw.registry_not_loaded", "registry data not loaded")
        p, r, action = req["principal"], req["resource"], req["action"]
        kind = p["type"]
        if kind not in ("agent", "user", "agent_for_user"):
            return Decision(False, "mcpgw.principal_type", "")
        if action not in self.ROLES:
            return Decision(False, "mcpgw.action_unknown", "")
        holder = "agent" if kind == "agent" else "user"
        if not set(p["roles"]) & self.ROLES[action]:
            return Decision(
                False, "mcpgw.role_required", f"{holder} lacks a role permitting {action}"
            )
        agent = self.data["agents"].get(p["id"], {})
        if kind == "agent_for_user" and not agent.get("on_behalf_of"):
            return Decision(False, "mcpgw.delegation_not_allowed", "")
        grant = agent.get("grants", {}).get(r["server"])
        if kind != "user" and grant is None:
            return Decision(
                False, "mcpgw.grant_required", f"agent has no grant for server {r['server']}"
            )
        if kind != "user" and "tools" in (grant or {}) and r["tool"] not in grant["tools"]:
            return Decision(
                False,
                "mcpgw.tool_not_granted",
                f"agent's grant for server {r['server']} does not include tool {r['tool']}",
            )
        srv = self.data["servers"].get(r["server"], {})
        if kind != "agent" and not set(p["roles"]) & set(srv.get("user_roles", [])):
            return Decision(
                False,
                "mcpgw.user_access_required",
                f"user has no role that opens server {r['server']}",
            )
        test_agents = srv.get("test_agents", [])
        if r["state"] != "approved" and not (
            kind == "agent" and r["state"] == "sandbox" and p["id"] in test_agents
        ):
            return Decision(False, "mcpgw.server_not_approved", f"server state is {r['state']}")
        if action == "tools/call" and r["destructive"]:
            if kind != "agent" or not (grant or {}).get("allow_destructive"):
                return Decision(False, "mcpgw.destructive_tool", "")
        return Decision(True, "mcpgw.grant_allows", "role and grant match")

    async def decide(self, request: dict[str, Any]) -> Decision:
        return self._decide(request)

    async def decide_batch(self, requests: Sequence[dict[str, Any]]) -> list[Decision]:
        return [self._decide(r) for r in requests]


# --- Stub upstream ----------------------------------------------------------------------


@dataclass
class Upstream:
    app: Starlette
    server: Server[Any]
    seen_headers: list[dict[str, str]]
    calls: list[tuple[str, dict[str, Any] | None]]
    tools: list[types.Tool]
    metas: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])


def make_upstream(tools: list[types.Tool] | None = None) -> Upstream:
    seen: list[dict[str, str]] = []
    calls: list[tuple[str, dict[str, Any] | None]] = []
    metas: list[dict[str, Any]] = []
    tools = tools or [
        types.Tool(
            name="microsoft_docs_search",
            description="Search docs",
            input_schema={"type": "object", "properties": {"query": {"type": "string"}}},
        ),
        types.Tool(
            name="delete_everything",
            description="Destructive test tool",
            input_schema={"type": "object"},
            annotations=types.ToolAnnotations(destructive_hint=True),
        ),
    ]

    def record(ctx: ServerRequestContext[Any]) -> None:
        req = ctx.request
        if req is not None and hasattr(req, "headers"):
            seen.append({k.lower(): v for k, v in req.headers.items()})  # type: ignore[union-attr]

    async def list_tools(
        ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        record(ctx)
        return types.ListToolsResult(tools=tools)

    async def call_tool(
        ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        record(ctx)
        calls.append((params.name, params.arguments))
        metas.append(dict(params.meta or {}))
        args = params.arguments or {}
        if params.name == "slow":  # not listed: for timeout tests
            await anyio.sleep(float(args.get("seconds", 1)))
        if params.name == "needs_elicitation":  # not listed: architecture D6
            raise MCPError(
                -32021,
                "Cannot request input 'form' (elicitation/create)",
                data={"requiredCapabilities": {"elicitation": {"form": {}}}},
            )
        if params.name == "big":  # not listed: for response size tests
            return types.CallToolResult(
                content=[types.TextContent(type="text", text="x" * int(args.get("size", 1)))]
            )
        if params.name == "record":  # not listed: for structured results (ADR 0020)
            if args.get("fail"):
                error = types.TextContent(type="text", text="no such record")
                return types.CallToolResult(content=[error], is_error=True)
            data = {"payment_id": "PAY-1042", "status": "held", "account": "SECRET-ACCOUNT"}
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=json.dumps(data))],
                structured_content=data,
            )
        query = args.get("query", "")
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=f"results for {query}")]
        )

    server: Server[Any] = Server("stub-upstream", on_list_tools=list_tools, on_call_tool=call_tool)
    app = server.streamable_http_app(streamable_http_path="/api/mcp", host="upstream.test")
    return Upstream(
        app=app, server=server, seen_headers=seen, calls=calls, tools=tools, metas=metas
    )


# --- Gateway ----------------------------------------------------------------------------


def make_registry(*, upstream_state: str = "approved") -> Registry:
    reg = Registry()
    reg.servers["mslearn"] = UpstreamServer(
        alias="mslearn",
        url="http://upstream.test/api/mcp",
        state=upstream_state,  # type: ignore[arg-type]
        tier="T3",
        hosting="third-party-remote",
        allowed_hosts=("upstream.test",),
        user_roles=frozenset({"Mcp.Users.Lab"}),
    )
    reg.agents_by_client_id[SAMPLE_CLIENT_ID] = Agent(
        name="agent-sample-lab",
        client_id=SAMPLE_CLIENT_ID,
        owner="owners",
        grants=(Grant("mslearn"),),
    )
    reg.agents_by_client_id[NOACCESS_CLIENT_ID] = Agent(
        name="agent-noaccess-lab", client_id=NOACCESS_CLIENT_ID, owner="owners"
    )
    reg.agents_by_client_id[DELEGATE_CLIENT_ID] = Agent(
        name="agent-delegate-lab",
        client_id=DELEGATE_CLIENT_ID,
        owner="owners",
        grants=(Grant("mslearn", allow_destructive=True),),
        on_behalf_of=True,
    )
    return reg


@dataclass
class Harness:
    app: Starlette
    audit: MemorySink
    pdp: FakePdp
    upstream: Upstream
    issuer: Issuer

    def http(self, token: str | None = None) -> httpx2.AsyncClient:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=self.app),
            base_url="http://gateway.test",
            headers=headers,
            timeout=30.0,
        )

    @asynccontextmanager
    async def client(
        self, token: str, url: str = GATEWAY_URL, *, mode: str = "auto"
    ) -> AsyncIterator[Client]:
        async with (
            self.http(token) as http,
            Client(streamable_http_client(url, http_client=http), mode=mode, cache=None) as c,
        ):
            yield c


@asynccontextmanager
async def running_gateway(
    issuer: Issuer,
    *,
    registry: Registry | None = None,
    upstream: Upstream | None = None,
    real_network: bool = False,
    secrets: SecretCache | None = None,
    state_store: StateStore | None = None,
    admission_store: AdmissionStore | None = None,
    pdp: FakePdp | None = None,
    token_exchanger: TokenExchanger | None = None,
    grant_authority: GrantAuthority | None = None,
    **settings_overrides: Any,
) -> AsyncIterator[Harness]:
    audit = MemorySink()
    pdp = pdp or FakePdp()
    upstream = upstream or make_upstream()

    async def fetch_jwks() -> dict[str, Any]:
        return issuer.jwks()

    settings = Settings(
        tenant_id=TENANT,
        issuer=ISSUER,
        audience=[AUDIENCE],
        resource_url=GATEWAY_URL,
        allowed_hosts=["gateway.test"],
        user_client_ids=[HOST_CLIENT_ID],
        tools_cache_seconds=0,
        drift_check_seconds=0,
        **settings_overrides,
    )
    app = create_app(
        settings,
        registry=registry or make_registry(),
        pdp=pdp,
        audit=audit,
        jwks_fetcher=fetch_jwks,
        secrets=secrets,
        state_store=state_store,
        admission_store=admission_store,
        token_exchanger=token_exchanger,
        grant_authority=grant_authority,
        upstream_transport=None
        if real_network
        else (lambda: httpx2.ASGITransport(app=upstream.app)),
    )
    async with AsyncExitStack() as stack:
        await stack.enter_async_context(upstream.server.session_manager.run())
        await stack.enter_async_context(app.router.lifespan_context(app))
        yield Harness(app=app, audit=audit, pdp=pdp, upstream=upstream, issuer=issuer)


@pytest.fixture
async def gw(issuer: Issuer) -> AsyncIterator[Harness]:
    async with running_gateway(issuer) as h:
        yield h


def new_id() -> str:
    return uuid.uuid4().hex
