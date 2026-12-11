"""M3b: SecretStore, Key Vault adapter and upstream credentials (IDN-003, SEC-002)."""

from __future__ import annotations

import dataclasses
import logging
from typing import Any

import httpx2
import pytest
from mcp.shared.exceptions import MCPError
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from mcpgw.credentials.store import (
    EnvSecretStore,
    KeyVaultSecretStore,
    SecretCache,
    SecretError,
    SecretNotFound,
)
from mcpgw.registry.manifest import ManifestError, validate_server
from mcpgw.registry.static import Registry
from tests.conftest import Issuer, make_registry, make_upstream, running_gateway
from tests.unit.test_registry import NS, manifest

pytestmark = pytest.mark.anyio
PAT = "github_pat_TEST_value_never_logged"  # gitleaks:allow - synthetic test value


class Clock:
    now = 0.0

    def __call__(self) -> float:
        return self.now


class FakeToken:
    token = "entra-token-for-vault"  # gitleaks:allow - synthetic


class FakeCredential:
    def __init__(self) -> None:
        self.scopes: list[str] = []

    def get_token(self, scope: str) -> FakeToken:
        self.scopes.append(scope)
        return FakeToken()


@pytest.mark.req("IDN-003")
async def test_env_store() -> None:
    store = EnvSecretStore({"MCPGW_SECRET_GITHUB_PAT": PAT})
    assert await store.get("github-pat") == PAT
    with pytest.raises(SecretNotFound, match="MCPGW_SECRET_OTHER"):
        await store.get("other")
    with pytest.raises(SecretError, match="invalid secret name"):
        await store.get("../etc/passwd")


@pytest.mark.req("IDN-003")
async def test_key_vault_store() -> None:
    seen: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        name = request.url.path.rsplit("/", 1)[-1]
        if name == "github-pat":
            return httpx2.Response(200, json={"value": PAT, "id": "x"})
        if name == "forbidden":
            return httpx2.Response(403, json={"error": {"message": "caller has no access"}})
        return httpx2.Response(404, json={"error": {"code": "SecretNotFound"}})

    cred = FakeCredential()
    store = KeyVaultSecretStore(
        "https://kv-test.vault.azure.net/", credential=cred, transport=httpx2.MockTransport(handler)
    )
    try:
        assert await store.get("github-pat") == PAT
        with pytest.raises(SecretNotFound):
            await store.get("missing")
        with pytest.raises(SecretError) as exc:
            await store.get("forbidden")
        assert "403" in str(exc.value) and "entra-token" not in str(exc.value)
    finally:
        await store.aclose()
    assert cred.scopes[0] == "https://vault.azure.net/.default"
    first = seen[0]
    assert str(first.url) == "https://kv-test.vault.azure.net/secrets/github-pat?api-version=7.5"
    assert first.headers["authorization"] == "Bearer entra-token-for-vault"


async def test_secret_cache_ttl_and_invalidate() -> None:
    env = {"MCPGW_SECRET_K": "v1"}
    clock = Clock()
    cache = SecretCache(EnvSecretStore(env), ttl=60, clock=clock)
    assert await cache.get("k") == "v1"
    env["MCPGW_SECRET_K"] = "v2"
    assert await cache.get("k") == "v1"  # cached
    clock.now = 61
    assert await cache.get("k") == "v2"
    env["MCPGW_SECRET_K"] = "v3"
    cache.invalidate("k")
    assert await cache.get("k") == "v3"


def requiring_bearer(app: ASGIApp, expected: dict[str, str]) -> ASGIApp:
    """Upstream that answers 401 unless it gets the current PAT."""

    async def asgi(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            got = dict(scope["headers"]).get(b"authorization", b"").decode()
            if got != f"Bearer {expected['value']}":
                await JSONResponse({"error": "bad credentials"}, 401)(scope, receive, send)
                return
        await app(scope, receive, send)

    return asgi


def credentialed_registry() -> Registry:
    reg = make_registry()
    reg.servers["mslearn"] = dataclasses.replace(
        reg.servers["mslearn"],
        credential={"mode": "bearer", "secret": "github-pat"},
        headers={"X-MCP-Readonly": "true", "X-MCP-Toolsets": "repos,issues"},
    )
    return reg


@pytest.mark.req("IDN-003")
@pytest.mark.req("SEC-002")
async def test_gateway_uses_its_own_credential_never_the_agents(
    issuer: Issuer, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    upstream = make_upstream()
    secrets = SecretCache(EnvSecretStore({"MCPGW_SECRET_GITHUB_PAT": PAT}))
    agent_token = issuer.token()
    async with running_gateway(
        issuer, registry=credentialed_registry(), upstream=upstream, secrets=secrets
    ) as gw:
        async with gw.client(agent_token) as c:
            await c.list_tools()
            await c.call_tool("mslearn.microsoft_docs_search", {"query": "q"})
        events = [e.to_json() for e in gw.audit.events]
    assert upstream.seen_headers
    for headers in upstream.seen_headers:
        assert headers["authorization"] == f"Bearer {PAT}"
        assert headers["x-mcp-readonly"] == "true"
        assert headers["x-mcp-toolsets"] == "repos,issues"
        assert agent_token not in str(headers)
    assert not any(PAT in e for e in events)
    assert PAT not in caplog.text


@pytest.mark.req("IDN-003")
async def test_rotated_secret_is_picked_up_after_401(issuer: Issuer) -> None:
    env = {"MCPGW_SECRET_GITHUB_PAT": "old-value"}
    expected = {"value": "old-value"}
    base = make_upstream()
    upstream = dataclasses.replace(base, app=requiring_bearer(base.app, expected))
    secrets = SecretCache(EnvSecretStore(env), ttl=3600)
    async with running_gateway(
        issuer, registry=credentialed_registry(), upstream=upstream, secrets=secrets
    ) as gw:
        async with gw.client(issuer.token()) as c:
            await c.call_tool("mslearn.microsoft_docs_search", {"query": "1"})
            env["MCPGW_SECRET_GITHUB_PAT"] = expected["value"] = "new-value"  # rotation
            result = await c.call_tool("mslearn.microsoft_docs_search", {"query": "2"})
            assert result.is_error is not True
    assert [q for _, q in upstream.calls] == [{"query": "1"}, {"query": "2"}]


@pytest.mark.req("IDN-003")
async def test_missing_secret_fails_closed(issuer: Issuer) -> None:
    secrets = SecretCache(EnvSecretStore({}))
    async with running_gateway(issuer, registry=credentialed_registry(), secrets=secrets) as gw:
        async with gw.client(issuer.token()) as c:
            with pytest.raises(MCPError) as exc:
                await c.call_tool("mslearn.microsoft_docs_search", {"query": "q"})
        assert exc.value.code == -32002
        assert gw.upstream.calls == []
        last = [e for e in gw.audit.events if e.method == "tools/call"][-1]
        assert last.error_code == "upstream_unavailable"


@pytest.mark.req("IDN-003")
def test_manifest_credential_rules() -> None:
    def problems(**gov: Any) -> list[str]:
        try:
            validate_server(manifest(**gov), namespace=NS, source="t")
        except ManifestError as exc:
            return exc.problems
        return []

    assert problems(credential={"mode": "bearer", "secret": "github-pat"}) == []
    assert problems(credential={"mode": "api-key", "secret": "k", "header": "X-Api-Key"}) == []
    assert problems(credential={"mode": "bearer"})
    assert problems(credential={"mode": "api-key", "secret": "k"})
    assert problems(credential={"mode": "none", "secret": "k"})
    assert problems(credential={"mode": "oauth"})
    assert problems(upstream_headers={"X-MCP-Readonly": "true"}) == []
    for reserved in ("Authorization", "cookie", "Mcp-Session-Id"):
        assert any("reserved" in p for p in problems(upstream_headers={reserved: "x"}))
    assert any(
        "reserved" in p
        for p in problems(
            credential={"mode": "api-key", "secret": "k", "header": "X-Api-Key"},
            upstream_headers={"x-api-key": "inline-secret"},
        )
    )
