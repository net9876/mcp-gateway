"""Authentication at the HTTP edge (IDN-001, IDN-010, IDN-013)."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.conftest import GATEWAY_URL, Harness, Issuer

pytestmark = pytest.mark.anyio

LIST = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


async def post(gw: Harness, token: str | None, headers: dict[str, str] | None = None) -> int:
    async with gw.http(token) as http:
        r = await http.post("/mcp", json=LIST, headers={**HEADERS, **(headers or {})})
        return r.status_code


def last_auth_event(gw: Harness) -> str | None:
    ev = [e for e in gw.audit.events if e.policy_id == "gateway.authentication"]
    return ev[-1].error_code if ev else None


@pytest.mark.req("IDN-001")
async def test_missing_token_401_with_resource_metadata(gw: Harness) -> None:
    async with gw.http() as http:
        r = await http.post("/mcp", json=LIST, headers=HEADERS)
    assert r.status_code == 401
    www = r.headers.get("www-authenticate", "")
    assert www.startswith("Bearer") and "resource_metadata=" in www
    assert last_auth_event(gw) == "missing_token"


@pytest.mark.req("IDN-001")
async def test_protected_resource_metadata_document(gw: Harness) -> None:
    async with gw.http() as http:
        r = await http.get("/.well-known/oauth-protected-resource/mcp")
    assert r.status_code == 200
    doc = r.json()
    assert doc["resource"] == GATEWAY_URL
    assert doc["authorization_servers"] and doc["authorization_servers"][0].endswith("/v2.0")


@pytest.mark.req("IDN-010")
@pytest.mark.parametrize(
    ("kwargs", "code"),
    [
        ({"aud": "api://someone-else"}, "wrong_audience"),
        ({"exp_in": -600}, "token_expired"),
        ({"nbf_in": 600}, "token_not_yet_valid"),
        ({"iss": "https://login.example.test/other-tenant/v2.0"}, "wrong_issuer"),
        ({"kid": "unknown-kid"}, "unknown_signing_key"),
    ],
)
async def test_invalid_tokens_rejected(
    gw: Harness, issuer: Issuer, kwargs: dict[str, object], code: str
) -> None:
    assert await post(gw, issuer.token(**kwargs)) == 401  # type: ignore[arg-type]
    assert last_auth_event(gw) == code


@pytest.mark.req("IDN-010")
async def test_forged_signature_rejected(gw: Harness, issuer: Issuer) -> None:
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert await post(gw, issuer.token(key=other)) == 401
    assert last_auth_event(gw) == "invalid_token"


async def test_garbage_token_rejected(gw: Harness) -> None:
    assert await post(gw, "not-a-jwt") == 401
    assert last_auth_event(gw) == "malformed_token"


@pytest.mark.req("IDN-013")
async def test_unknown_agent_rejected(gw: Harness, issuer: Issuer) -> None:
    assert await post(gw, issuer.token(azp="client-not-registered")) == 401
    assert last_auth_event(gw) == "unknown_agent"


@pytest.mark.req("PROTO-013")
async def test_foreign_origin_rejected(gw: Harness, issuer: Issuer) -> None:
    status = await post(gw, issuer.token(), headers={"Origin": "https://evil.example"})
    assert status == 403


async def test_wrong_host_rejected(gw: Harness, issuer: Issuer) -> None:
    async with gw.http(issuer.token()) as http:
        r = await http.post("/mcp", json=LIST, headers={**HEADERS, "Host": "attacker.example"})
    assert r.status_code == 421


async def test_healthz_is_public(gw: Harness) -> None:
    async with gw.http() as http:
        r = await http.get("/healthz")
    assert r.status_code == 200 and r.json() == {"status": "ok"}
