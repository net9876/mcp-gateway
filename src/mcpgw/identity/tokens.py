"""Entra ID access-token validation for agents (IDN-001, IDN-006, IDN-010, IDN-013).

Agents authenticate with the OAuth 2.0 client-credentials grant. The gateway accepts
only v2 tokens issued by the configured tenant for the gateway's own audience, then
resolves the calling application (``azp``, or ``appid`` on v1-shaped claims) to a
registered agent. Unknown agents are rejected like invalid tokens (401).

The raw token is kept only inside the SDK's ``AccessToken`` for the life of the request;
it is never logged, audited or forwarded to an upstream (IDN-003).
"""

from __future__ import annotations

import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, cast

import anyio
import jwt
from jwt import PyJWK
from mcp.server.auth.provider import AccessToken

from mcpgw.registry.static import Agent, Registry

log = logging.getLogger(__name__)

JwksFetcher = Callable[[], Awaitable[dict[str, Any]]]
"""Returns a JWKS document ({"keys": [...]})."""

ALLOWED_ALGORITHMS = ("RS256",)


class JwksCache:
    """Caches signing keys; refetches at most once per ``min_refetch_seconds`` on unknown kid."""

    def __init__(self, fetch: JwksFetcher, ttl_seconds: int = 3600, min_refetch_seconds: int = 60):
        self._fetch = fetch
        self._ttl = ttl_seconds
        self._min_refetch = min_refetch_seconds
        self._keys: dict[str, PyJWK] = {}
        self._fetched_at = 0.0
        self._lock = anyio.Lock()

    async def _refresh(self) -> None:
        doc = await self._fetch()
        keys: dict[str, PyJWK] = {}
        for jwk in doc.get("keys", []):
            kid = jwk.get("kid")
            if not kid or jwk.get("kty") != "RSA":
                continue
            try:
                keys[str(kid)] = PyJWK.from_dict(jwk)
            except jwt.PyJWTError:
                continue
        self._keys = keys
        self._fetched_at = time.monotonic()

    async def get(self, kid: str) -> PyJWK | None:
        async with self._lock:
            age = time.monotonic() - self._fetched_at
            if not self._keys or age > self._ttl:
                await self._refresh()
            elif kid not in self._keys and age > self._min_refetch:
                await self._refresh()  # key rotation
            return self._keys.get(kid)


@dataclass(frozen=True, slots=True)
class AuthFailure:
    """Why a token was rejected; safe to audit (contains no token material)."""

    code: str
    client_id: str | None = None


class EntraTokenVerifier:
    """Implements the MCP SDK ``TokenVerifier`` protocol."""

    def __init__(
        self,
        *,
        jwks: JwksCache,
        issuer: str,
        audiences: list[str],
        registry: Callable[[], Registry],
        resource_url: str,
        leeway_seconds: int = 60,
        on_failure: Callable[[AuthFailure], None] | None = None,
    ) -> None:
        if not audiences:
            raise ValueError("at least one accepted audience is required")
        self._jwks = jwks
        self._issuer = issuer
        self._audiences = audiences
        self._registry = registry
        self._resource_url = resource_url
        self._leeway = leeway_seconds
        self._on_failure = on_failure

    def _fail(self, code: str, client_id: str | None = None) -> None:
        if self._on_failure is not None:
            self._on_failure(AuthFailure(code=code, client_id=client_id))
        return None

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            return self._fail("malformed_token")
        if header.get("alg") not in ALLOWED_ALGORITHMS:
            return self._fail("unsupported_alg")
        kid = header.get("kid")
        if not isinstance(kid, str):
            return self._fail("missing_kid")
        try:
            key = await self._jwks.get(kid)
        except Exception:
            log.exception("JWKS fetch failed")
            return self._fail("jwks_unavailable")
        if key is None:
            return self._fail("unknown_signing_key")

        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key=key,
                algorithms=list(ALLOWED_ALGORITHMS),
                audience=self._audiences,
                issuer=self._issuer,
                leeway=self._leeway,
                options={"require": ["exp", "iat", "iss", "aud"]},
            )
        except jwt.ExpiredSignatureError:
            return self._fail("token_expired")
        except jwt.ImmatureSignatureError:
            return self._fail("token_not_yet_valid")
        except jwt.InvalidAudienceError:
            return self._fail("wrong_audience")
        except jwt.InvalidIssuerError:
            return self._fail("wrong_issuer")
        except jwt.PyJWTError:
            return self._fail("invalid_token")

        client_id = claims.get("azp") or claims.get("appid")
        if not isinstance(client_id, str) or not client_id:
            return self._fail("missing_client_id")
        agent = self._registry().agent_for(client_id)
        if agent is None:
            return self._fail("unknown_agent", client_id)

        roles_claim = claims.get("roles", [])
        roles: list[str] = []
        if isinstance(roles_claim, list):
            roles = [r for r in cast(list[object], roles_claim) if isinstance(r, str)]
        safe_claims = {k: claims[k] for k in ("iss", "tid", "oid", "azp", "appid") if k in claims}
        safe_claims["agent"] = agent.name
        exp = claims.get("exp")
        return AccessToken(
            token=token,
            client_id=client_id,
            scopes=roles,
            expires_at=int(exp) if isinstance(exp, int | float) else None,
            resource=self._resource_url,
            subject=claims.get("sub") if isinstance(claims.get("sub"), str) else None,
            claims=safe_claims,
        )


@dataclass(frozen=True, slots=True)
class Principal:
    agent: Agent
    client_id: str
    roles: tuple[str, ...]


def principal_from(token: AccessToken | None, registry: Registry) -> Principal | None:
    if token is None:
        return None
    agent = registry.agent_for(token.client_id)
    if agent is None:
        return None
    return Principal(agent=agent, client_id=token.client_id, roles=tuple(token.scopes))
