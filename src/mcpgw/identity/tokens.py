"""Entra ID access-token validation (IDN-001, IDN-005, IDN-006, IDN-007, IDN-010, IDN-013).

Three kinds of caller, told apart by the token (ADR 0016):

* **agent**: client-credentials (app-only) token, no ``scp``. The calling application
  (``azp``, or ``appid`` on v1-shaped claims) must be a registered agent; ``roles`` are
  the agent's app roles.
* **user**: delegated token (``scp`` carries the gateway's user scope) issued to a
  pre-registered MCP host application (``user_client_ids``). The principal is the user
  (``oid``); ``roles`` are the user's app roles.
* **agent_for_user**: delegated token issued to a registered agent that may act for users
  (``on_behalf_of``), typically through the Entra on-behalf-of flow. Both identities are
  kept and policy checks both (intersection rule, AUZ-005).

Everything else is rejected like an invalid token (401). The raw token is kept only inside
the SDK's ``AccessToken`` for the life of the request; it is never logged, audited or
forwarded to an upstream (IDN-003).
"""

from __future__ import annotations

import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal, cast

import anyio
import jwt
from jwt import PyJWK
from mcp.server.auth.provider import AccessToken

from mcpgw.registry.static import Agent, Registry

PrincipalKind = Literal["agent", "user", "agent_for_user"]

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
        user_scope: str = "Mcp.Access",
        user_client_ids: list[str] | None = None,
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
        self._user_scope = user_scope
        self._user_clients = frozenset(user_client_ids or ())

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

        scp = claims.get("scp")
        kind: PrincipalKind
        user_id: str | None = None
        if scp is None:
            # App-only token: the caller is an agent acting as itself.
            if agent is None:
                return self._fail("unknown_agent", client_id)
            kind = "agent"
        else:
            # Delegated token: a user signed in, through a host or an agent (IDN-005/007).
            scopes = str(scp).split() if isinstance(scp, str) else []
            if self._user_scope not in scopes:
                return self._fail("missing_user_scope", client_id)
            oid = claims.get("oid")
            if not isinstance(oid, str) or not oid:
                return self._fail("missing_user", client_id)
            user_id = oid
            if agent is not None:
                if not agent.on_behalf_of:
                    return self._fail("agent_not_delegated", client_id)
                kind = "agent_for_user"
            elif client_id in self._user_clients:
                kind = "user"
            else:
                return self._fail("unknown_client", client_id)

        roles_claim = claims.get("roles", [])
        roles: list[str] = []
        if isinstance(roles_claim, list):
            roles = [r for r in cast(list[object], roles_claim) if isinstance(r, str)]
        safe_claims: dict[str, Any] = {
            k: claims[k] for k in ("iss", "tid", "oid", "azp", "appid") if k in claims
        }
        safe_claims["kind"] = kind
        if agent is not None:
            safe_claims["agent"] = agent.name
        if user_id is not None:
            safe_claims["user"] = user_id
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
    """Who is calling. ``roles`` are the token's app roles: the agent's for ``agent``, the
    user's for ``user`` and ``agent_for_user`` (Entra puts the user's roles in delegated
    tokens; the agent's own permissions come from its registry grants)."""

    agent: Agent | None
    client_id: str
    roles: tuple[str, ...]
    user_id: str | None = None
    tenant_id: str | None = None  # of the user; oid is unique only within a tenant

    @property
    def kind(self) -> PrincipalKind:
        if self.user_id is None:
            return "agent"
        return "user" if self.agent is None else "agent_for_user"

    @property
    def agent_name(self) -> str | None:
        return self.agent.name if self.agent is not None else None

    @property
    def subject(self) -> str:
        """Name used for quotas and in policy input: the agent, else ``user:<oid>``.

        An agent acting for users spends its own quota (one budget per agent)."""
        if self.agent is not None:
            return self.agent.name
        return f"user:{self.user_id}"


def principal_from(token: AccessToken | None, registry: Registry) -> Principal | None:
    """Re-resolve the verified token against the current registry (it may have changed
    since the token was verified, e.g. an agent removed or no longer delegated)."""
    if token is None:
        return None
    claims = token.claims or {}
    kind = claims.get("kind", "agent")
    agent = registry.agent_for(token.client_id)
    roles = tuple(token.scopes)
    if kind == "agent":
        if agent is None:
            return None
        return Principal(agent=agent, client_id=token.client_id, roles=roles)
    user = claims.get("user")
    if not isinstance(user, str) or not user:
        return None
    tid = claims.get("tid")
    tenant = tid if isinstance(tid, str) and tid else None
    if kind == "agent_for_user":
        if agent is None or not agent.on_behalf_of:
            return None
        return Principal(agent, token.client_id, roles, user_id=user, tenant_id=tenant)
    if kind == "user" and agent is None:
        return Principal(None, token.client_id, roles, user_id=user, tenant_id=tenant)
    return None
