"""Signed delegation limits from the A2A gateway (ADR 0018, A2A Gateway ADR 0015).

An agent acting for a user reaches this gateway with an Entra token that says who the user
and the agent are. It cannot say what the calls before it were limited to: the user came
through a certain client, to a certain agent, for a limited set of tools. The A2A gateway
states that in a short-lived Ed25519-signed JWT the agent passes on in ``HEADER``.

The assertion grants nothing. It is accepted only next to a verified user token with the
same tenant, user and acting client, and it only narrows what registry and policy allow.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, cast

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mcpgw.identity.tokens import Principal

HEADER = "a2a-gateway-delegation"
TOKEN_TYPE = "a2a-delegation+jwt"  # noqa: S105  (a JWT "typ", not a secret)
MAX_LIFETIME_SECONDS = 900
MAX_HEADER_LENGTH = 8192
MAX_TOOLS = 100
CLAIMS = ["iss", "aud", "exp", "iat", "jti", "tid", "sub", "actor", "origin", "chain", "tools"]


class DelegationError(Exception):
    """``code`` is safe to audit and never contains assertion material."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class Delegation:
    origin: str  # client the user signed in through
    chain: str  # delegation chain ID at the A2A gateway, for correlated audit
    tools: frozenset[str]  # "<alias>.<tool>"
    expires_at: float

    def allows(self, server: str, tool: str) -> bool:
        return f"{server}.{tool}" in self.tools


class DelegationVerifier:
    """Trusts named Ed25519 public keys of one issuer for one audience."""

    def __init__(
        self, *, issuer: str, audience: str, keys: Mapping[str, str], leeway_seconds: int = 30
    ) -> None:
        self._issuer = issuer
        self._audience = audience
        self._leeway = leeway_seconds
        self._keys: dict[str, Ed25519PublicKey] = {}
        for kid, value in keys.items():
            raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
            self._keys[kid] = Ed25519PublicKey.from_public_bytes(raw)

    def verify(self, value: str, principal: Principal) -> Delegation:
        if len(value) > MAX_HEADER_LENGTH:
            raise DelegationError("delegation_invalid")
        try:
            header = jwt.get_unverified_header(value)
            key = self._keys.get(str(header.get("kid", "")))
            if header.get("alg") != "EdDSA" or header.get("typ") != TOKEN_TYPE or key is None:
                raise DelegationError("delegation_untrusted")
            claims: dict[str, Any] = jwt.decode(
                value,
                key=key,
                algorithms=["EdDSA"],
                audience=self._audience,
                issuer=self._issuer,
                leeway=self._leeway,
                options={"require": CLAIMS},
            )
        except jwt.ExpiredSignatureError:
            raise DelegationError("delegation_expired") from None
        except jwt.PyJWTError:
            raise DelegationError("delegation_invalid") from None

        if claims["exp"] - claims["iat"] > MAX_LIFETIME_SECONDS:
            raise DelegationError("delegation_invalid")
        bound = (claims["tid"], claims["sub"], claims["actor"])
        if (
            principal.kind != "agent_for_user"
            or not principal.tenant_id
            or bound != (principal.tenant_id, principal.user_id, principal.client_id)
        ):
            raise DelegationError("delegation_not_bound")
        tools: Any = claims["tools"]
        if not isinstance(tools, list) or len(cast(list[object], tools)) > MAX_TOOLS:
            raise DelegationError("delegation_invalid")
        names = cast(list[object], tools)
        origin, chain = claims["origin"], claims["chain"]
        if not all(isinstance(v, str) for v in (*names, origin, chain)):
            raise DelegationError("delegation_invalid")
        return Delegation(
            origin=str(origin)[:128],
            chain=str(chain)[:128],
            tools=frozenset(str(n) for n in names),
            expires_at=float(claims["exp"]),
        )
