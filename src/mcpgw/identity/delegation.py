"""Signed delegation limits from the A2A gateway (ADR 0018, A2A Gateway ADR 0015).

An agent acting for a user reaches this gateway with an Entra token that says who the user
and the agent are. It cannot say what the calls before it were limited to: the user came
through a certain client, to a certain agent, for a limited set of tools. The A2A gateway
states that in a short-lived Ed25519-signed JWT the agent passes on in ``HEADER``.

The assertion grants nothing. It is accepted only next to a verified user token with the
same tenant, user and acting client, and it only narrows what registry and policy allow.

For an authorized task (ADR 0019) it is also a grant: it names the task and the one resource,
and for every tool the only arguments and values a call may have. Those are enforced here;
whether the grant is still valid is asked for each call (``grants.py``).
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, cast

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mcpgw.identity.tokens import Principal

HEADER = "a2a-gateway-delegation"
TOKEN_TYPE = "a2a-delegation+jwt"  # noqa: S105  (a JWT "typ", not a secret)
MAX_LIFETIME_SECONDS = 900
MAX_HEADER_LENGTH = 8192
MAX_TOOLS = 100
GRANT_CLAIMS = ("grant", "limits", "task", "resource", "holder", "root")
CLAIMS = ["iss", "aud", "exp", "iat", "jti", "tid", "sub", "actor", "origin", "chain", "tools"]


class DelegationError(Exception):
    """``code`` is safe to audit and never contains assertion material."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class TaskGrant:
    grant_id: str
    task: str
    resource: str  # "<type>/<id>"
    holder: str  # agent alias at the A2A gateway
    arguments: Mapping[str, Mapping[str, tuple[Any, ...]]]  # tool -> argument -> values
    assertion: str = field(repr=False)  # as received; goes back to its issuer only

    def problem(self, name: str, arguments: Mapping[str, Any]) -> str | None:
        """Why these arguments are outside the grant. Names an argument, never its value."""
        limits = self.arguments.get(name)
        if limits is None:
            return "the tool has no limits in this grant"
        for key in sorted(set(arguments) | set(limits)):
            if key not in limits:
                return f"argument '{key[:64]}' is not part of this grant"
            if key not in arguments:
                return f"argument '{key}' is missing"
            value = arguments[key]
            if not any(type(value) is type(v) and value == v for v in limits[key]):
                return f"argument '{key}' is outside this grant"
        return None


def _task_grant(claims: Mapping[str, Any], names: frozenset[str], value: str) -> TaskGrant | None:
    if not any(c in claims for c in GRANT_CLAIMS):
        return None
    try:
        resource, limits = claims["resource"], claims["limits"]
        arguments = {
            str(x["tool"]): {str(k): tuple(v) for k, v in x["arguments"].items()} for x in limits
        }
        ids = [claims[c] for c in ("grant", "task", "holder", "root")]
        ids += [resource["type"], resource["id"]]
        ok = (
            all(isinstance(i, str) and i for i in ids)
            and claims["grant"] == claims["jti"]
            and claims["root"] == claims["chain"]
            and len(arguments) == len(limits)
            and frozenset(arguments) == names
        )
    except (KeyError, TypeError, AttributeError):
        ok = False
    if not ok:  # half a grant is no grant
        raise DelegationError("delegation_invalid")
    return TaskGrant(
        grant_id=claims["grant"],
        task=claims["task"],
        resource=f"{claims['resource']['type']}/{claims['resource']['id']}",
        holder=claims["holder"],
        arguments=arguments,  # pyright: ignore[reportPossiblyUnboundVariable]
        assertion=value,
    )


@dataclass(frozen=True, slots=True)
class Delegation:
    origin: str  # client the user signed in through
    chain: str  # delegation chain ID at the A2A gateway, for correlated audit
    tools: frozenset[str]  # "<alias>.<tool>"
    expires_at: float
    grant: TaskGrant | None = None  # ADR 0019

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
        allowed = frozenset(str(n) for n in names)
        return Delegation(
            origin=str(origin)[:128],
            chain=str(chain)[:128],
            tools=allowed,
            expires_at=float(claims["exp"]),
            grant=_task_grant(claims, allowed, value),
        )
