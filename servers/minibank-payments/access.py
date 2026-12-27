"""Who may read which payment: the last check before a record leaves (ADR 0018).

The server decides itself. It does not trust its callers' network position, headers or
arguments: a payment is read only with an Entra token that is signed by the tenant, made
for this API, carries its scope, was issued to the MCP gateway and names a user the record
is shared with. A payment the user may not read looks exactly like one that does not exist.

No MCP import here, so the rules are testable without the server.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Awaitable, Callable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

import anyio
import jwt

log = logging.getLogger("minibank.payments")

READ_SCOPE = "Payments.Read"
Scope = dict[str, Any]
KeyFor = Callable[[str], Any]
"""The signing key for a token (blocking; called in a worker thread)."""


@dataclass(frozen=True)
class User:
    tenant_id: str
    user_id: str
    actor: str  # the application acting for the user

    @property
    def key(self) -> str:
        return f"{self.tenant_id}/{self.user_id}"


class Refused(Exception):
    """The token is not acceptable; ``args[0]`` is a code without token material."""


@dataclass(frozen=True)
class Settings:
    issuer: str
    audience: str
    actors: frozenset[str]  # client IDs that may act for users here: the MCP gateway
    readers: Mapping[str, frozenset[str]]  # payment ID -> "<tenant>/<user object ID>"
    jwks_url: str = ""

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> Settings:
        """Missing settings stop the server: it never starts open."""
        tenant = env["PAYMENTS_TENANT_ID"]
        authority = env.get("PAYMENTS_AUTHORITY", "https://login.microsoftonline.com")
        readers = {
            str(payment): frozenset(str(u) for u in users)
            for payment, users in json.loads(env["PAYMENTS_READERS"]).items()
        }
        actors = frozenset(a for a in env["PAYMENTS_ACTORS"].split(",") if a)
        if not tenant or not env["PAYMENTS_AUDIENCE"] or not actors:
            raise RuntimeError("PAYMENTS_TENANT_ID, _AUDIENCE and _ACTORS must not be empty")
        return cls(
            issuer=f"{authority}/{tenant}/v2.0",
            audience=env["PAYMENTS_AUDIENCE"],
            actors=actors,
            readers=readers,
            jwks_url=f"{authority}/{tenant}/discovery/v2.0/keys",
        )


class Authenticator:
    def __init__(self, settings: Settings, key_for: KeyFor | None = None) -> None:
        self._settings = settings
        if key_for is None:
            client = jwt.PyJWKClient(settings.jwks_url, cache_keys=True, timeout=10)
            key_for = lambda token: client.get_signing_key_from_jwt(token).key  # noqa: E731
        self._key_for = key_for

    async def user(self, token: str) -> User:
        s = self._settings
        try:
            key = await anyio.to_thread.run_sync(self._key_for, token)
            claims: dict[str, Any] = jwt.decode(
                token,
                key=key,
                algorithms=["RS256"],
                audience=s.audience,
                issuer=s.issuer,
                leeway=30,
                options={"require": ["exp", "iat", "iss", "aud", "tid", "oid", "azp"]},
            )
        except jwt.PyJWTError as exc:
            raise Refused(type(exc).__name__) from None
        # An app-only token has no scp: machine access is not offered here.
        if READ_SCOPE not in str(claims.get("scp", "")).split():
            raise Refused("MissingScope")
        if claims["azp"] not in s.actors:
            raise Refused("UnknownActor")
        return User(str(claims["tid"]), str(claims["oid"]), str(claims["azp"]))


_USER: ContextVar[User | None] = ContextVar("payments_user", default=None)


def may_read(settings: Settings, payment_id: str) -> bool:
    """Final decision, taken with the record at hand. No user, no record."""
    user = _USER.get()
    allowed = user is not None and user.key in settings.readers.get(payment_id, frozenset())
    log.info(
        json.dumps(
            {
                "event": "payment.read",
                "decision": "allow" if allowed else "deny",
                "user_id": user.user_id if user else None,
                "tenant": user.tenant_id if user else None,
                "actor": user.actor if user else None,
                "trace_id": _TRACE.get(),
            }
        )
    )
    return allowed


_TRACE: ContextVar[str | None] = ContextVar("payments_trace", default=None)


class RequireValidToken:
    """ASGI: a request with a token must carry a good one (401 otherwise). A request without
    one passes with no user, which is enough to list tool definitions and for nothing else.
    """

    def __init__(self, app: Any, authenticator: Authenticator) -> None:
        self._app = app
        self._authenticator = authenticator

    async def __call__(
        self, scope: Scope, receive: Any, send: Callable[[dict[str, Any]], Awaitable[None]]
    ) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        sent = [v for k, v in scope["headers"] if k == b"authorization"]
        parts = [v for k, v in scope["headers"] if k == b"traceparent"]
        fields = parts[0].decode("latin-1").split("-") if parts else []
        trace = _TRACE.set(fields[1] if len(fields) == 4 and fields[1].isalnum() else None)
        user: User | None = None
        try:
            if sent:
                scheme, _, token = sent[0].decode("latin-1").partition(" ")
                try:
                    if len(sent) > 1 or scheme.lower() != "bearer":
                        raise Refused("BadHeader")
                    user = await self._authenticator.user(token)
                except Refused as exc:
                    log.info(
                        json.dumps(
                            {
                                "event": "token.refused",
                                "reason": exc.args[0],
                                "trace_id": _TRACE.get(),
                            }
                        )
                    )
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 401,
                            "headers": [(b"www-authenticate", b'Bearer error="invalid_token"')],
                        }
                    )
                    await send({"type": "http.response.body", "body": b""})
                    return
            reset = _USER.set(user)
            try:
                await self._app(scope, receive, send)
            finally:
                _USER.reset(reset)
        finally:
            _TRACE.reset(trace)
