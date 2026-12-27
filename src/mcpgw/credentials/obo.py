"""Credential mode ``obo``: the upstream gets a token for the signed-in user (ADR 0018).

The gateway exchanges the caller's delegated token at Entra (on-behalf-of flow) for a new
token whose audience is the upstream and whose actor (``azp``) is the gateway. The caller's
own token goes to Entra only, as the assertion; it is never sent to an upstream (IDN-003).

Never downgraded: without a user, or when Entra refuses, the call fails. There is no
fallback to a token of the gateway itself.

Exchanged tokens are cached per (tenant, user, acting client, scope) for at most an hour
and never beyond the caller's own token (IDN-011).
"""

from __future__ import annotations

import contextlib
import time
from collections.abc import Awaitable, Callable, Iterator, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Protocol

import anyio
import httpx2

MAX_CACHE_SECONDS = 3600.0
EXPIRY_MARGIN_SECONDS = 60.0
MAX_CACHED = 10_000
EXCHANGE_AUDIENCE = "api://AzureADTokenExchange/.default"  # managed identity as credential
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer"


class ExchangeError(Exception):
    """No token for this user and upstream. ``code`` is safe to audit; never a token."""

    def __init__(self, code: str) -> None:
        super().__init__(f"on-behalf-of exchange failed: {code}")
        self.code = code


@dataclass(frozen=True, slots=True)
class Subject:
    """The verified caller of this request. ``assertion`` is their token for the gateway."""

    tenant_id: str
    user_id: str
    actor: str
    expires_at: float
    assertion: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class Exchanged:
    token: str = field(repr=False)
    expires_at: float


class TokenExchanger(Protocol):
    async def exchange(self, assertion: str, scope: str) -> Exchanged: ...


class EntraOnBehalfOf:
    """Entra v2.0 token endpoint. ``client_assertion`` returns the gateway's own proof: a
    managed identity token trusted by the app registration (no stored secret, SEC-002)."""

    def __init__(
        self,
        *,
        token_url: str,
        client_id: str,
        client_assertion: Callable[[], Awaitable[str]],
        audiences: Mapping[str, str] | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._url = token_url
        self._client_id = client_id
        self._client_assertion = client_assertion
        self._audiences = dict(audiences or {})
        self._clock = clock
        self._http = httpx2.AsyncClient(
            transport=transport, timeout=10.0, follow_redirects=False, trust_env=False
        )

    def _registered(self, scope: str) -> str:
        """Manifests name an API; its application ID URI in this tenant is configuration."""
        api, _, name = scope.rpartition("/")
        return f"{self._audiences.get(api, api)}/{name}"

    async def exchange(self, assertion: str, scope: str) -> Exchanged:
        try:
            proof = await self._client_assertion()
        except Exception:
            raise ExchangeError("gateway_credential_unavailable") from None
        try:
            response = await self._http.post(
                self._url,
                data={
                    "grant_type": GRANT_TYPE,
                    "client_id": self._client_id,
                    "client_assertion_type": ASSERTION_TYPE,
                    "client_assertion": proof,
                    "assertion": assertion,
                    "scope": self._registered(scope),
                    "requested_token_use": "on_behalf_of",
                },
            )
            body: Any = response.json()
        except (httpx2.HTTPError, ValueError):
            raise ExchangeError("identity_provider_unavailable") from None
        if not isinstance(body, dict):
            raise ExchangeError("identity_provider_unavailable")
        if response.status_code != 200:
            # Only the short OAuth code: ``error_description`` can name users and tenants.
            code = str(body.get("error", ""))  # pyright: ignore[reportUnknownMemberType, reportUnknownArgumentType]
            known = {"invalid_grant", "interaction_required", "invalid_client", "invalid_scope"}
            raise ExchangeError(code if code in known else "exchange_refused")
        token: Any = body.get("access_token")  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
        lifetime: Any = body.get("expires_in")  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
        if not isinstance(token, str) or not token or not isinstance(lifetime, int | float):
            raise ExchangeError("exchange_refused")
        return Exchanged(token=token, expires_at=self._clock() + float(lifetime))

    async def aclose(self) -> None:
        await self._http.aclose()


def managed_identity_assertion(client_id: str | None) -> Callable[[], Awaitable[str]]:
    credential: Any = None

    async def assertion() -> str:
        nonlocal credential
        if credential is None:
            from azure.identity import ManagedIdentityCredential

            credential = ManagedIdentityCredential(client_id=client_id)
        token = await anyio.to_thread.run_sync(credential.get_token, EXCHANGE_AUDIENCE)
        return str(token.token)

    return assertion


Key = tuple[str, str, str, str]


class DelegatedTokens:
    """Exchanged tokens by subject, actor and scope; one user never gets another's."""

    def __init__(
        self, exchanger: TokenExchanger, *, clock: Callable[[], float] = time.time
    ) -> None:
        self._exchanger = exchanger
        self._clock = clock
        self._cache: dict[Key, tuple[float, str]] = {}

    @staticmethod
    def _key(subject: Subject, scope: str) -> Key:
        return (subject.tenant_id, subject.user_id, subject.actor, scope)

    async def get(self, subject: Subject, scope: str) -> str:
        now = self._clock()
        if subject.expires_at <= now:
            raise ExchangeError("token_expired")
        key = self._key(subject, scope)
        cached = self._cache.get(key)
        if cached is not None and now < cached[0]:
            return cached[1]
        fresh = await self._exchanger.exchange(subject.assertion, scope)
        until = min(
            fresh.expires_at - EXPIRY_MARGIN_SECONDS, subject.expires_at, now + MAX_CACHE_SECONDS
        )
        if len(self._cache) >= MAX_CACHED:
            self._cache = {k: v for k, v in self._cache.items() if v[0] > now}
            if len(self._cache) >= MAX_CACHED:
                self._cache.clear()
        self._cache[key] = (until, fresh.token)
        return fresh.token

    def drop(self, subject: Subject, scope: str) -> None:
        self._cache.pop(self._key(subject, scope), None)

    async def aclose(self) -> None:
        close = getattr(self._exchanger, "aclose", None)
        if close is not None:
            await close()


@dataclass(frozen=True, slots=True)
class CallCredential:
    """The user's token for the one upstream call running in this context."""

    token: str = field(repr=False)
    rejected: Callable[[], None] = lambda: None


_CALL: ContextVar[CallCredential | None] = ContextVar("mcpgw_call_credential", default=None)


def call_credential() -> CallCredential | None:
    return _CALL.get()


@contextlib.contextmanager
def use_credential(credential: CallCredential | None) -> Iterator[None]:
    reset = _CALL.set(credential)
    try:
        yield
    finally:
        _CALL.reset(reset)
