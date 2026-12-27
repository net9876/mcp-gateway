"""Adds the gateway's own credential to upstream requests (IDN-003: no token passthrough).

Modes (manifest ``credential.mode``):
- ``none``: no credential.
- ``bearer``: ``Authorization: Bearer <secret>``.
- ``api-key``: ``<header>: <secret>``.
- ``obo``: a token for the signed-in user, exchanged per call (``credentials.obo``, ADR
  0018). Listing tool definitions carries no user and therefore no credential.

The secret is read per request through the ``SecretCache``; when the upstream answers
401 the cached value is dropped and the request is retried once with a fresh read, so a
rotated secret is picked up without a restart.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator

import httpx2

from mcpgw.credentials.obo import call_credential
from mcpgw.credentials.store import SecretCache

UPSTREAM_AUTH_MARK = "mcpgw_upstream_auth"  # checked by dataplane.egress.AllowListTransport


class UpstreamAuth(httpx2.Auth):
    def __init__(self, secrets: SecretCache, secret: str, header: str, scheme: str | None):
        self._secrets = secrets
        self._secret = secret
        self._header = header
        self._scheme = scheme

    def _apply(self, request: httpx2.Request, value: str) -> None:
        request.headers[self._header] = f"{self._scheme} {value}" if self._scheme else value
        # Marks the header as the gateway's own; egress strips any other Authorization.
        request.extensions = {**request.extensions, UPSTREAM_AUTH_MARK: True}

    async def async_auth_flow(  # type: ignore[override]
        self, request: httpx2.Request
    ) -> AsyncGenerator[httpx2.Request, httpx2.Response]:
        value = await self._secrets.get(self._secret)
        self._apply(request, value)
        response = yield request
        if response.status_code == 401:
            self._secrets.invalidate(self._secret)
            fresh = await self._secrets.get(self._secret)
            if fresh != value:
                self._apply(request, fresh)
                yield request


class DelegatedAuth(httpx2.Auth):
    """Adds the current call's user token. The pool refuses a tools/call without one."""

    async def async_auth_flow(  # type: ignore[override]
        self, request: httpx2.Request
    ) -> AsyncGenerator[httpx2.Request, httpx2.Response]:
        credential = call_credential()
        if credential is None:
            yield request
            return
        request.headers["Authorization"] = f"Bearer {credential.token}"
        request.extensions = {**request.extensions, UPSTREAM_AUTH_MARK: True}
        response = yield request
        if response.status_code == 401:
            credential.rejected()  # not served from the cache again


def auth_for(credential: dict[str, str] | None, secrets: SecretCache | None) -> httpx2.Auth | None:
    mode = (credential or {}).get("mode", "none")
    if mode == "none":
        return None
    if mode == "obo":
        return DelegatedAuth()
    if secrets is None:
        raise RuntimeError("upstream needs a credential but the gateway has no secret store")
    assert credential is not None
    if mode == "bearer":
        return UpstreamAuth(
            secrets, credential["secret"], credential.get("header", "Authorization"), "Bearer"
        )
    if mode == "api-key":
        return UpstreamAuth(secrets, credential["secret"], credential["header"], None)
    raise RuntimeError(f"unsupported credential mode {mode!r}")
