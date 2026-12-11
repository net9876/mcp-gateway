"""SecretStore port and adapters (IDN-003, SEC-002).

Upstream credentials are the gateway's own: read from a secret store by name, held in
memory for ``ttl`` seconds, added to upstream requests by ``UpstreamAuth``, and never
logged, audited or returned to agents. Error messages name the secret, never its value.

Adapters:
- ``KeyVaultSecretStore``: Azure Key Vault REST API with an Entra token from managed
  identity (``MCPGW_AZURE_CLIENT_ID`` for a user-assigned identity) or, on a developer
  machine, ``DefaultAzureCredential`` (Azure CLI sign-in).
- ``EnvSecretStore``: environment variables ``MCPGW_SECRET_<NAME>``; local dev and tests.
"""

from __future__ import annotations

import os
import re
import time
from collections.abc import Callable, Mapping
from typing import Any, Protocol

import anyio
import httpx2

SECRET_NAME = re.compile(r"^[0-9A-Za-z-]{1,127}$")  # Key Vault secret name rules
VAULT_SCOPE = "https://vault.azure.net/.default"


class SecretError(Exception):
    """A secret could not be read. The message never contains a secret value."""


class SecretNotFound(SecretError):
    pass


class SecretStore(Protocol):
    async def get(self, name: str) -> str: ...


def _check_name(name: str) -> None:
    if not SECRET_NAME.match(name):
        raise SecretError(f"invalid secret name {name!r}")


class EnvSecretStore:
    """``MCPGW_SECRET_GITHUB_PAT`` holds the secret named ``github-pat``."""

    def __init__(self, env: Mapping[str, str] | None = None, prefix: str = "MCPGW_SECRET_"):
        self._env = env if env is not None else os.environ
        self._prefix = prefix

    @staticmethod
    def variable(name: str, prefix: str = "MCPGW_SECRET_") -> str:
        return prefix + name.upper().replace("-", "_")

    async def get(self, name: str) -> str:
        _check_name(name)
        value = self._env.get(self.variable(name, self._prefix))
        if not value:
            raise SecretNotFound(f"secret {name!r} not set ({self.variable(name, self._prefix)})")
        return value


class KeyVaultSecretStore:
    def __init__(
        self,
        vault_url: str,
        *,
        client_id: str | None = None,
        credential: Any = None,
        transport: httpx2.AsyncBaseTransport | None = None,
        api_version: str = "7.5",
    ) -> None:
        self._url = vault_url.rstrip("/")
        self._client_id = client_id
        self._credential = credential
        self._api_version = api_version
        self._http = httpx2.AsyncClient(
            transport=transport, timeout=10.0, follow_redirects=False, trust_env=False
        )

    def _cred(self) -> Any:
        if self._credential is None:
            from azure.identity import DefaultAzureCredential, ManagedIdentityCredential

            self._credential = (
                ManagedIdentityCredential(client_id=self._client_id)
                if self._client_id
                else DefaultAzureCredential(exclude_interactive_browser_credential=True)
            )
        return self._credential

    async def _token(self) -> str:
        cred = self._cred()
        token = await anyio.to_thread.run_sync(cred.get_token, VAULT_SCOPE)
        return str(token.token)

    async def get(self, name: str) -> str:
        _check_name(name)
        try:
            token = await self._token()
        except Exception as exc:
            raise SecretError(f"no Entra token for Key Vault: {type(exc).__name__}") from None
        response = await self._http.get(
            f"{self._url}/secrets/{name}",
            params={"api-version": self._api_version},
            headers={"Authorization": f"Bearer {token}"},
        )
        if response.status_code == 404:
            raise SecretNotFound(f"secret {name!r} not found in Key Vault")
        if response.status_code != 200:
            raise SecretError(f"Key Vault returned {response.status_code} for secret {name!r}")
        value = response.json().get("value")
        if not isinstance(value, str) or not value:
            raise SecretError(f"secret {name!r} has no value")
        return value

    async def aclose(self) -> None:
        await self._http.aclose()


class SecretCache:
    """Holds secrets for ``ttl`` seconds; ``invalidate`` after the upstream rejects one."""

    def __init__(
        self, store: SecretStore, *, ttl: float = 300.0, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.store = store
        self._ttl = ttl
        self._clock = clock
        self._values: dict[str, tuple[float, str]] = {}
        self._locks: dict[str, anyio.Lock] = {}

    async def get(self, name: str) -> str:
        async with self._locks.setdefault(name, anyio.Lock()):
            cached = self._values.get(name)
            if cached and self._clock() - cached[0] < self._ttl:
                return cached[1]
            value = await self.store.get(name)
            self._values[name] = (self._clock(), value)
            return value

    def invalidate(self, name: str) -> None:
        self._values.pop(name, None)

    async def aclose(self) -> None:
        close = getattr(self.store, "aclose", None)
        if close is not None:
            await close()


def secret_store_from(
    *, key_vault_url: str | None, azure_client_id: str | None, ttl: float
) -> SecretCache:
    store: SecretStore = (
        KeyVaultSecretStore(key_vault_url, client_id=azure_client_id)
        if key_vault_url
        else EnvSecretStore()
    )
    return SecretCache(store, ttl=ttl)
