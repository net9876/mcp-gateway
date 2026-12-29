"""Asks the A2A gateway whether a task grant still covers this call (ADR 0019).

The signed assertion says what a task may do at most. Whether it is still allowed (not revoked,
the policy unchanged, the shared budget not used up) only the A2A gateway knows, which keeps
the grant tree. It is asked before every tool call and every listing; the answer is never
cached, and no answer means no call.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, Protocol, cast

import anyio
import httpx2

REFUSALS = frozenset(
    {
        "grant_invalid",
        "grant_revoked",
        "grant_expired",
        "grant_suspended",
        "policy_changed",
        "tool_not_granted",
        "call_reused",
        "retries_exhausted",
        "budget_exhausted",
    }
)
TIMEOUT_SECONDS = 20.0


class GrantRefused(Exception):
    """``code`` is one of :data:`REFUSALS`: safe to audit and to return."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class GrantUnavailable(Exception):
    """No usable answer. The call is refused."""


class GrantAuthority(Protocol):
    async def check(self, assertion: str, call: dict[str, str] | None = None) -> None:
        """``call`` is ``{tool, arguments_sha256, call_id}`` and is counted; None only asks
        whether the grant is valid now."""
        ...

    async def aclose(self) -> None: ...


class HttpGrantAuthority:
    """``token`` is this gateway's own app-only token for the A2A gateway."""

    def __init__(
        self,
        url: str,
        token: Callable[[], Awaitable[str]],
        *,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        self._url = url
        self._token = token
        self._http = httpx2.AsyncClient(
            transport=transport, timeout=TIMEOUT_SECONDS, follow_redirects=False, trust_env=False
        )

    async def check(self, assertion: str, call: dict[str, str] | None = None) -> None:
        try:
            token = await self._token()
            response = await self._http.post(
                self._url,
                json={"grant": assertion, **(call or {})},
                headers={"Authorization": f"Bearer {token}"},
            )
            body: Any = response.json()
        except Exception as exc:  # identity, network or a broken answer: all the same here
            raise GrantUnavailable(type(exc).__name__) from None
        doc = cast(dict[str, Any], body) if isinstance(body, dict) else {}
        if response.status_code == 200 and doc.get("grant"):
            return
        code = doc.get("error")
        if response.status_code in (403, 409, 429) and code in REFUSALS:
            raise GrantRefused(str(code))
        raise GrantUnavailable(f"HTTP {response.status_code}")

    async def aclose(self) -> None:
        await self._http.aclose()


def managed_identity_token(scope: str, client_id: str | None) -> Callable[[], Awaitable[str]]:
    credential: Any = None

    async def token() -> str:
        nonlocal credential
        if credential is None:
            from azure.identity import ManagedIdentityCredential

            credential = ManagedIdentityCredential(client_id=client_id)
        return str((await anyio.to_thread.run_sync(credential.get_token, scope)).token)

    return token
