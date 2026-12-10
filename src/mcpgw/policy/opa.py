"""OPA REST client implementing the PolicyDecisionPoint port.

Policies live in ``policies/mcpgw``; the gateway queries ``data.mcpgw.authz.decision`` for
one request and ``data.mcpgw.authz.batch`` for list filtering, and pushes registry data
to ``data.mcpgw.registry``.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Any, cast

import httpx2

from mcpgw.policy.pdp import Decision, deny_unavailable

log = logging.getLogger(__name__)


REGISTRY_NOT_LOADED = "mcpgw.registry_not_loaded"


def _registry_missing(result: object) -> bool:
    first: object = result
    if isinstance(result, list):
        items = cast(list[object], result)
        first = items[0] if items else None
    if isinstance(first, dict):
        return cast(dict[str, object], first).get("policy_id") == REGISTRY_NOT_LOADED
    return False


class OpaPdp:
    def __init__(
        self, base_url: str, *, timeout: float = 2.0, client: httpx2.AsyncClient | None = None
    ):
        self._base = base_url.rstrip("/")
        self._client = client or httpx2.AsyncClient(timeout=timeout)
        self._registry_data: dict[str, Any] | None = None

    async def load_data(self, data: dict[str, Any]) -> None:
        self._registry_data = data
        await self._push()

    async def _push(self) -> None:
        if self._registry_data is None:
            return
        resp = await self._client.put(
            f"{self._base}/v1/data/mcpgw/registry", json=self._registry_data
        )
        resp.raise_for_status()

    async def _query(self, path: str, input_doc: dict[str, Any]) -> Any:
        resp = await self._client.post(f"{self._base}/v1/data/{path}", json={"input": input_doc})
        resp.raise_for_status()
        body: dict[str, Any] = cast(dict[str, Any], resp.json())
        return body.get("result")

    async def _query_with_reload(self, path: str, input_doc: dict[str, Any]) -> Any:
        result = await self._query(path, input_doc)
        if result is None or _registry_missing(result):
            # OPA restarted (sidecar) and lost pushed data: push again, retry once.
            await self._push()
            result = await self._query(path, input_doc)
        return result

    async def decide(self, request: dict[str, Any]) -> Decision:
        try:
            result = await self._query_with_reload("mcpgw/authz/decision", request)
        except Exception as exc:
            log.warning("OPA decision failed: %s", type(exc).__name__)
            return deny_unavailable("policy decision point unavailable")
        return Decision.from_doc(result)

    async def decide_batch(self, requests: Sequence[dict[str, Any]]) -> list[Decision]:
        if not requests:
            return []
        try:
            result = await self._query_with_reload(
                "mcpgw/authz/batch", {"requests": list(requests)}
            )
        except Exception as exc:
            log.warning("OPA batch decision failed: %s", type(exc).__name__)
            return [deny_unavailable("policy decision point unavailable") for _ in requests]
        if not isinstance(result, list) or len(cast(list[Any], result)) != len(requests):
            return [deny_unavailable("malformed batch result") for _ in requests]
        return [Decision.from_doc(d) for d in cast(list[Any], result)]

    async def aclose(self) -> None:
        await self._client.aclose()
