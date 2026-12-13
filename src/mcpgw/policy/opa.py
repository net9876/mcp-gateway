"""OPA REST client implementing the PolicyDecisionPoint port.

Policies live in ``policies/mcpgw``; the gateway queries ``data.mcpgw.authz.decision`` for
one request and ``data.mcpgw.authz.batch`` for list filtering, and pushes registry data
to ``data.mcpgw.registry``.

Shadow mode (POL-004): with ``shadow=True`` the same input also goes to
``data.mcpgw.shadow``, concurrently. The shadow decision rides on the enforced one
(``Decision.shadow``) for the audit log and metrics; it is never enforced, and a failure to
evaluate it never changes the enforced decision.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import replace
from typing import Any, cast

import anyio
import httpx2

from mcpgw.policy.pdp import Decision, deny_unavailable, shadow_unavailable

log = logging.getLogger(__name__)


REGISTRY_NOT_LOADED = "mcpgw.registry_not_loaded"
AUTHZ = "mcpgw/authz"
SHADOW = "mcpgw/shadow"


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
        self,
        base_url: str,
        *,
        timeout: float = 2.0,
        client: httpx2.AsyncClient | None = None,
        shadow: bool = False,
    ):
        self._base = base_url.rstrip("/")
        self._client = client or httpx2.AsyncClient(timeout=timeout)
        self._registry_data: dict[str, Any] | None = None
        self._shadow = shadow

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

    async def _enforced(self, request: dict[str, Any]) -> Decision:
        try:
            result = await self._query_with_reload(f"{AUTHZ}/decision", request)
        except Exception as exc:
            log.warning("OPA decision failed: %s", type(exc).__name__)
            return deny_unavailable("policy decision point unavailable")
        return Decision.from_doc(result)

    async def _shadow_doc(self, path: str, input_doc: dict[str, Any]) -> Any:
        """The shadow result, or None. No registry re-push here: the enforced query does
        that, and a missing shadow package must not cost a push on every request."""
        try:
            result = await self._query(f"{SHADOW}/{path}", input_doc)
        except Exception as exc:
            log.warning("OPA shadow decision failed: %s", type(exc).__name__)
            return None
        return None if result is None or _registry_missing(result) else result

    @staticmethod
    def _shadow_decision(doc: Any) -> Decision:
        if not isinstance(doc, dict) or "policy_id" not in doc:
            return shadow_unavailable("shadow policy returned no decision")
        return Decision.from_doc(doc)

    async def decide(self, request: dict[str, Any]) -> Decision:
        if not self._shadow:
            return await self._enforced(request)
        out: dict[str, Any] = {}

        async def enforced() -> None:
            out["enforced"] = await self._enforced(request)

        async def shadow() -> None:
            out["shadow"] = await self._shadow_doc("decision", request)

        async with anyio.create_task_group() as tg:
            tg.start_soon(enforced)
            tg.start_soon(shadow)
        return replace(out["enforced"], shadow=self._shadow_decision(out["shadow"]))

    async def _enforced_batch(self, requests: Sequence[dict[str, Any]]) -> list[Decision]:
        try:
            result = await self._query_with_reload(f"{AUTHZ}/batch", {"requests": list(requests)})
        except Exception as exc:
            log.warning("OPA batch decision failed: %s", type(exc).__name__)
            return [deny_unavailable("policy decision point unavailable") for _ in requests]
        if not isinstance(result, list) or len(cast(list[Any], result)) != len(requests):
            return [deny_unavailable("malformed batch result") for _ in requests]
        return [Decision.from_doc(d) for d in cast(list[Any], result)]

    async def decide_batch(self, requests: Sequence[dict[str, Any]]) -> list[Decision]:
        if not requests:
            return []
        if not self._shadow:
            return await self._enforced_batch(requests)
        out: dict[str, Any] = {}

        async def enforced() -> None:
            out["enforced"] = await self._enforced_batch(requests)

        async def shadow() -> None:
            out["shadow"] = await self._shadow_doc("batch", {"requests": list(requests)})

        async with anyio.create_task_group() as tg:
            tg.start_soon(enforced)
            tg.start_soon(shadow)
        docs: Any = out["shadow"]
        if not isinstance(docs, list) or len(cast(list[Any], docs)) != len(requests):
            docs = [None] * len(requests)
        return [
            replace(d, shadow=self._shadow_decision(s))
            for d, s in zip(out["enforced"], cast(list[Any], docs), strict=True)
        ]

    async def aclose(self) -> None:
        await self._client.aclose()
