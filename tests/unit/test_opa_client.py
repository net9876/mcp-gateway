"""OPA REST client: fail-closed behaviour and registry re-push (AUZ-005)."""

from __future__ import annotations

import json

import httpx2
import pytest

from mcpgw.policy.opa import OpaPdp
from mcpgw.policy.pdp import PDP_UNAVAILABLE

pytestmark = pytest.mark.anyio

REQ = {"principal": {}, "action": "tools/call", "resource": {}, "context": {}}


@pytest.mark.req("AUZ-005")
async def test_fails_closed_when_opa_unreachable() -> None:
    def handler(_: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("down")

    pdp = OpaPdp("http://opa", client=httpx2.AsyncClient(transport=httpx2.MockTransport(handler)))
    d = await pdp.decide(REQ)
    assert not d.allow and d.policy_id == PDP_UNAVAILABLE
    batch = await pdp.decide_batch([REQ, REQ])
    assert [x.allow for x in batch] == [False, False]


@pytest.mark.req("AUZ-005")
async def test_undefined_result_denies() -> None:
    pdp = OpaPdp(
        "http://opa",
        client=httpx2.AsyncClient(
            transport=httpx2.MockTransport(lambda _: httpx2.Response(200, json={}))
        ),
    )
    assert (await pdp.decide(REQ)).policy_id == PDP_UNAVAILABLE


async def test_repushes_registry_after_opa_restart() -> None:
    state: dict[str, object] = {"data": None, "puts": 0}

    def handler(req: httpx2.Request) -> httpx2.Response:
        if req.method == "PUT":
            state["data"] = json.loads(req.content)
            state["puts"] = int(state["puts"]) + 1  # type: ignore[arg-type]
            return httpx2.Response(204)
        if state["data"] is None:
            return httpx2.Response(
                200, json={"result": {"allow": False, "policy_id": "mcpgw.registry_not_loaded"}}
            )
        return httpx2.Response(
            200, json={"result": {"allow": True, "policy_id": "mcpgw.grant_allows"}}
        )

    pdp = OpaPdp("http://opa", client=httpx2.AsyncClient(transport=httpx2.MockTransport(handler)))
    await pdp.load_data({"agents": {}, "servers": {}})
    state["data"] = None  # simulate sidecar restart
    d = await pdp.decide(REQ)
    assert d.allow and state["puts"] == 2
