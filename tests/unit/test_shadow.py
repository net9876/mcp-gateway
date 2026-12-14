"""Policy shadow mode (POL-004): evaluate a candidate policy, log where it differs, never
enforce it; and the diff report over the audit log."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx2
import pytest

from mcpgw.cli import main
from mcpgw.policy.opa import OpaPdp
from mcpgw.policy.pdp import PDP_UNAVAILABLE, SHADOW_UNAVAILABLE, Decision
from mcpgw.policy.shadow_report import differs, report
from tests.conftest import FakePdp, Issuer, running_gateway

pytestmark = pytest.mark.anyio
SEARCH = "mslearn.microsoft_docs_search"
REQ = {"principal": {}, "action": "tools/call", "resource": {}, "context": {}}
ALLOW = {"allow": True, "policy_id": "mcpgw.grant_allows"}
CANDIDATE = {"allow": False, "policy_id": "mcpgw.candidate.test", "reason": "candidate"}


def opa(handler: Any, *, shadow: bool = True) -> OpaPdp:
    client = httpx2.AsyncClient(transport=httpx2.MockTransport(handler))
    return OpaPdp("http://opa", client=client, shadow=shadow)


# --- OPA client --------------------------------------------------------------------------


@pytest.mark.req("POL-004")
async def test_shadow_decision_rides_on_the_enforced_one() -> None:
    paths: list[str] = []

    def handler(req: httpx2.Request) -> httpx2.Response:
        paths.append(req.url.path)
        if req.url.path.endswith("/shadow/decision"):
            return httpx2.Response(200, json={"result": CANDIDATE})
        if req.url.path.endswith("/shadow/batch"):
            return httpx2.Response(200, json={"result": [ALLOW, CANDIDATE]})
        if req.url.path.endswith("/authz/batch"):
            return httpx2.Response(200, json={"result": [ALLOW, ALLOW]})
        return httpx2.Response(200, json={"result": ALLOW})

    pdp = opa(handler)
    d = await pdp.decide(REQ)
    assert (d.allow, d.policy_id) == (True, "mcpgw.grant_allows")  # enforced is unchanged
    assert d.shadow is not None and (d.shadow.allow, d.shadow.policy_id) == (
        False,
        "mcpgw.candidate.test",
    )
    batch = await pdp.decide_batch([REQ, REQ])
    assert [x.allow for x in batch] == [True, True]
    assert [x.shadow.allow for x in batch if x.shadow] == [True, False]
    assert sorted(set(paths)) == [
        "/v1/data/mcpgw/authz/batch",
        "/v1/data/mcpgw/authz/decision",
        "/v1/data/mcpgw/shadow/batch",
        "/v1/data/mcpgw/shadow/decision",
    ]


@pytest.mark.req("POL-004")
async def test_shadow_failure_never_changes_the_enforced_decision() -> None:
    def handler(req: httpx2.Request) -> httpx2.Response:
        if "/shadow/" in req.url.path:
            raise httpx2.ConnectError("down")
        if req.url.path.endswith("/batch"):
            return httpx2.Response(200, json={"result": [ALLOW]})
        return httpx2.Response(200, json={"result": ALLOW})

    pdp = opa(handler)
    d = await pdp.decide(REQ)
    assert d.allow and d.shadow is not None and d.shadow.policy_id == SHADOW_UNAVAILABLE
    [b] = await pdp.decide_batch([REQ])
    assert b.allow and b.shadow is not None and b.shadow.policy_id == SHADOW_UNAVAILABLE


@pytest.mark.req("POL-004")
async def test_missing_shadow_package_is_reported_not_repushed() -> None:
    puts = 0

    def handler(req: httpx2.Request) -> httpx2.Response:
        nonlocal puts
        if req.method == "PUT":
            puts += 1
            return httpx2.Response(204)
        if "/shadow/" in req.url.path:
            return httpx2.Response(200, json={})  # package not loaded: undefined
        return httpx2.Response(200, json={"result": ALLOW})

    pdp = opa(handler)
    await pdp.load_data({"agents": {}, "servers": {}})
    for _ in range(3):
        d = await pdp.decide(REQ)
        assert d.shadow is not None and d.shadow.policy_id == SHADOW_UNAVAILABLE
    assert puts == 1


async def test_shadow_off_sends_one_query() -> None:
    paths: list[str] = []

    def handler(req: httpx2.Request) -> httpx2.Response:
        paths.append(req.url.path)
        return httpx2.Response(200, json={"result": ALLOW})

    d = await opa(handler, shadow=False).decide(REQ)
    assert d.shadow is None and paths == ["/v1/data/mcpgw/authz/decision"]


async def test_enforced_failure_still_fails_closed_with_shadow_on() -> None:
    def handler(req: httpx2.Request) -> httpx2.Response:
        if "/authz/" in req.url.path:
            raise httpx2.ConnectError("down")
        return httpx2.Response(200, json={"result": ALLOW})

    d = await opa(handler).decide(REQ)
    assert (d.allow, d.policy_id) == (False, PDP_UNAVAILABLE)
    assert d.shadow is not None and d.shadow.allow  # recorded, not enforced


# --- Through the gateway -----------------------------------------------------------------


class CandidatePdp(FakePdp):
    """The baseline rules enforced; a candidate that also denies one tool as the shadow."""

    def __init__(self, denied_tool: str) -> None:
        super().__init__()
        self.denied_tool = denied_tool

    def _with_shadow(self, req: dict[str, Any], d: Decision) -> Decision:
        if req["resource"]["tool"] == self.denied_tool:
            return dataclasses.replace(d, shadow=Decision(False, "mcpgw.candidate.test", ""))
        return dataclasses.replace(d, shadow=dataclasses.replace(d, shadow=None))

    async def decide(self, request: dict[str, Any]) -> Decision:
        return self._with_shadow(request, self._decide(request))

    async def decide_batch(self, requests: Sequence[dict[str, Any]]) -> list[Decision]:
        return [self._with_shadow(r, self._decide(r)) for r in requests]


@pytest.mark.req("POL-004")
async def test_gateway_audits_shadow_without_enforcing_it(issuer: Issuer) -> None:
    pdp = CandidatePdp("microsoft_docs_search")
    async with running_gateway(issuer, pdp=pdp) as gw:
        async with gw.client(issuer.token()) as c:
            names = [t.name for t in (await c.list_tools()).tools]
            result = await c.call_tool(SEARCH, {"query": "q"})  # enforced allows: it runs
    assert SEARCH in names and not result.is_error
    listing = next(e for e in gw.audit.events if e.method == "tools/list")
    assert listing.detail["shadow"]["match"] == 1
    assert listing.detail["shadow"]["would_deny"] == 1
    assert listing.detail["shadow"]["diffs"] == [
        {
            "server": "mslearn",
            "tool": "microsoft_docs_search",
            "result": "would_deny",
            "enforced": "mcpgw.grant_allows",
            "shadow": "mcpgw.candidate.test",
        }
    ]
    call = next(e for e in gw.audit.events if e.method == "tools/call")
    assert call.decision == "allow"
    assert call.detail["shadow"] == {
        "result": "would_deny",
        "allow": False,
        "policy_id": "mcpgw.candidate.test",
    }
    m = gw.app.state.deps.metrics
    assert m.total("shadow", method="tools/call", result="would_deny") == 1
    # The client may list again before calling (to validate results): one per listing.
    listings = sum(e.method == "tools/list" for e in gw.audit.events)
    assert m.total("shadow", method="tools/list", result="match") == listings

    # The report reads the same lines the gateway writes to stdout.
    summary = report(e.to_json() for e in gw.audit.events)
    assert summary["decisions"]["tools/call"] == {
        "compared": 1,
        "match": 0,
        "would_allow": 0,
        "would_deny": 1,
        "error": 0,
    }
    assert summary["differences"][0] == {
        "result": "would_deny",
        "agent": "agent-sample-lab",
        "server": "mslearn",
        "tool": "microsoft_docs_search",
        "enforced": "mcpgw.grant_allows",
        "shadow": "mcpgw.candidate.test",
        "count": listings + 1,  # once per listing, once from the call
    }
    assert differs(summary)


async def test_no_shadow_detail_when_shadow_mode_is_off(issuer: Issuer) -> None:
    async with running_gateway(issuer) as gw:
        async with gw.client(issuer.token()) as c:
            await c.list_tools()
            await c.call_tool(SEARCH, {"query": "q"})
    assert all("shadow" not in e.detail for e in gw.audit.events)


# --- Report CLI --------------------------------------------------------------------------


def line(**kw: Any) -> str:
    return json.dumps({"schema": "mcpgw.audit/1", **kw})


@pytest.mark.req("POL-004")
def test_report_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = tmp_path / "audit.log"
    log.write_text(
        "\n".join(
            [
                "uvicorn startup noise",
                "{not json",
                line(method="tools/call", detail={"timing_ms": {}}),  # shadow mode was off
                line(method="tools/call", detail={"shadow": {"result": "match"}}),
                line(
                    method="tools/call",
                    agent_name="a",
                    server="s",
                    tool="t",
                    policy_id="mcpgw.destructive_tool",
                    detail={"shadow": {"result": "would_allow", "policy_id": "mcpgw.grant_allows"}},
                ),
                line(method="tools/call", detail={"shadow": {"result": "error"}}),
            ]
        ),
        encoding="utf-8",
    )
    assert main(["policy", "shadow-report", str(log)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["events"] == 3
    assert out["decisions"]["tools/call"] == {
        "compared": 3,
        "match": 1,
        "would_allow": 1,
        "would_deny": 0,
        "error": 1,
    }
    assert [d["result"] for d in out["differences"]] == ["would_allow", "error"]
    assert main(["policy", "shadow-report", "--fail-on-diff", str(log)]) == 1
    capsys.readouterr()

    same = tmp_path / "same.log"
    same.write_text(line(method="tools/call", detail={"shadow": {"result": "match"}}))
    assert main(["policy", "shadow-report", "--fail-on-diff", str(same)]) == 0
