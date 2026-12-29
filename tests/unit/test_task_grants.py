"""Task grants on tool calls: resource, arguments, revocation and budget (ADR 0019)."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx2
import pytest
from mcp.shared.exceptions import MCPError

from mcpgw.identity.grants import GrantRefused, GrantUnavailable, HttpGrantAuthority
from mcpgw.registry.static import load_registry
from tests.conftest import Issuer, running_gateway
from tests.unit.test_user_identity import (
    A2A,
    AGENT,
    AUDIENCE,
    PAYMENT,
    SECRET_REASON,
    SIGNER,
    TOOL,
    FakeEntra,
    World,
    delegation,
    payments_upstream,
    public_key,
    registry,
)

pytestmark = pytest.mark.anyio


def grant(payment: str = "PAY-1042", **claims: Any) -> str:
    return delegation(
        **{
            "jti": "g-2",
            "grant": "g-2",
            "root": "chain-1",
            "holder": "payment-lead",
            "task": "explain-payment-hold",
            "resource": {"type": "payment", "id": payment},
            "limits": [{"tool": TOOL, "arguments": {"payment_id": [payment]}, "max_calls": 2}],
        }
        | claims
    )


class Authority:
    """The A2A gateway's answer; records what it was asked."""

    def __init__(self) -> None:
        self.asked: list[dict[str, str] | None] = []
        self.answer: Exception | None = None

    async def check(self, assertion: str, call: dict[str, str] | None = None) -> None:
        self.asked.append(call)
        if self.answer is not None:
            raise self.answer

    async def aclose(self) -> None: ...


@asynccontextmanager
async def granted(issuer: Issuer, authority: Authority | None) -> AsyncIterator[World]:
    entra, reg = FakeEntra(issuer), registry()
    reg.agents_by_client_id[AGENT] = replace(reg.agents_by_client_id[AGENT], requires_grant=True)
    async with running_gateway(
        issuer,
        registry=reg,
        upstream=payments_upstream(issuer, []),
        token_exchanger=entra,
        grant_authority=authority,
        delegation_issuer=A2A,
        delegation_audience=AUDIENCE,
        delegation_keys={"a2a-1": public_key(SIGNER)},
    ) as gw:
        yield World(gw, entra, issuer)


@pytest.fixture
def authority() -> Authority:
    return Authority()


@pytest.fixture
async def w(issuer: Issuer, authority: Authority) -> AsyncIterator[World]:
    async with granted(issuer, authority) as made:
        yield made


async def refused(w: World, assertion: str, arguments: dict[str, Any] = PAYMENT) -> str:
    before = len(w.entra.exchanged)
    async with w.client(w.token(), assertion) as c:
        with pytest.raises(MCPError) as exc:
            await c.call_tool(TOOL, arguments)
    assert SECRET_REASON not in str(exc.value)
    assert len(w.entra.exchanged) == before, "a refused call must not ask for a user token"
    data: Any = exc.value.error.data
    return f"{data['policy_id']}:{data['reason']}"


@pytest.mark.req("AUZ-003", "AUZ-005", "AUD-001")
async def test_granted_call_is_counted_and_traceable(w: World, authority: Authority) -> None:
    value = grant()
    assert SECRET_REASON in await w.read(assertion=value)
    (call,) = [c for c in authority.asked if c]  # the client also lists the tools
    assert call["tool"] == TOOL
    assert call["call_id"] == f"{TOOL}:{call['arguments_sha256']}"  # a retry is the same call
    event = next(e for e in w.gw.audit.events if e.method == "tools/call")
    assert event.detail["task_grant"] == {
        "grant": "g-2",
        "task": "explain-payment-hold",
        "resource": "payment/PAY-1042",
        "holder": "payment-lead",
    }
    assert event.argument_hash == call["arguments_sha256"]
    assert value not in repr(w.gw.audit.events)


@pytest.mark.parametrize(
    ("arguments", "problem"),
    [
        ({"payment_id": "PAY-1030"}, "argument 'payment_id' is outside this grant"),
        ({"payment_id": ["PAY-1042"]}, "argument 'payment_id' is outside this grant"),
        ({"payment_id": "PAY-1042", "release": True}, "argument 'release' is not part"),
        ({}, "argument 'payment_id' is missing"),
    ],
)
async def test_arguments_outside_the_grant_are_refused(
    w: World, authority: Authority, arguments: dict[str, Any], problem: str
) -> None:
    reason = await refused(w, grant(), arguments)
    assert reason.startswith("mcpgw.task_grant:") and problem in reason
    assert "PAY-1030" not in reason
    assert [c for c in authority.asked if c] == []  # and nothing was spent


def test_true_is_not_one() -> None:
    from mcpgw.identity.delegation import TaskGrant

    g = TaskGrant("g", "t", "r/1", "h", {"s.t": {"n": (1,)}}, "x")
    assert g.problem("s.t", {"n": 1}) is None
    assert g.problem("s.t", {"n": True}) is not None
    assert g.problem("s.other", {}) is not None


@pytest.mark.parametrize(
    "claims",
    [
        {"limits": None},
        {"limits": []},  # a tool without limits
        {"grant": "another"},
        {"root": "another"},
        {"task": ""},
        {"resource": "PAY-1042"},
        {"limits": [{"tool": TOOL, "arguments": {"payment_id": ["PAY-1042"]}}] * 2},
        {"limits": [{"tool": TOOL, "arguments": ["payment_id"]}]},
    ],
)
async def test_half_a_grant_is_no_grant(w: World, claims: dict[str, Any]) -> None:
    assert await refused(w, grant(**claims)) == "mcpgw.delegation:delegation_invalid"


async def test_grant_agent_needs_a_grant_not_just_limits(w: World) -> None:
    assert await refused(w, delegation()) == "mcpgw.delegation:grant_missing"


@pytest.mark.parametrize(
    "answer",
    [GrantRefused("grant_revoked"), GrantRefused("budget_exhausted"), GrantUnavailable("x")],
)
async def test_authority_decides_calls_and_listing(
    w: World, authority: Authority, answer: Exception
) -> None:
    async with w.client(w.token(), grant()) as c:
        assert [t.name for t in (await c.list_tools()).tools] == [TOOL]
        await c.call_tool(TOOL, PAYMENT)
        authority.answer = answer  # the very next request notices: nothing is cached
        code = getattr(answer, "code", "grant_authority_unavailable")
        for request in (c.list_tools(), c.call_tool(TOOL, PAYMENT)):
            with pytest.raises(MCPError) as exc:
                await request
            assert exc.value.error.data["reason"] == code
    assert w.gw.audit.events[-1].decision == ("error" if "unavail" in code else "deny")


async def test_without_an_authority_grants_are_refused(issuer: Issuer) -> None:
    async with granted(issuer, None) as w:
        assert (await refused(w, grant())).endswith("grant_authority_not_configured")


async def test_authority_answers_are_read_strictly() -> None:
    answers = [
        httpx2.Response(200, json={"grant": "g-2"}),
        httpx2.Response(429, json={"error": "budget_exhausted"}),
        httpx2.Response(403, json={"error": "secret internals"}),
        httpx2.Response(200, json={}),
        httpx2.Response(500, text="oops"),
        httpx2.Response(302, headers={"location": "https://evil.test"}),
    ]
    seen: list[httpx2.Request] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return answers.pop(0)

    async def token() -> str:
        return "own-token"

    a = HttpGrantAuthority(f"{A2A}/v1", token, transport=httpx2.MockTransport(handle))
    await a.check("assertion", {"tool": "t"})
    assert seen[0].headers["authorization"] == "Bearer own-token"
    assert json.loads(seen[0].content) == {"grant": "assertion", "tool": "t"}
    with pytest.raises(GrantRefused, match="budget_exhausted"):
        await a.check("assertion")
    for _ in range(4):
        with pytest.raises(GrantUnavailable):
            await a.check("assertion")
    await a.aclose()


def test_specialists_have_disjoint_tools_and_need_grants() -> None:
    names = ("PAYMENT_LEAD", "FRAUD_CHECK", "COMPLIANCE_CHECK")
    env = {f"MCPGW_AGENT_{n}_CLIENT_ID": n for n in names}
    reg = load_registry(Path("registry"), env)
    tools: list[str] = []
    for n in names:
        agent = reg.agent_for(n)
        assert agent is not None and agent.requires_grant and agent.requires_delegation
        for g in agent.grants:
            assert g.tools is not None and not g.allow_destructive
            assert "Mcp.Payments.Lab" in reg.servers[g.server].user_roles
            tools += [f"{g.server}.{t}" for t in g.tools]
    assert len(tools) == len(set(tools)) == 3
