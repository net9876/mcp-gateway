"""The Quick Start demo (examples/quickstart_demo.py) against an in-process gateway, with the
demo's own registry: one agent whose grant names one tool (AUZ-003)."""

from __future__ import annotations

import importlib.util
import json
from collections.abc import AsyncIterator, Callable
from dataclasses import replace
from pathlib import Path
from types import ModuleType
from typing import Any

import httpx2
import mcp_types as types
import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server

from mcpgw.registry.static import Registry, load_registry
from tests.conftest import (
    AUDIENCE,
    GATEWAY_URL,
    ISSUER,
    Harness,
    Issuer,
    Upstream,
    running_gateway,
)

pytestmark = pytest.mark.anyio

ROOT = Path(__file__).resolve().parents[2]
ENV = {"MCPGW_AGENT_QUICKSTART_DEMO_CLIENT_ID": "quickstart-demo"}


@pytest.fixture
def demo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """The script, signing with a key made for this test and tokens the harness accepts."""
    spec = importlib.util.spec_from_file_location(
        "quickstart_demo", ROOT / "examples" / "quickstart_demo.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(__import__("sys").modules, spec.name, module)  # dataclasses need it
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "AUDIT_WAIT_SECONDS", 0.0)
    monkeypatch.setattr(module.dev_token, "DEV", tmp_path / "dev")
    monkeypatch.setattr(module.dev_token, "ISSUER", ISSUER)
    monkeypatch.setattr(module.dev_token, "AUDIENCE", AUDIENCE)
    module.dev_token.init()
    return module


def everything() -> Upstream:
    """Two of server-everything's tools; records every tools/call that arrives."""
    calls: list[tuple[str, dict[str, Any] | None]] = []
    tools = [
        types.Tool(name=n, description=n, input_schema={"type": "object"})
        for n in ("echo", "get-sum")
    ]

    async def list_tools(
        ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=tools)

    async def call_tool(
        ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        calls.append((params.name, params.arguments))
        text = f"Echo: {(params.arguments or {}).get('message')}"
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)])

    server: Server[Any] = Server("everything", on_list_tools=list_tools, on_call_tool=call_tool)
    app = server.streamable_http_app(streamable_http_path="/mcp", host="everything")
    return Upstream(app=app, server=server, seen_headers=[], calls=calls, tools=tools)


def demo_registry(tools: tuple[str, ...] | None = ("echo",)) -> Registry:
    reg = load_registry(ROOT / "examples" / "quickstart" / "registry", ENV)
    agent = reg.agents_by_client_id["quickstart-demo"]
    assert [(g.server, g.tools) for g in agent.grants] == [("everything", ("echo",))]
    reg.agents_by_client_id["quickstart-demo"] = replace(
        agent, grants=(replace(agent.grants[0], tools=tools),)
    )
    return reg


def dev_issuer(demo: ModuleType) -> Issuer:
    pem = (demo.dev_token.DEV / "key.pem").read_bytes()
    key = serialization.load_pem_private_key(pem, password=None)
    assert isinstance(key, rsa.RSAPrivateKey)
    return Issuer(key=key, kid=demo.dev_token.KID)


@pytest.fixture
async def h(demo: ModuleType) -> AsyncIterator[Harness]:
    async with running_gateway(
        dev_issuer(demo), registry=demo_registry(), upstream=everything()
    ) as harness:
        yield harness


def audit_of(h: Harness) -> Callable[[], list[str]]:
    return lambda: ["INFO: not an audit line", *(e.to_json() for e in h.audit.events)]


async def run(demo: ModuleType, h: Harness, *argv: str, **kw: Any) -> int:
    kw = {"connect": h.http, "read_audit": audit_of(h), **kw}
    return await demo.main(["--url", GATEWAY_URL, *argv], **kw)


@pytest.mark.req("AUZ-003")
@pytest.mark.req("AUZ-008")
@pytest.mark.req("AUD-001")
async def test_one_agent_one_allow_one_deny_with_audit(
    demo: ModuleType, h: Harness, capsys: pytest.CaptureFixture[str]
) -> None:
    assert await run(demo, h) == demo.OK
    out = capsys.readouterr().out
    assert "Tools visible to agent-quickstart-demo: everything.echo\n" in out
    assert "Echo: hello from the quick start" in out
    assert "Denied by policy mcpgw.tool_not_granted" in out

    # The denied call never reached the upstream.
    assert h.upstream.calls == [("echo", {"message": "hello from the quick start"})]

    allow, deny = [e for e in h.audit.events if e.method == "tools/call"]
    assert (allow.tool, allow.decision, allow.policy_id) == ("echo", "allow", "mcpgw.grant_allows")
    assert (deny.tool, deny.decision, deny.policy_id) == (
        "get-sum",
        "deny",
        "mcpgw.tool_not_granted",
    )
    assert allow.agent_id == deny.agent_id == "quickstart-demo"
    assert allow.upstream_status == "ok" and deny.upstream_status is None
    for e in (allow, deny):  # what is printed is the record itself
        assert e.trace_id and f"trace_id        {e.trace_id}" in out
        assert f"event_id        {e.event_id}" in out
    # No token, and no raw arguments from the audit record.
    assert "eyJ" not in out
    assert not any("hello from the quick start" in e.to_json() for e in h.audit.events)


@pytest.mark.parametrize(
    ("tools", "problem"),
    [
        (None, "get-sum should be denied by policy: allowed"),  # whole server granted
        (("get-sum",), "echo should be allowed: denied"),
    ],
)
async def test_fails_when_allow_or_deny_is_not_as_expected(
    demo: ModuleType,
    capsys: pytest.CaptureFixture[str],
    tools: tuple[str, ...] | None,
    problem: str,
) -> None:
    async with running_gateway(
        dev_issuer(demo), registry=demo_registry(tools), upstream=everything()
    ) as h:
        assert await run(demo, h, "--no-audit") == demo.UNEXPECTED
    out = capsys.readouterr().out
    assert problem in out and "PASS" not in out


async def test_denial_by_another_policy_is_not_success(
    demo: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    reg = demo_registry()
    reg.suspensions = frozenset({("tool", "everything.get-sum")})
    async with running_gateway(dev_issuer(demo), registry=reg, upstream=everything()) as h:
        assert await run(demo, h) == demo.UNEXPECTED
    assert "was denied by mcpgw.suspended, expected mcpgw.tool_not_granted" in (
        capsys.readouterr().out
    )


async def test_fails_when_audit_is_missing_unreadable_or_wrong(
    demo: ModuleType, h: Harness, capsys: pytest.CaptureFixture[str]
) -> None:
    assert await run(demo, h, read_audit=list) == demo.UNEXPECTED
    assert "0 audit records for the echo call, expected 1" in capsys.readouterr().out

    def broken() -> list[str]:
        raise demo.AuditUnavailable("could not read the gateway log (TimeoutExpired)")

    assert await run(demo, h, read_audit=broken) == demo.UNEXPECTED
    assert "could not read the gateway log" in capsys.readouterr().out

    def forwarded_deny() -> list[str]:
        docs = [json.loads(e.to_json()) for e in h.audit.events]
        return [json.dumps({**d, "upstream_status": "ok"}) for d in docs]

    assert await run(demo, h, read_audit=forwarded_deny) == demo.UNEXPECTED
    assert "get-sum call: forwarded upstream = True" in capsys.readouterr().out


@pytest.mark.req("IDN-001")
@pytest.mark.parametrize(("kind", "code"), [("expired", "token_expired"), ("tampered", "invalid_")])
async def test_bad_token_is_authentication_not_policy(
    demo: ModuleType, h: Harness, capsys: pytest.CaptureFixture[str], kind: str, code: str
) -> None:
    assert await run(demo, h, "--bad-token", kind) == demo.OK
    out = capsys.readouterr().out
    assert "HTTP 401" in out and "gateway.authentication" in out and code in out
    assert "eyJ" not in out
    assert h.pdp.requests == [] and h.upstream.calls == []


async def test_rejected_token_in_the_demo_has_its_own_exit_code(
    demo: ModuleType, h: Harness, capsys: pytest.CaptureFixture[str]
) -> None:
    demo.dev_token.init()  # a new key: the gateway still trusts the old one
    assert await run(demo, h) == demo.UNAUTHENTICATED
    out = capsys.readouterr().out
    assert "authentication" in out and "PASS" not in out


async def test_unreachable_gateway_and_missing_key(
    demo: ModuleType, h: Harness, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    def refuse(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("refused")

    def no_gateway(token: str) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(transport=httpx2.MockTransport(refuse))

    assert await run(demo, h, connect=no_gateway) == demo.UNREACHABLE
    assert "not reachable" in capsys.readouterr().out
    demo.dev_token.DEV = tmp_path / "nothing-here"
    assert await run(demo, h) == demo.UNREACHABLE
    assert "no local signing key" in capsys.readouterr().out


async def test_upstream_down_is_an_error_not_a_denial(
    demo: ModuleType, capsys: pytest.CaptureFixture[str]
) -> None:
    reg = demo_registry()
    reg.servers["everything"] = replace(reg.servers["everything"], url="http://everything/nope")
    async with running_gateway(dev_issuer(demo), registry=reg, upstream=everything()) as h:
        assert await run(demo, h) == demo.UNEXPECTED
    assert "echo should be allowed: error" in capsys.readouterr().out


def test_demo_is_isolated_from_the_shared_registry() -> None:
    """The demo agent exists only in the demo's registry, and the demo stack uses only that."""
    shared = load_registry(ROOT / "registry", {**ENV, "MCPGW_AGENT_SAMPLE_LAB_CLIENT_ID": "s"})
    assert "quickstart-demo" not in shared.agents_by_client_id
    assert list(demo_registry().servers) == ["everything"]
    quick = yaml.safe_load((ROOT / "docker/compose.quickstart.yaml").read_text("utf-8"))
    full = yaml.safe_load((ROOT / "docker/compose.yaml").read_text("utf-8"))
    assert quick["name"] != full["name"]  # `down -v` of one leaves the other alone
    for service in ("opa", "postgres"):
        assert quick["services"][service]["image"] == full["services"][service]["image"]
