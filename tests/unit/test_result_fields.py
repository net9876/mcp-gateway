"""Only the result fields a manifest names leave the gateway (DATA-004, ADR 0020)."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import mcp_types as types
import pytest
import yaml
from mcp.shared.exceptions import MCPError

from mcpgw.registry.manifest import DEFAULT_NAMESPACE, ManifestError, validate_server
from mcpgw.registry.static import Registry, load_registry
from tests.conftest import Issuer, make_registry, running_gateway

pytestmark = pytest.mark.anyio
ROOT = Path(__file__).resolve().parents[2]
RECORD = "mslearn.record"  # the stub returns {payment_id, status, account}, or an error


def registry(tool: str = "record", **limits: Any) -> Registry:
    reg = make_registry()
    limits = {"result_fields": ["payment_id", "status"], **limits}
    server = dataclasses.replace(reg.servers["mslearn"], limits={"tools": {tool: limits}})
    reg.servers["mslearn"] = server
    return reg


def text(result: types.CallToolResult) -> str:
    assert len(result.content) == 1 and isinstance(result.content[0], types.TextContent)
    return result.content[0].text


@pytest.mark.req("DATA-004")
async def test_other_fields_are_removed_everywhere(issuer: Issuer) -> None:
    async with running_gateway(issuer, registry=registry()) as gw:
        async with gw.client(issuer.token()) as c:
            result = await c.call_tool(RECORD, {})
    allowed = {"payment_id": "PAY-1042", "status": "held"}
    assert result.structured_content == allowed and json.loads(text(result)) == allowed
    assert "SECRET-ACCOUNT" not in result.model_dump_json()
    [event] = [e for e in gw.audit.events if e.method == "tools/call"]
    assert (event.decision, event.detail["result_fields_removed"]) == ("allow", 1)
    assert "account" not in event.to_json()  # neither the name nor the value


@pytest.mark.req("DATA-004")
async def test_without_a_list_nothing_changes(issuer: Issuer) -> None:
    async with running_gateway(issuer) as gw:
        async with gw.client(issuer.token()) as c:
            result = await c.call_tool(RECORD, {})
    assert (result.structured_content or {})["account"] == "SECRET-ACCOUNT"
    [event] = [e for e in gw.audit.events if e.method == "tools/call"]
    assert "result_fields_removed" not in event.detail


@pytest.mark.req("DATA-004")
async def test_a_result_without_structure_is_withheld(issuer: Issuer) -> None:
    async with running_gateway(issuer, registry=registry("microsoft_docs_search")) as gw:
        async with gw.client(issuer.token()) as c:
            with pytest.raises(MCPError) as exc:
                await c.call_tool("mslearn.microsoft_docs_search", {"query": "SECRET"})
    assert exc.value.data["policy_id"] == "mcpgw.result_fields"  # type: ignore[index]
    assert "SECRET" not in exc.value.message
    [event] = [e for e in gw.audit.events if e.method == "tools/call"]
    assert (event.decision, event.error_code) == ("error", "result_unstructured")


@pytest.mark.req("DATA-004")
async def test_an_error_of_the_tool_passes(issuer: Issuer) -> None:
    async with running_gateway(issuer, registry=registry()) as gw:
        async with gw.client(issuer.token()) as c:
            result = await c.call_tool(RECORD, {"fail": True})
    assert result.is_error and text(result) == "no such record"


@pytest.mark.req("DATA-004")
async def test_the_size_limit_counts_the_whole_result(issuer: Issuer) -> None:
    async with running_gateway(issuer, registry=registry(max_response_bytes=60)) as gw:
        async with gw.client(issuer.token()) as c:
            with pytest.raises(MCPError, match="limit 60"):
                await c.call_tool(RECORD, {})


@pytest.mark.req("DATA-004")
def test_manifest_checks_the_list() -> None:
    path = ROOT / "registry" / "servers" / "minibank-policy-mcp.yaml"
    for bad in ([], [""], "payment_id", ["a", "a"]):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        limits = doc["_meta"][DEFAULT_NAMESPACE]["limits"]
        limits["tools"] = {"get_hold_policy": {"result_fields": bad}}
        with pytest.raises(ManifestError):
            validate_server(doc, namespace=DEFAULT_NAMESPACE, source="t.yaml")


@pytest.mark.req("DATA-004")
def test_lab_tools_have_a_list() -> None:
    servers = load_registry(ROOT / "registry", {}).servers
    for alias, tools in {
        "minibank-mcp-l2": {"get_payment"},
        "minibank-payments": {"get_payment", "get_risk_signals"},
        "minibank-policy-mcp": {"get_hold_policy"},
    }.items():
        listed = (servers[alias].limits or {})["tools"]
        assert {t for t, v in listed.items() if v["result_fields"]} == tools
    policy = (servers["minibank-policy-mcp"].limits or {})["tools"]["get_hold_policy"]
    assert not {"path", "sectionId"} & set(policy["result_fields"])
