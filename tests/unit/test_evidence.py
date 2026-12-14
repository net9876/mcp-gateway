"""Onboarding evidence bundle (ONB-008) and the internal MiniBank server copies (M6g)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import mcp_types as types
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mcpgw.cli import main
from mcpgw.dataplane import pins
from mcpgw.registry.static import load_registry
from mcpgw.store.db import transaction
from mcpgw.store.evidence import bundle
from mcpgw.store.intake import ProbeResult, record
from tests.unit.test_store import (  # noqa: F401  (fixtures)
    ROOT,
    _url,
    apply,
    db,
    edit,
    gov,
    registry_copy,
)

pytestmark = pytest.mark.anyio
ZERO_WIDTH = chr(0x200B)
NS = "io.github.net9876.mcpgw/gateway"


def probe_result(alias: str, *tools: types.Tool) -> ProbeResult:
    return ProbeResult(
        alias=alias,
        protocol_version="2025-11-25",
        server_info={"name": "MiniBank", "version": "1.29.0"},
        latency_ms=12.5,
        tools=list(tools),
    )


GET_PAYMENT = types.Tool(
    name="get_payment",
    description="Look up the current status of a synthetic payment.",
    input_schema={"type": "object", "properties": {"payment_id": {"type": "string"}}},
)


@pytest.mark.req("ONB-008")
async def test_bundle_has_manifest_probe_inventory_and_audit(
    db: async_sessionmaker[AsyncSession],  # noqa: F811
    registry_copy: Path,  # noqa: F811
) -> None:
    def to_sandbox(doc: dict[str, object]) -> None:  # independent of the repo's current state
        g = gov(doc)
        g["lifecycle"] = "sandbox"
        g.pop("pinned_tools", None)

    edit(registry_copy / "servers" / "minibank-mcp-l2.yaml", to_sandbox)
    await apply(db, registry_copy, actor="git:abc")
    reg = load_registry(registry_copy, env={}, namespace=NS, strict=False)
    server = reg.servers["minibank-mcp-l2"]
    flagged = types.Tool(name="odd", description="x" + ZERO_WIDTH, input_schema={"type": "object"})
    async with transaction(db) as s:
        await record(s, server, probe_result("minibank-mcp-l2", GET_PAYMENT, flagged), actor="t")
    async with transaction(db) as s:
        doc = await bundle(
            s, "minibank-mcp-l2", references={"approval": "https://example.test/pr/1"}
        )

    assert doc["server"]["alias"] == "minibank-mcp-l2"
    assert doc["server"]["lifecycle"] == "sandbox" and doc["server"]["tier"] == "T2"
    assert len(doc["server"]["manifest_hash"]) == 64
    assert doc["manifest_versions"][0]["manifest_hash"] == doc["server"]["manifest_hash"]
    assert doc["probe"]["protocol_version"] == "2025-11-25" and doc["probe"]["error"] is None
    by_name = {t["name"]: t for t in doc["tools"]}
    assert by_name["get_payment"]["definition_hash"] == pins.definition_hash(GET_PAYMENT)
    assert (
        by_name["get_payment"]["findings"] == [] and by_name["get_payment"]["status"] == "pending"
    )
    assert by_name["odd"]["findings"] == ["hidden_unicode at /description"]
    assert doc["summary"] == {"tools": 2, "pinned": 0, "flagged": 1, "drifted_or_unpinned": 0}
    actions = [(a["actor"], a["action"]) for a in doc["admin_audit"]]
    assert ("git:abc", "server.create") in actions and ("t", "tool.flagged") in actions
    assert doc["references"] == {"approval": "https://example.test/pr/1"}
    json.dumps(doc)  # serialisable as is


@pytest.mark.req("ONB-008")
def test_cli_evidence(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    url = _url(tmp_path)
    assert main(["db", "upgrade", "--database-url", url]) == 0
    assert (
        main(
            [
                "manifest",
                "apply",
                "--all",
                "--database-url",
                url,
                "--registry-dir",
                str(ROOT / "registry"),
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main(["evidence", "minibank-policy-mcp", "--database-url", url, "--ref", "sbom=x"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["server"]["alias"] == "minibank-policy-mcp" and doc["references"] == {"sbom": "x"}
    assert main(["evidence", "nope", "--database-url", url]) == 1


# --- the policy server copy reads only its own library ---------------------------------------


class _FastMCPStub:
    """Stands in for mcp 1.x FastMCP (the gateway itself uses SDK 2.x): only the tool
    function's own logic is under test here; CI's image smoke test calls it over MCP."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        pass

    def tool(self) -> object:
        return lambda fn: fn


def load_policy_server(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    stub = ModuleType("mcp.server.fastmcp")
    stub.FastMCP = _FastMCPStub  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "mcp.server.fastmcp", stub)
    monkeypatch.delenv("POLICY_DIR", raising=False)
    path = ROOT / "servers" / "minibank-policy-mcp" / "server.py"
    spec = importlib.util.spec_from_file_location("minibank_policy_copy", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.req("ONB-008")
def test_policy_copy_serves_the_synthetic_library(monkeypatch: pytest.MonkeyPatch) -> None:
    server = load_policy_server(monkeypatch)
    policy = server.get_hold_policy(" ben_verification ")
    assert policy["policyId"] == "MB-BEN-001" and policy["version"] == "1.0"
    assert policy["markdown"].strip()
    with pytest.raises(ValueError, match="No current MiniBank policy"):
        server.get_hold_policy("UNKNOWN")


def test_policy_copy_refuses_paths_outside_the_library(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = load_policy_server(monkeypatch)
    lib = tmp_path / "lib"
    lib.mkdir()
    (tmp_path / "outside.md").write_text("secret")
    (lib / "manifest.json").write_text(
        json.dumps(
            {
                "documents": [
                    {
                        "policyId": "X",
                        "version": "1",
                        "reasonCode": "ESCAPE",
                        "validFromUtc": "2026-01-01T00:00:00+00:00",
                        "validToUtc": None,
                        "sectionId": "s",
                        "path": "../outside.md",
                    }
                ]
            }
        )
    )
    monkeypatch.setattr(server, "LIBRARY", lib.resolve())
    with pytest.raises(ValueError, match="outside the library"):
        server.get_hold_policy("ESCAPE")
