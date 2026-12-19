"""Registry manifests: server.json + governance block, validation and SSRF refusals."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from mcpgw.cli import main
from mcpgw.registry.manifest import DEFAULT_NAMESPACE, ManifestError, validate_server
from mcpgw.registry.static import RegistryError, load_registry

ROOT = Path(__file__).resolve().parents[2]
NS = DEFAULT_NAMESPACE


def manifest(**gov: Any) -> dict[str, Any]:
    url = gov.pop("url", "https://x.example/mcp")
    block: dict[str, Any] = {
        "alias": "x",
        "lifecycle": "approved",
        "tier": "T3",
        "hosting": "third-party-remote",
        "owner_team": "team-a",
        "egress_hosts": ["x.example"],
        "pinned_tools": {},
    }
    block.update(gov)
    return {
        "name": "com.example/x",
        "description": "Example server",
        "version": "1.0.0",
        "remotes": [{"type": "streamable-http", "url": url}],
        "_meta": {NS: block},
    }


def problems(doc: dict[str, Any]) -> list[str]:
    try:
        validate_server(doc, namespace=NS, source="t.yaml")
    except ManifestError as exc:
        return exc.problems
    return []


def write_registry(root: Path, servers: dict[str, dict[str, Any]], agents: dict[str, Any]) -> Path:
    (root / "servers").mkdir(parents=True)
    (root / "agents").mkdir()
    for name, doc in servers.items():
        (root / "servers" / f"{name}.yaml").write_text(yaml.safe_dump(doc))
    for name, doc in agents.items():
        (root / "agents" / f"{name}.yaml").write_text(yaml.safe_dump(doc))
    return root


@pytest.mark.req("REG-001")
def test_repo_manifests_load_with_env_client_ids() -> None:
    env = {"MCPGW_AGENT_SAMPLE_LAB_CLIENT_ID": "a", "MCPGW_AGENT_NOACCESS_LAB_CLIENT_ID": "b"}
    reg = load_registry(ROOT / "registry", env)
    assert {"mslearn", "everything"} <= set(reg.servers)
    learn = reg.servers["mslearn"]
    assert learn.name == "com.microsoft.learn/mcp"
    assert learn.url == "https://learn.microsoft.com/api/mcp"
    assert learn.allowed_hosts == ("learn.microsoft.com",) and not learn.private_network
    assert reg.agent_for("a") is not None and reg.agent_for("a").name == "agent-sample-lab"  # type: ignore[union-attr]
    data = reg.to_policy_data()
    assert data["agents"]["agent-sample-lab"]["grants"]["mslearn"] == {"allow_destructive": False}


def test_agents_without_configured_client_id_are_skipped() -> None:
    reg = load_registry(ROOT / "registry", {})
    assert reg.agents_by_client_id == {}


@pytest.mark.req("REG-001")
def test_valid_manifest_has_no_problems() -> None:
    assert problems(manifest()) == []


@pytest.mark.req("REG-003")
def test_governance_block_required_and_checked() -> None:
    doc = manifest()
    doc["_meta"] = {}
    assert any("missing governance block" in p for p in problems(doc))
    found = " ".join(problems(manifest(tier="T9", lifecycle="suspended")))
    assert "tier" in found and "lifecycle" in found


@pytest.mark.req("REG-001")
def test_server_json_constraints() -> None:
    doc = manifest()
    doc["name"] = "no-namespace"
    doc["description"] = "x" * 101
    found = " ".join(problems(doc))
    assert "name" in found and "description" in found


@pytest.mark.req("SEC-003")
@pytest.mark.parametrize(
    ("url", "hosts", "expect"),
    [
        ("https://169.254.169.254/latest", ["169.254.169.254"], "metadata endpoint"),
        ("https://metadata.google.internal/", ["metadata.google.internal"], "metadata"),
        ("https://168.63.129.16/", ["168.63.129.16"], "metadata endpoint"),
        ("https://evil.example/mcp", ["x.example"], "not declared in egress_hosts"),
        ("https://10.0.0.5/mcp", ["10.0.0.5"], "private"),
        ("https://127.0.0.1/mcp", ["127.0.0.1"], "private"),
        ("https://[::ffff:169.254.169.254]/", ["::ffff:169.254.169.254"], "metadata endpoint"),
        ("http://x.example/mcp", ["x.example"], "must use https"),
        ("https://user:pw@x.example/mcp", ["x.example"], "credentials in the URL"),
    ],
)
def test_ssrf_manifests_refused(url: str, hosts: list[str], expect: str) -> None:
    found = " ".join(problems(manifest(url=url, egress_hosts=hosts)))
    assert expect in found


@pytest.mark.req("REG-011")
def test_private_network_only_for_non_third_party() -> None:
    internal = manifest(
        url="http://10.0.0.5/mcp",
        egress_hosts=["10.0.0.5"],
        hosting="internal",
        private_network=True,
    )
    assert problems(internal) == []
    third = manifest(url="https://10.0.0.5/mcp", egress_hosts=["10.0.0.5"], private_network=True)
    assert any("not allowed for third-party-remote" in p for p in problems(third))
    # Link-local stays blocked even for internal servers.
    imds = manifest(
        url="http://169.254.169.254/",
        egress_hosts=["169.254.169.254"],
        hosting="internal",
        private_network=True,
    )
    assert any("metadata endpoint" in p for p in problems(imds))


@pytest.mark.req("SEC-006")
def test_duplicate_alias_refused(tmp_path: Path) -> None:
    root = write_registry(tmp_path, {"a": manifest(), "b": manifest()}, {})
    with pytest.raises(RegistryError, match="duplicate server alias"):
        load_registry(root, {})


def test_cross_file_references_checked(tmp_path: Path) -> None:
    root = write_registry(
        tmp_path,
        {"x": manifest(test_agents=["ghost"])},
        {"a": {"name": "a", "owner": "o", "client_id_env": "A_ID", "grants": [{"server": "nope"}]}},
    )
    with pytest.raises(RegistryError) as exc:
        load_registry(root, {})
    found = " ".join(exc.value.problems)
    assert "unknown server 'nope'" in found and "unknown test agent 'ghost'" in found


def test_agent_schema_enforced(tmp_path: Path) -> None:
    root = write_registry(tmp_path, {"x": manifest()}, {"a": {"name": "A B", "owner": "o"}})
    with pytest.raises(RegistryError) as exc:
        load_registry(root, {})
    assert any("a.yaml" in p for p in exc.value.problems)


def test_cli_manifest_validate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["manifest", "validate", "--registry-dir", str(ROOT / "registry")]) == 0
    root = write_registry(tmp_path, {"x": manifest(url="https://169.254.169.254/")}, {})
    bad = str(root / "servers" / "x.yaml")
    assert main(["manifest", "validate", "--registry-dir", str(root), bad]) == 1
    assert "metadata endpoint" in capsys.readouterr().err


@pytest.mark.req("REG-011")
def test_approved_third_party_requires_pins() -> None:
    doc = manifest()
    del doc["_meta"][NS]["pinned_tools"]
    assert any("pinned_tools is required" in p for p in problems(doc))
    sandbox = manifest(lifecycle="sandbox")
    del sandbox["_meta"][NS]["pinned_tools"]
    assert problems(sandbox) == []
    bad_hash = manifest(pinned_tools={"t": "not-a-sha256"})
    assert any("pinned_tools" in p for p in problems(bad_hash))


@pytest.mark.req("POL-005")
@pytest.mark.req("POL-006")
def test_limits_block() -> None:
    ok = manifest(
        limits={
            "rate_per_agent": "60/min",
            "timeout_seconds": 10,
            "tools": {"search": {"rate_per_agent": "5/s", "max_response_bytes": 1000}},
        }
    )
    assert problems(ok) == []
    for bad in (
        {"rate_per_agent": "60 per minute"},
        {"timeout_seconds": 0},
        {"tools": {"t": {"retries": 3}}},
        {"burst": 5},
    ):
        assert problems(manifest(limits=bad)), bad


def test_payment_hold_agent_reaches_only_the_two_read_only_minibank_servers() -> None:
    env = {"MCPGW_AGENT_PAYMENT_HOLD_CLIENT_ID": "hold"}
    agent = load_registry(ROOT / "registry", env).agent_for("hold")
    assert agent is not None and not agent.on_behalf_of
    assert {g.server for g in agent.grants} == {"minibank-mcp-l2", "minibank-policy-mcp"}
