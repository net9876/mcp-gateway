"""File registry: repo manifests load; invalid manifests are refused."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcpgw.registry.static import RegistryError, load_registry

ROOT = Path(__file__).resolve().parents[2]


def test_repo_manifests_load_with_env_client_ids() -> None:
    env = {"MCPGW_AGENT_SAMPLE_LAB_CLIENT_ID": "a", "MCPGW_AGENT_NOACCESS_LAB_CLIENT_ID": "b"}
    reg = load_registry(ROOT / "registry", env)
    assert {"mslearn", "everything"} <= set(reg.servers)
    assert reg.agent_for("a") is not None and reg.agent_for("a").name == "agent-sample-lab"  # type: ignore[union-attr]
    data = reg.to_policy_data()
    assert data["agents"]["agent-sample-lab"]["grants"]["mslearn"] == {"allow_destructive": False}


def test_agents_without_configured_client_id_are_skipped() -> None:
    reg = load_registry(ROOT / "registry", {})
    assert reg.agents_by_client_id == {}


@pytest.mark.req("SEC-003")
def test_server_without_allowed_hosts_refused(tmp_path: Path) -> None:
    (tmp_path / "servers").mkdir()
    (tmp_path / "agents").mkdir()
    (tmp_path / "servers" / "x.yaml").write_text("alias: x\nurl: https://x.example/mcp\n")
    with pytest.raises(RegistryError, match="allowed_hosts"):
        load_registry(tmp_path, {})


@pytest.mark.req("SEC-006")
def test_duplicate_alias_refused(tmp_path: Path) -> None:
    (tmp_path / "servers").mkdir()
    (tmp_path / "agents").mkdir()
    for n in ("a", "b"):
        (tmp_path / "servers" / f"{n}.yaml").write_text(
            "alias: same\nurl: https://x.example/mcp\nallowed_hosts: [x.example]\n"
        )
    with pytest.raises(RegistryError, match="duplicate"):
        load_registry(tmp_path, {})
