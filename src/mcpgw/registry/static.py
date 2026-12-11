"""Static, file-based registry for M1.

Reads ``registry/servers/*.yaml`` and ``registry/agents/*.yaml``. M2 replaces this with
PostgreSQL rebuilt from the same Git manifests; the in-memory models below are the
contract the data plane uses either way.

Agent client IDs are tenant-specific, so manifests may reference them indirectly with
``client_id_env`` (the name of an environment variable) to keep the repo publish-safe.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

ServerState = Literal[
    "draft", "sandbox", "pending-approval", "approved", "deprecated", "retired", "suspended"
]


class RegistryError(ValueError):
    """A manifest is invalid."""


@dataclass(frozen=True, slots=True)
class UpstreamServer:
    alias: str
    url: str
    state: ServerState
    tier: str
    hosting: str
    allowed_hosts: tuple[str, ...]
    destructive_tools: frozenset[str] = frozenset()
    test_agents: frozenset[str] = frozenset()
    description: str = ""


@dataclass(frozen=True, slots=True)
class Grant:
    server: str
    allow_destructive: bool = False


@dataclass(frozen=True, slots=True)
class Agent:
    name: str
    client_id: str
    owner: str
    purpose: str = ""
    grants: tuple[Grant, ...] = ()


@dataclass(slots=True)
class Registry:
    servers: dict[str, UpstreamServer] = field(default_factory=dict[str, UpstreamServer])
    agents_by_client_id: dict[str, Agent] = field(default_factory=dict[str, Agent])

    def agent_for(self, client_id: str) -> Agent | None:
        return self.agents_by_client_id.get(client_id)

    def to_policy_data(self) -> dict[str, Any]:
        """Document pushed to OPA as ``data.mcpgw.registry`` (PEP/PDP contract)."""
        return {
            "agents": {
                a.name: {
                    "owner": a.owner,
                    "grants": {
                        g.server: {"allow_destructive": g.allow_destructive} for g in a.grants
                    },
                }
                for a in self.agents_by_client_id.values()
            },
            "servers": {
                s.alias: {"state": s.state, "tier": s.tier, "test_agents": sorted(s.test_agents)}
                for s in self.servers.values()
            },
        }


def _req(doc: Mapping[str, Any], key: str, path: Path) -> Any:
    if key not in doc or doc[key] in (None, ""):
        raise RegistryError(f"{path.name}: missing required field '{key}'")
    return doc[key]


def _load_yaml(path: Path) -> Mapping[str, Any]:
    with path.open(encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    if not isinstance(doc, Mapping):
        raise RegistryError(f"{path.name}: expected a mapping at top level")
    return doc  # type: ignore[return-value]


def load_server(path: Path) -> UpstreamServer:
    doc = _load_yaml(path)
    alias = str(_req(doc, "alias", path))
    if not alias.replace("-", "").replace("_", "").isalnum() or "." in alias:
        raise RegistryError(f"{path.name}: alias must be alphanumeric with - or _")
    hosts = tuple(str(h).lower() for h in doc.get("allowed_hosts", []))
    if not hosts:
        raise RegistryError(f"{path.name}: allowed_hosts must list at least one host (SEC-003)")
    return UpstreamServer(
        alias=alias,
        url=str(_req(doc, "url", path)),
        state=doc.get("state", "draft"),
        tier=str(doc.get("tier", "T2")),
        hosting=str(doc.get("hosting", "third-party-remote")),
        allowed_hosts=hosts,
        destructive_tools=frozenset(doc.get("destructive_tools", [])),
        test_agents=frozenset(doc.get("test_agents", [])),
        description=str(doc.get("description", "")),
    )


def load_agent(path: Path, env: Mapping[str, str]) -> Agent | None:
    """Return the agent, or None when its client ID is not configured in this deployment."""
    doc = _load_yaml(path)
    name = str(_req(doc, "name", path))
    client_id = doc.get("client_id")
    if not client_id and doc.get("client_id_env"):
        client_id = env.get(str(doc["client_id_env"]))
    if not client_id:
        return None
    grants = tuple(
        Grant(server=str(g["server"]), allow_destructive=bool(g.get("allow_destructive", False)))
        for g in doc.get("grants", [])
    )
    return Agent(
        name=name,
        client_id=str(client_id),
        owner=str(_req(doc, "owner", path)),
        purpose=str(doc.get("purpose", "")),
        grants=grants,
    )


def load_registry(root: Path, env: Mapping[str, str] | None = None) -> Registry:
    env = os.environ if env is None else env
    reg = Registry()
    for p in sorted((root / "servers").glob("*.yaml")):
        s = load_server(p)
        if s.alias in reg.servers:
            raise RegistryError(f"duplicate server alias '{s.alias}' (SEC-006)")
        reg.servers[s.alias] = s
    names: set[str] = set()
    for p in sorted((root / "agents").glob("*.yaml")):
        a = load_agent(p, env)
        if a is None:
            continue
        if a.name in names or a.client_id in reg.agents_by_client_id:
            raise RegistryError(f"duplicate agent '{a.name}'")
        names.add(a.name)
        reg.agents_by_client_id[a.client_id] = a
    return reg
