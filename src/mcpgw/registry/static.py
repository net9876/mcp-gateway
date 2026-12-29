"""File-based registry: the Git manifests under ``registry/`` (REG-001).

Reads ``registry/servers/*`` (server.json + governance block, see ``manifest.py``) and
``registry/agents/*``. The database (M2) is rebuilt from the same manifests (DEC-08); the
in-memory models below are the contract the data plane uses either way.

Agent client IDs are tenant-specific, so manifests may reference them indirectly with
``client_id_env`` (the name of an environment variable) to keep the repo publish-safe.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from mcpgw.registry.manifest import (
    DEFAULT_NAMESPACE,
    MANIFEST_SUFFIXES,
    ManifestError,
    governance,
    read_document,
    validate_agent,
    validate_server,
)

ServerState = Literal[
    "draft", "sandbox", "pending-approval", "approved", "deprecated", "retired", "suspended"
]


class RegistryError(ValueError):
    """The registry is invalid. ``problems`` lists every issue, prefixed with its file."""

    def __init__(self, problems: list[str]):
        self.problems = problems
        super().__init__("; ".join(problems))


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
    # IDN-005 / AUZ-005: app roles whose users may use this server (signed in through a
    # host, or through an agent acting for them). Empty = no user access.
    user_roles: frozenset[str] = frozenset()
    description: str = ""
    name: str = ""  # server.json reverse-DNS name
    version: str = ""
    private_network: bool = False
    # tool name -> approved definition hash; None = the manifest pins nothing (LIFE-002)
    pinned_tools: dict[str, str] | None = None
    limits: dict[str, Any] | None = None  # POL-005/006 overrides, see dataplane/limits.py
    credential: dict[str, str] | None = None  # IDN-003: mode, secret name, header
    headers: dict[str, str] | None = None  # static upstream_headers
    dlp: dict[str, str] | None = None  # SEC-010 actions: {"request": ..., "response": ...}
    # PROTO-005: "sse" = legacy HTTP+SSE (2024-11-05), deprecated, used only when the
    # server has no streamable-http remote.
    transport: str = "streamable-http"

    @property
    def user_identity(self) -> bool:
        """The upstream is called with the signed-in user's token (credential mode obo)."""
        return (self.credential or {}).get("mode") == "obo"


UPSTREAM_TRANSPORTS = ("streamable-http", "sse")  # preference order


def pick_remote(remotes: list[tuple[str, str]]) -> tuple[str, str] | None:
    """The (transport, url) the gateway uses: Streamable HTTP when offered, else SSE."""
    for transport in UPSTREAM_TRANSPORTS:
        for kind, url in remotes:
            if kind == transport:
                return kind, url
    return None


@dataclass(frozen=True, slots=True)
class Grant:
    server: str
    allow_destructive: bool = False
    # AUZ-003: upstream tool names the grant covers; None = every tool of the server.
    tools: tuple[str, ...] | None = None

    def to_doc(self) -> dict[str, Any]:
        """The grant as policy data and audit state. ``tools`` only when restricted."""
        doc: dict[str, Any] = {"allow_destructive": self.allow_destructive}
        if self.tools is not None:
            doc["tools"] = sorted(self.tools)
        return doc


def grant_from(doc: Mapping[str, Any]) -> Grant:
    """One entry of an agent manifest's ``grants`` list."""
    tools = doc.get("tools")
    return Grant(
        server=str(doc["server"]),
        allow_destructive=bool(doc.get("allow_destructive", False)),
        tools=tuple(sorted(str(t) for t in tools)) if tools is not None else None,
    )


@dataclass(frozen=True, slots=True)
class Agent:
    name: str
    client_id: str
    owner: str
    purpose: str = ""
    grants: tuple[Grant, ...] = ()
    # IDN-007: the agent may act for a signed-in user (delegated token, e.g. Entra OBO).
    on_behalf_of: bool = False
    # ADR 0018: refused without a user and without signed limits from the A2A gateway.
    requires_delegation: bool = False
    # ADR 0019: and those limits must be a task grant, checked with the A2A gateway per call.
    requires_grant: bool = False


@dataclass(slots=True)
class Registry:
    servers: dict[str, UpstreamServer] = field(default_factory=dict[str, UpstreamServer])
    agents_by_client_id: dict[str, Agent] = field(default_factory=dict[str, Agent])
    # Active kill-switch entries (LIFE-003): ("server", alias), ("tool", "alias.tool"),
    # ("agent", name). Only the database-backed registry has any.
    suspensions: frozenset[tuple[str, str]] = frozenset()

    def suspended(self, kind: str, target: str) -> bool:
        return (kind, target) in self.suspensions

    def agent_for(self, client_id: str) -> Agent | None:
        return self.agents_by_client_id.get(client_id)

    def to_policy_data(self) -> dict[str, Any]:
        """Document pushed to OPA as ``data.mcpgw.registry`` (PEP/PDP contract)."""
        return {
            "agents": {
                a.name: {
                    "owner": a.owner,
                    "on_behalf_of": a.on_behalf_of,
                    "grants": {g.server: g.to_doc() for g in a.grants},
                }
                for a in self.agents_by_client_id.values()
            },
            "servers": {
                s.alias: {
                    "state": s.state,
                    "tier": s.tier,
                    "test_agents": sorted(s.test_agents),
                    "user_roles": sorted(s.user_roles),
                }
                for s in self.servers.values()
            },
        }


def _files(folder: Path) -> list[Path]:
    return sorted(p for p in folder.glob("*") if p.suffix in MANIFEST_SUFFIXES)


def load_server(
    path: Path, *, namespace: str = DEFAULT_NAMESPACE, strict: bool = True
) -> UpstreamServer:
    """``strict=False`` skips the pinning rule so an unpinned manifest can be probed."""
    doc = read_document(path)
    validate_server(doc, namespace=namespace, source=path.name, require_pins=strict)
    gov = governance(doc, namespace)
    assert gov is not None
    remote = pick_remote([(str(r["type"]), str(r["url"])) for r in doc["remotes"]])
    if remote is None:
        raise ManifestError(path.name, ["remotes: no streamable-http or sse remote"])
    return UpstreamServer(
        alias=str(gov["alias"]),
        url=remote[1],
        transport=remote[0],
        state=gov["lifecycle"],
        tier=str(gov["tier"]),
        hosting=str(gov["hosting"]),
        allowed_hosts=tuple(str(h).lower().rstrip(".") for h in gov["egress_hosts"]),
        destructive_tools=frozenset(gov.get("destructive_tools", [])),
        test_agents=frozenset(gov.get("test_agents", [])),
        user_roles=frozenset(gov.get("user_roles", [])),
        description=str(doc["description"]),
        name=str(doc["name"]),
        version=str(doc["version"]),
        private_network=bool(gov.get("private_network", False)),
        pinned_tools=dict(gov["pinned_tools"]) if "pinned_tools" in gov else None,
        limits=dict(gov["limits"]) if "limits" in gov else None,
        credential=dict(gov["credential"]) if "credential" in gov else None,
        headers=dict(gov["upstream_headers"]) if "upstream_headers" in gov else None,
        dlp=dict(gov["dlp"]) if "dlp" in gov else None,
    )


def _agent_from(doc: Mapping[str, Any], env: Mapping[str, str]) -> tuple[str, Agent | None]:
    name = str(doc["name"])
    client_id = doc.get("client_id") or env.get(str(doc.get("client_id_env", "")))
    if not client_id:
        return name, None
    grants = tuple(grant_from(g) for g in doc.get("grants", []))
    return name, Agent(
        name=name,
        client_id=str(client_id),
        owner=str(doc["owner"]),
        purpose=str(doc.get("purpose", "")),
        grants=grants,
        on_behalf_of=bool(doc.get("on_behalf_of", False)),
        requires_delegation=bool(doc.get("requires_delegation", False)),
        requires_grant=bool(doc.get("requires_grant", False)),
    )


def load_registry(
    root: Path,
    env: Mapping[str, str] | None = None,
    *,
    namespace: str = DEFAULT_NAMESPACE,
    strict: bool = True,
) -> Registry:
    """Load and cross-check every manifest; raise RegistryError listing all problems.

    Agents whose client ID is not configured in this deployment are validated but skipped.
    """
    env = os.environ if env is None else env
    reg = Registry()
    problems: list[str] = []
    names: dict[str, str] = {}
    for p in _files(root / "servers"):
        try:
            s = load_server(p, namespace=namespace, strict=strict)
        except ManifestError as exc:
            problems += [f"{exc.source}: {m}" for m in exc.problems]
            continue
        if s.alias in reg.servers:
            problems.append(f"{p.name}: duplicate server alias '{s.alias}' (SEC-006)")
        elif s.name in names:
            problems.append(f"{p.name}: server name '{s.name}' already used by {names[s.name]}")
        else:
            reg.servers[s.alias] = s
            names[s.name] = p.name
    agent_names: set[str] = set()
    grants_seen: list[tuple[str, str]] = []
    for p in _files(root / "agents"):
        try:
            doc = read_document(p)
            validate_agent(doc, source=p.name)
        except ManifestError as exc:
            problems += [f"{exc.source}: {m}" for m in exc.problems]
            continue
        name, agent = _agent_from(doc, env)
        if name in agent_names:
            problems.append(f"{p.name}: duplicate agent '{name}'")
            continue
        agent_names.add(name)
        grants_seen += [(p.name, str(g["server"])) for g in doc.get("grants", [])]
        if agent is None:
            continue
        if agent.client_id in reg.agents_by_client_id:
            problems.append(f"{p.name}: client ID already used by another agent")
            continue
        reg.agents_by_client_id[agent.client_id] = agent
    if not problems:
        problems += [
            f"{src}: grant for unknown server '{srv}'"
            for src, srv in grants_seen
            if srv not in reg.servers
        ]
        problems += [
            f"server '{s.alias}': unknown test agent '{t}'"
            for s in reg.servers.values()
            for t in sorted(s.test_agents)
            if t not in agent_names
        ]
    if problems:
        raise RegistryError(problems)
    return reg
