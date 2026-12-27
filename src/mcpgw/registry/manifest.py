"""Server manifests: official ``server.json`` plus the gateway governance block (REG-001, REG-003).

A manifest lives in ``registry/servers/<alias>.yaml`` (or ``.json``). The governance block
sits in ``_meta[<governance namespace>]``; the namespace is configuration (DEC-05), default
``io.github.net9876.mcpgw/gateway``.

Validation is in two steps: JSON Schema (structure), then semantic rules that a schema
cannot express (egress and SSRF checks, SEC-003 / REG-011).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

import yaml
from jsonschema import Draft202012Validator

from mcpgw.dataplane.netpolicy import check_host

DEFAULT_NAMESPACE = "io.github.net9876.mcpgw/gateway"
MANIFEST_SUFFIXES = (".yaml", ".yml", ".json")


class ManifestError(ValueError):
    """A manifest is invalid. ``problems`` lists every issue found."""

    def __init__(self, source: str, problems: list[str]):
        self.source = source
        self.problems = problems
        super().__init__(f"{source}: " + "; ".join(problems))


@cache
def schema(name: str) -> Draft202012Validator:
    text = (
        resources.files("mcpgw.registry")
        .joinpath("schemas", f"{name}.schema.json")
        .read_text(encoding="utf-8")
    )
    doc = json.loads(text)
    Draft202012Validator.check_schema(doc)
    return Draft202012Validator(doc)


def read_document(path: Path) -> Mapping[str, Any]:
    text = path.read_text(encoding="utf-8")
    doc: object = json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
    if not isinstance(doc, Mapping):
        raise ManifestError(path.name, ["expected a mapping at top level"])
    return cast(Mapping[str, Any], doc)


def _schema_problems(validator: Draft202012Validator, doc: Any, prefix: str = "") -> list[str]:
    out: list[str] = []
    for err in sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path)):
        where = "/".join(str(p) for p in err.absolute_path)
        out.append(f"{prefix}{where or '(root)'}: {err.message}")
    return out


def governance(doc: Mapping[str, Any], namespace: str) -> Mapping[str, Any] | None:
    meta = doc.get("_meta")
    if not isinstance(meta, Mapping):
        return None
    block = cast(Mapping[str, Any], meta).get(namespace)
    return cast(Mapping[str, Any], block) if isinstance(block, Mapping) else None


def validate_server(
    doc: Mapping[str, Any], *, namespace: str, source: str, require_pins: bool = True
) -> None:
    """Raise ManifestError listing every structural and semantic problem."""
    problems = _schema_problems(schema("server-manifest"), doc)
    gov = governance(doc, namespace)
    if gov is None:
        problems.append(f"_meta: missing governance block '{namespace}'")
    else:
        problems += _schema_problems(schema("gateway-meta"), gov, prefix=f"_meta/{namespace}/")
    if problems:
        raise ManifestError(source, problems)
    assert gov is not None
    problems += _egress_problems(doc, gov)
    problems += _header_problems(gov)
    dlp_request = (gov.get("dlp") or {}).get("request")
    if gov["hosting"] == "third-party-remote" and dlp_request in ("log", "off"):
        problems.append(
            f"dlp.request '{dlp_request}' is not allowed for third-party-remote servers: "
            "arguments with secrets or card numbers must not leave (SEC-010)"
        )
    if (gov.get("credential") or {}).get("mode") == "obo":
        if gov["hosting"] != "internal":
            problems.append("credential.mode 'obo' sends a user's token: internal servers only")
        if not gov.get("user_roles"):
            problems.append("credential.mode 'obo' needs user_roles: it is never called app-only")
    if (
        require_pins
        and gov["hosting"] == "third-party-remote"
        and gov["lifecycle"] in ("approved", "deprecated")
        and "pinned_tools" not in gov
    ):
        problems.append(
            "pinned_tools is required for approved third-party servers (REG-011, LIFE-002); "
            "generate it with: mcpgw probe <alias> --pins"
        )
    if problems:
        raise ManifestError(source, problems)


# Headers the gateway owns: never set statically (credentials go through ``credential``).
RESERVED_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "host",
        "content-length",
        "content-type",
        "accept",
        "transfer-encoding",
        "connection",
    }
)


def _header_problems(gov: Mapping[str, Any]) -> list[str]:
    """IDN-003 / SEC-002: no credentials or protocol headers in upstream_headers."""
    out: list[str] = []
    cred_header = str((gov.get("credential") or {}).get("header", "")).lower()
    for name in gov.get("upstream_headers") or {}:
        low = str(name).lower()
        if (
            low in RESERVED_HEADERS
            or (low.startswith("mcp-"))
            or (cred_header and low == cred_header)
        ):
            out.append(
                f"upstream_headers: {name} is reserved; credentials belong in 'credential' "
                "(IDN-003)"
            )
    return out


def _egress_problems(doc: Mapping[str, Any], gov: Mapping[str, Any]) -> list[str]:
    """SEC-003 / REG-011: every remote must target a declared, permitted host."""
    out: list[str] = []
    private = bool(gov.get("private_network", False))
    hosting = gov["hosting"]
    if private and hosting == "third-party-remote":
        out.append("private_network is not allowed for third-party-remote servers (REG-011)")
        private = False
    declared = {str(h).lower().rstrip(".") for h in gov["egress_hosts"]}
    for h in sorted(declared):
        if reason := check_host(h, private_network=private):
            out.append(f"egress_hosts: {reason} (SEC-003)")
    for i, remote in enumerate(cast(list[Mapping[str, Any]], doc["remotes"])):
        url = urlsplit(str(remote["url"]))
        host = (url.hostname or "").lower().rstrip(".")
        if not host:
            out.append(f"remotes/{i}/url: no host")
            continue
        if "{" in str(remote["url"]):
            out.append(f"remotes/{i}/url: URL variables are not supported by the gateway")
        if url.username or url.password:
            out.append(f"remotes/{i}/url: credentials in the URL are not allowed")
        if url.scheme != "https" and not private:
            out.append(f"remotes/{i}/url: must use https unless the server is private_network")
        if reason := check_host(host, private_network=private):
            out.append(f"remotes/{i}/url: {reason} (SEC-003)")
        if host not in declared:
            out.append(f"remotes/{i}/url: host '{host}' is not declared in egress_hosts (SEC-003)")
    return out


def validate_agent(doc: Mapping[str, Any], *, source: str) -> None:
    if problems := _schema_problems(schema("agent"), doc):
        raise ManifestError(source, problems)
