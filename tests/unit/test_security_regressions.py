"""Security regression tests (NFR-TEST-003): one guard per SEC requirement that had none.

The behaviour tests run the in-process gateway. The configuration tests read the files
that carry a control (image definitions, Terraform, workflows), so a change that removes
the control fails CI instead of passing review unnoticed. ``test_every_r1_sec_requirement
_has_tests`` keeps the set complete as requirements are added.
"""

from __future__ import annotations

import dataclasses
import re
import uuid
from pathlib import Path

import pytest

from mcpgw.credentials.store import EnvSecretStore, SecretCache
from mcpgw.registry.static import Agent, Grant, Registry
from tests.conftest import SAMPLE_CLIENT_ID, Harness, Issuer, make_registry, running_gateway
from tests.unit.test_sessions import ACCEPT, LIST, open_session

pytestmark = pytest.mark.anyio
ROOT = Path(__file__).resolve().parents[2]


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


# --- SEC-001 confused deputy ---------------------------------------------------------------


def two_credentialed_servers() -> Registry:
    """Two upstreams on one host, each with its own credential; `X-Which` tells them apart."""
    reg = make_registry()
    base = reg.servers["mslearn"]
    reg.servers["mslearn"] = dataclasses.replace(
        base, credential={"mode": "bearer", "secret": "cred-a"}, headers={"X-Which": "a"}
    )
    reg.servers["docs"] = dataclasses.replace(
        base,
        alias="docs",
        credential={"mode": "api-key", "secret": "cred-b", "header": "X-Api-Key"},
        headers={"X-Which": "b"},
    )
    reg.servers["open"] = dataclasses.replace(base, alias="open", headers={"X-Which": "c"})
    agent = reg.agents_by_client_id[SAMPLE_CLIENT_ID]
    reg.agents_by_client_id[SAMPLE_CLIENT_ID] = Agent(
        name=agent.name,
        client_id=agent.client_id,
        owner=agent.owner,
        grants=(Grant("mslearn"), Grant("docs"), Grant("open")),
    )
    return reg


@pytest.mark.req("SEC-001")
async def test_each_upstream_gets_only_its_own_credential(issuer: Issuer) -> None:
    a, b = f"value-a-{uuid.uuid4().hex}", f"value-b-{uuid.uuid4().hex}"
    secrets = SecretCache(EnvSecretStore({"MCPGW_SECRET_CRED_A": a, "MCPGW_SECRET_CRED_B": b}))
    async with running_gateway(issuer, registry=two_credentialed_servers(), secrets=secrets) as gw:
        async with gw.client(issuer.token()) as c:
            await c.list_tools()
            for alias in ("mslearn", "docs", "open"):
                await c.call_tool(f"{alias}.microsoft_docs_search", {"query": alias})
        seen = gw.upstream.seen_headers
    by = {w: [h for h in seen if h.get("x-which") == w] for w in "abc"}
    assert all(by.values())
    for h in by["a"]:
        assert h["authorization"] == f"Bearer {a}" and b not in str(h)
    for h in by["b"]:
        assert h["x-api-key"] == b and "authorization" not in h and a not in str(h)
    for h in by["c"]:  # a server without a credential gets none of the others'
        assert "authorization" not in h and "x-api-key" not in h
        assert a not in str(h) and b not in str(h)


# --- SEC-002 token passthrough and leakage --------------------------------------------------


@pytest.mark.req("SEC-002")
async def test_token_in_the_url_is_not_accepted_or_recorded(gw: Harness, issuer: Issuer) -> None:
    token = issuer.token()
    async with gw.http() as http:
        r = await http.post(f"/mcp?access_token={token}", json=LIST, headers=ACCEPT)
    assert r.status_code == 401
    assert token not in r.text
    assert not any(token in e.to_json() for e in gw.audit.events)


# --- SEC-007 session hijacking --------------------------------------------------------------


@pytest.mark.req("SEC-007")
async def test_session_ids_are_random_and_never_authenticate(gw: Harness, issuer: Issuer) -> None:
    token = issuer.token()
    ids = {await open_session(gw, token) for _ in range(5)}
    assert len(ids) == 5
    for sid in ids:  # secrets.token_urlsafe(32): 256 bits, URL-safe alphabet
        assert re.fullmatch(r"[A-Za-z0-9_-]{43,}", sid)
    sid = next(iter(ids))
    async with gw.http() as http:  # the session ID alone, no bearer token
        r = await http.post("/mcp", json=LIST, headers={**ACCEPT, "Mcp-Session-Id": sid})
    assert r.status_code == 401
    async with gw.http("not-a-token") as http:
        r = await http.post("/mcp", json=LIST, headers={**ACCEPT, "Mcp-Session-Id": sid})
    assert r.status_code == 401


# --- SEC-008 stdio sandbox (configuration) --------------------------------------------------


def final_stage(dockerfile: str) -> str:
    return re.split(r"(?m)^FROM\s", dockerfile)[-1]


@pytest.mark.req("SEC-008")
@pytest.mark.parametrize(
    "dockerfile",
    [
        "docker/stdio-host.Dockerfile",
        "docker/everything.Dockerfile",
        "docker/minibank-mcp-l2.Dockerfile",
        "docker/minibank-policy-mcp.Dockerfile",
    ],
)
def test_server_images_run_as_non_root(dockerfile: str) -> None:
    users = re.findall(r"(?m)^USER\s+(\S+)", final_stage(read(dockerfile)))
    assert users, f"{dockerfile}: final stage sets no USER"
    assert users[-1] not in ("root", "0", "0:0") and not users[-1].startswith("0:")


@pytest.mark.req("SEC-008")
@pytest.mark.parametrize("job", ["stdio-host", "everything", "minibank"])
def test_server_smoke_runs_read_only_without_capabilities(job: str) -> None:
    wf = read(".github/workflows/build-image.yml")
    found = re.search(rf"(?ms)^  {job}:\n(.*?)(?=^  [\w-]+:\n|\Z)", wf)
    assert found, f"build-image.yml has no {job} job"
    for flag in ("--read-only", "--cap-drop ALL", "--security-opt no-new-privileges"):
        assert flag in found.group(1), f"{job} smoke test lost {flag}"


@pytest.mark.req("SEC-008")
def test_stdio_host_identity_can_only_pull_images() -> None:
    tf = read("infra/terraform/modules/lab_platform/main.tf")
    blocks = re.findall(r'resource "azurerm_role_assignment" "\w+" \{.*?\n\}', tf, re.S)
    roles = [
        re.search(r'role_definition_name\s*=\s*"([^"]+)"', b)
        for b in blocks
        if "azurerm_user_assigned_identity.stdio.principal_id" in b
    ]
    assert [m.group(1) for m in roles if m] == ["AcrPull"]
    app = tf.split('resource "azurerm_container_app" "everything_stdio"', 1)[1].split("\n}\n", 1)[0]
    assert "external_enabled = false" in app  # reachable only inside the environment
    assert "volume" not in app and "secret" not in app  # no mounts, no secrets


# --- SEC-009 supply chain (configuration) ---------------------------------------------------


@pytest.mark.req("SEC-009")
def test_every_image_is_scanned_and_gets_an_sbom() -> None:
    wf = read(".github/workflows/build-image.yml")
    tags = re.findall(r"(?m)^\s+tags:\s+(.+:ci)\s*$", wf)
    assert len(tags) == 4  # gateway, stdio host, everything, the MiniBank matrix
    for tag in tags:
        scans = re.findall(rf"image-ref: {re.escape(tag)}\n((?:\s+[\w-]+: .+\n)+)", wf + "\n")
        blocking = [s for s in scans if 'exit-code: "1"' in s and "CRITICAL" in s]
        sbom = [s for s in scans if "format: cyclonedx" in s]
        assert blocking, f"{tag}: no blocking CRITICAL vulnerability scan"
        assert sbom, f"{tag}: no SBOM"


@pytest.mark.req("SEC-009")
def test_deploy_verifies_signatures_before_rolling_out() -> None:
    wf = read(".github/workflows/deploy-lab.yml")
    sign, verify = wf.find("cosign sign "), wf.find("cosign verify ")
    rollout = wf.find("az containerapp update")
    assert -1 < sign < verify < rollout
    assert "--certificate-identity" in wf and "--certificate-oidc-issuer" in wf
    roll = wf[rollout:].split("- name:", 1)[0]
    assert '--image "${mcpgw}"' in roll and ":$TAG" not in roll  # verified digests only


# --- NFR-TEST-003: every R1 SEC requirement has a test --------------------------------------

R2_ONLY = {"SEC-005", "SEC-011", "SEC-012", "SEC-013"}


@pytest.mark.req("NFR-TEST-003")
def test_every_r1_sec_requirement_has_tests() -> None:
    rows = re.findall(
        r"(?m)^\| (SEC-\d{3}) \|.*\| (?:M|S|C) \| ([^|]+) \|\s*$", read("docs/requirements.md")
    )
    assert rows, "no SEC rows found in docs/requirements.md"
    r1 = {rid for rid, release in rows if "R1" in release}
    assert {rid for rid, _ in rows} - r1 == R2_ONLY, "R2-only SEC set changed: update R2_ONLY"
    covered = set(re.findall(r"(?m)^\| (SEC-\d{3}) \|", read("docs/traceability.md")))
    assert r1 - covered == set(), f"R1 SEC requirements without tests: {sorted(r1 - covered)}"
