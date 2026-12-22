"""DLP, R1 subset (SEC-010): secrets and card numbers in tool arguments and results.

Credential-shaped test values are assembled at run time, so no literal token sits in the
repository for secret scanners to trip on.
"""

from __future__ import annotations

import dataclasses
import json
import shutil
import time
from pathlib import Path
from typing import Any

import pytest
import yaml
from mcp.shared.exceptions import MCPError

from mcpgw.dataplane import dlp
from mcpgw.registry.manifest import DEFAULT_NAMESPACE, ManifestError, validate_server
from mcpgw.registry.static import Registry, load_registry
from mcpgw.store.apply import apply_all
from mcpgw.store.db import make_engine, sessionmaker, transaction, upgrade
from mcpgw.store.read import load_registry_from_db
from tests.conftest import Harness, Issuer, make_registry, running_gateway

pytestmark = pytest.mark.anyio
ROOT = Path(__file__).resolve().parents[2]
SEARCH = "mslearn.microsoft_docs_search"

# Test card numbers published by the networks (Luhn-valid, not real accounts).
VISA = "4111 1111 1111 1111"
AMEX = "378282246310005"
MASTERCARD_2 = "2223-0031-2200-3222"


def github_token() -> str:
    return "ghp_" + "Ab1" * 12


def aws_key() -> str:
    return "AKIA" + "Q7" * 8


def private_key() -> str:
    dashes = "-" * 5
    return f"{dashes}BEGIN RSA PRIVATE KEY{dashes}\nMIIEow\n{dashes}END RSA PRIVATE KEY{dashes}"


def jwt() -> str:
    return "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0In0" + "." + "s" * 43


SECRETS = {
    "github_token": github_token,
    "aws_access_key_id": aws_key,
    "private_key": private_key,
    "jwt": jwt,
    "slack_token": lambda: "xoxb-" + "1234567890-abcdef",
    "google_api_key": lambda: "AIza" + "x" * 35,
    "stripe_secret_key": lambda: "sk_" + "live_" + "a1" * 12,
    "anthropic_api_key": lambda: "sk-" + "ant-" + "api03-" + "z" * 30,
    "openai_api_key": lambda: "sk-" + "proj-" + "y" * 30,
    "grafana_token": lambda: "glc" + "_" + "Z" * 40,
    "azure_storage_key": lambda: "AccountKey=" + "k" * 86 + "==",
    "azure_sas_signature": lambda: "https://a.blob.core.windows.net/c?sv=1&sig=" + "S" * 44,
    "connection_string_password": lambda: "Server=db;Password=" + "hunter2x" + ";",
}


# --- Scanner -----------------------------------------------------------------------------


@pytest.mark.req("SEC-010")
@pytest.mark.parametrize("text", [VISA, AMEX, MASTERCARD_2, "card:4111111111111111."])
def test_card_numbers_found(text: str) -> None:
    assert dlp.scan({"note": text}).rules == ["pan"]


@pytest.mark.req("SEC-010")
@pytest.mark.parametrize(
    "text",
    [
        "4111 1111 1111 1112",  # Luhn fails
        "1234567812345670",  # Luhn passes, no card network starts with 1
        "0000 0000 0000 0000",
        "order 2026-12-13 total 1234",
        "id 41111111111111111111111",  # part of a longer number
        "+1 555 0100 2233 4455",
    ],
)
def test_non_cards_ignored(text: str) -> None:
    assert dlp.scan(text).count == 0


@pytest.mark.req("SEC-010")
def test_digits_of_other_scripts() -> None:
    """Arabic-Indic and full-width digits are read as digits: no crash, and no way around."""
    assert dlp.scan("\u0664" * 16 + ", " + "\u0967 " * 20).count == 0
    for zero in (0x0660, 0xFF10):
        card = "".join(chr(zero + int(ch)) for ch in VISA.replace(" ", ""))
        assert dlp.redact(f"card {card}.")[0] == "card [REDACTED:pan]."


@pytest.mark.req("SEC-010")
def test_card_inside_a_longer_digit_run() -> None:
    redacted, found = dlp.redact(f"{VISA} 0423")
    assert found.rules == ["pan"]
    assert redacted == "[REDACTED:pan] 0423"


@pytest.mark.req("SEC-010")
@pytest.mark.parametrize("rule", sorted(SECRETS))
def test_secret_rules(rule: str) -> None:
    value = SECRETS[rule]()
    assert dlp.scan({"x": f"before {value} after"}).rules == [rule]


@pytest.mark.req("SEC-010")
def test_findings_name_rule_and_path_never_the_value() -> None:
    token = github_token()
    args = {"repo": "a/b", "auth": {"headers": [f"Bearer {token}"]}, "cards": [AMEX]}
    found = dlp.scan(args)
    assert [(f.rule, f.path) for f in found.findings] == [
        ("github_token", "/auth/headers/0"),
        ("pan", "/cards/0"),
    ]
    report = json.dumps(found.report("block"))
    assert token not in report and AMEX not in report


@pytest.mark.req("SEC-010")
def test_redaction_keeps_the_rest() -> None:
    doc = {"content": [{"type": "text", "text": f"key {aws_key()} card {VISA} end"}]}
    redacted, found = dlp.redact(doc)
    assert (
        redacted["content"][0]["text"] == "key [REDACTED:aws_access_key_id] card [REDACTED:pan] end"
    )
    assert found.count == 2
    assert doc["content"][0]["text"].startswith("key AKIA")  # the input is not changed


@pytest.mark.req("SEC-010")
def test_private_key_block_redacted_whole_or_from_its_begin_line() -> None:
    key = private_key()
    assert dlp.redact(f"a\n{key}\nb")[0] == "a\n[REDACTED:private_key]\nb"
    begin = key.splitlines()[0]
    assert dlp.redact(f"{begin}\ncut off")[0] == "[REDACTED:private_key]\ncut off"


def test_binary_payloads_not_scanned() -> None:
    assert dlp.scan({"type": "image", "data": VISA.replace(" ", ""), "mimeType": "x"}).count == 0


def test_json_pointer_escapes_and_caps() -> None:
    found = dlp.scan({"a/b~c": AMEX, "k" * 500: AMEX})
    assert found.findings[0].path == "/a~1b~0c"
    assert len(found.findings[1].path) == dlp.MAX_PATH
    many = dlp.scan([AMEX] * (dlp.MAX_REPORTED + 5))
    assert many.count == dlp.MAX_REPORTED + 5
    assert len(many.report("log")["findings"]) == dlp.MAX_REPORTED


def test_scan_time_stays_linear() -> None:
    """A large result of short digit groups or BEGIN lines must not stall the gateway."""
    for text in ("1 " * 500_000, "-----BEGIN PRIVATE KEY-----\n" * 20_000):
        t0 = time.perf_counter()
        dlp.scan(text)
        assert time.perf_counter() - t0 < 5.0


@pytest.mark.req("SEC-010")
def test_card_scan_cost_per_character() -> None:
    """The worst text found for the card matcher costs about as much as digits that cannot
    start a card. Checking each window digit by digit took ten times as much."""

    def cost(unit: str) -> float:
        text = unit * (200_000 // len(unit))
        runs: list[float] = []
        for _ in range(3):
            t0 = time.process_time()
            dlp.scan(text)
            runs.append(time.process_time() - t0)
        return min(runs)

    assert cost("3 8 ") < 4 * cost("1 ")


def test_actions_for_server() -> None:
    default = dlp.DlpActions()
    assert (default.request, default.response) == ("block", "redact")
    assert default.for_server(None) is default
    assert default.for_server({"response": "log"}) == dlp.DlpActions("block", "log")
    assert default.for_server({"request": "bogus"}).request == "block"


# --- Manifest and registry database ------------------------------------------------------


def manifest(hosting: str, **dlp_block: str) -> dict[str, Any]:
    gov: dict[str, Any] = {
        "alias": "x",
        "lifecycle": "approved",
        "tier": "T3",
        "hosting": hosting,
        "owner_team": "team-a",
        "egress_hosts": ["x.example"],
        "pinned_tools": {},
        "dlp": dlp_block,
    }
    return {
        "name": "com.example/x",
        "description": "Example",
        "version": "1.0.0",
        "remotes": [{"type": "streamable-http", "url": "https://x.example/mcp"}],
        "_meta": {DEFAULT_NAMESPACE: gov},
    }


def problems(doc: dict[str, Any]) -> list[str]:
    try:
        validate_server(doc, namespace=DEFAULT_NAMESPACE, source="t.yaml")
    except ManifestError as exc:
        return exc.problems
    return []


@pytest.mark.req("SEC-010")
def test_manifest_dlp_block() -> None:
    assert problems(manifest("internal", request="off", response="log")) == []
    assert problems(manifest("third-party-remote", request="block", response="block")) == []
    assert any(
        "dlp.request 'log'" in p for p in problems(manifest("third-party-remote", request="log"))
    )
    assert problems(manifest("internal", response="maybe"))


@pytest.mark.req("SEC-010")
async def test_dlp_survives_the_registry_database(tmp_path: Path) -> None:
    root = tmp_path / "registry"
    shutil.copytree(ROOT / "registry", root)
    path = root / "servers" / "everything.yaml"
    doc = yaml.safe_load(path.read_text())
    doc["_meta"][DEFAULT_NAMESPACE]["dlp"] = {"request": "log", "response": "block"}
    path.write_text(yaml.safe_dump(doc))
    engine = make_engine(f"sqlite+aiosqlite:///{tmp_path / 'reg.db'}")
    await upgrade(engine)
    db = sessionmaker(engine)
    async with transaction(db) as s:
        await apply_all(s, root, actor="test")
    async with db() as s:
        reg = await load_registry_from_db(s, {})
    await engine.dispose()
    assert reg.servers["everything"].dlp == {"request": "log", "response": "block"}
    assert reg.servers["everything"] == load_registry(root, {}).servers["everything"]


# --- Through the gateway -----------------------------------------------------------------


def with_dlp(**actions: str) -> Registry:
    reg = make_registry()
    reg.servers["mslearn"] = dataclasses.replace(reg.servers["mslearn"], dlp=actions)
    return reg


def calls(gw: Harness) -> list[Any]:
    return [e for e in gw.audit.events if e.method == "tools/call"]


@pytest.mark.req("SEC-010")
async def test_secret_in_arguments_is_blocked_before_the_upstream(
    gw: Harness, issuer: Issuer
) -> None:
    token = github_token()
    async with gw.client(issuer.token()) as c:
        with pytest.raises(MCPError) as exc:
            await c.call_tool(SEARCH, {"query": f"why does {token} fail"})
    err = exc.value
    assert err.code == -32003
    assert err.data["policy_id"] == "mcpgw.dlp_request"  # type: ignore[index]
    assert "github_token" in err.message and "/query" in err.message
    assert token not in err.message
    assert gw.upstream.calls == []
    [event] = calls(gw)
    assert (event.decision, event.policy_id, event.error_code) == (
        "deny",
        "mcpgw.dlp_request",
        "dlp_blocked",
    )
    assert event.detail["dlp"]["request"]["findings"] == [
        {"rule": "github_token", "path": "/query"}
    ]
    assert token not in event.to_json()
    assert "dlp" in event.detail["timing_ms"]
    m = gw.app.state.deps.metrics
    assert m.total("dlp", direction="request", rule="github_token", action="block") == 1


@pytest.mark.req("SEC-010")
async def test_card_number_in_result_is_redacted(issuer: Issuer) -> None:
    # The stub echoes the query; "log" lets the card reach it so the result carries one.
    async with running_gateway(issuer, dlp_request_action="log") as gw:
        async with gw.client(issuer.token()) as c:
            result = await c.call_tool(SEARCH, {"query": f"card {VISA}"})
    text = result.content[0].text  # type: ignore[union-attr]
    assert text == "results for card [REDACTED:pan]"
    assert gw.upstream.calls == [("microsoft_docs_search", {"query": f"card {VISA}"})]
    [event] = calls(gw)
    assert event.decision == "allow"
    assert event.detail["dlp"]["request"]["action"] == "log"
    assert event.detail["dlp"]["response"] == {
        "action": "redact",
        "count": 1,
        "rules": ["pan"],
        "findings": [{"rule": "pan", "path": "/content/0/text"}],
    }
    assert VISA not in event.to_json()


@pytest.mark.req("SEC-010")
async def test_result_withheld_when_the_server_says_block(issuer: Issuer) -> None:
    reg = with_dlp(response="block")
    async with running_gateway(issuer, registry=reg, dlp_request_action="log") as gw:
        async with gw.client(issuer.token()) as c:
            with pytest.raises(MCPError) as exc:
                await c.call_tool(SEARCH, {"query": aws_key()})
            assert (await c.call_tool(SEARCH, {"query": "clean"})).content[0].text == (  # type: ignore[union-attr]
                "results for clean"
            )
    assert exc.value.data["policy_id"] == "mcpgw.dlp_response"  # type: ignore[index]
    assert "the tool did run" in exc.value.message
    blocked = calls(gw)[0]
    assert (blocked.decision, blocked.error_code, blocked.upstream_status) == (
        "deny",
        "dlp_blocked",
        "ok",
    )


@pytest.mark.req("SEC-010")
async def test_off_and_log_let_data_through(issuer: Issuer) -> None:
    reg = with_dlp(request="off", response="log")
    async with running_gateway(issuer, registry=reg) as gw:
        async with gw.client(issuer.token()) as c:
            result = await c.call_tool(SEARCH, {"query": AMEX})
    assert result.content[0].text == f"results for {AMEX}"  # type: ignore[union-attr]
    [event] = calls(gw)
    assert "request" not in event.detail["dlp"]  # off: not even scanned
    assert event.detail["dlp"]["response"]["action"] == "log"
