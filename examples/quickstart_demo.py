"""Quick Start demo: one agent, one allowed tool, one denied tool, and the audit records.

    uv run python examples/quickstart_demo.py                       # the demo
    uv run python examples/quickstart_demo.py --bad-token expired   # what a 401 looks like
    uv run python examples/quickstart_demo.py --bad-token tampered

Run it from the repository root, after `scripts/dev_token.py init` and
`docker compose -f docker/compose.quickstart.yaml up --build --wait`. It signs its own
short-lived token with the local development key and never prints it.

Exit code: 0 only if everything expected was observed (the allowed call, the denied call and
their audit records; with --bad-token the 401 and its record). Otherwise:
1 = unexpected outcome, 3 = setup problem or gateway unreachable, 4 = token rejected (401).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import subprocess
import sys
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx2
import jwt
import mcp_types as types
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import dev_token  # noqa: E402

COMPOSE_FILE = ROOT / "docker" / "compose.quickstart.yaml"
CLIENT_ID = "quickstart-demo"  # examples/quickstart/registry/agents/agent-quickstart-demo.yaml
AGENT = "agent-quickstart-demo"
SERVER = "everything"
ALLOWED, ALLOWED_ARGS = "echo", {"message": "hello from the quick start"}
DENIED, DENIED_ARGS = "get-sum", {"a": 2, "b": 3}
ALLOW_POLICY = "mcpgw.grant_allows"
DENY_POLICY = "mcpgw.tool_not_granted"
AUTH_POLICY = "gateway.authentication"
AUDIT_WAIT_SECONDS = 5.0  # log output can lag behind the answer
BAD_TOKENS = {"expired": "token_expired", "tampered": "invalid_token"}  # kind -> audit code

OK, UNEXPECTED, UNREACHABLE, UNAUTHENTICATED = 0, 1, 3, 4
AUDIT_FIELDS = (
    "time",
    "event_id",
    "trace_id",
    "request_id",
    "agent_name",
    "agent_id",
    "method",
    "server",
    "tool",
    "decision",
    "policy_id",
    "error_code",
    "upstream_status",
)

AuditReader = Callable[[], Iterable[str]]


class AuditUnavailable(RuntimeError):
    pass


@dataclass
class Call:
    """What the client saw for one tools/call."""

    tool: str
    outcome: str  # "allowed" | "denied" (by policy) | "error" (anything else)
    trace_id: str
    text: str = ""
    policy_id: str | None = None
    reason: str | None = None


@dataclass
class Observed:
    tools: list[str] = field(default_factory=list[str])
    calls: dict[str, Call] = field(default_factory=dict[str, Call])


# --- The client side ---------------------------------------------------------------------


async def call(client: Client, tool: str, arguments: dict[str, Any]) -> Call:
    # A W3C trace id of our own: the gateway writes it to the audit record of this call.
    trace_id = secrets.token_hex(16)
    meta: Any = {"traceparent": f"00-{trace_id}-{secrets.token_hex(8)}-01"}
    name = f"{SERVER}.{tool}"
    try:
        result = await client.call_tool(name, arguments, meta=meta)
    except MCPError as exc:
        data: dict[str, Any] = exc.data if isinstance(exc.data, dict) else {}
        policy = data.get("policy_id")
        denied = exc.message.startswith("Denied by policy ") and policy is not None
        return Call(
            name,
            "denied" if denied and policy != "gateway.pdp_unavailable" else "error",
            trace_id,
            exc.message,
            policy,
            data.get("reason"),
        )
    text = "".join(c.text for c in result.content if isinstance(c, types.TextContent))
    return Call(name, "error" if result.is_error else "allowed", trace_id, text)


async def observe(http: httpx2.AsyncClient, url: str) -> Observed:
    """List the tools, call the allowed one, then ask for the denied one by name."""
    seen = Observed()
    async with Client(streamable_http_client(url, http_client=http), cache=None) as client:
        seen.tools = sorted(t.name for t in (await client.list_tools()).tools)
        seen.calls[ALLOWED] = await call(client, ALLOWED, ALLOWED_ARGS)
        seen.calls[DENIED] = await call(client, DENIED, DENIED_ARGS)
    return seen


def problems_in(seen: Observed) -> list[str]:
    """Differences between what the client saw and what it must see; empty = as expected."""
    out: list[str] = []
    if seen.tools != [f"{SERVER}.{ALLOWED}"]:
        out.append(f"visible tools are {seen.tools}, expected only {SERVER}.{ALLOWED}")
    good, bad = seen.calls[ALLOWED], seen.calls[DENIED]
    if good.outcome != "allowed":
        out.append(f"{good.tool} should be allowed: {good.outcome}: {good.text}")
    elif ALLOWED_ARGS["message"] not in good.text:
        out.append(f"{good.tool} did not echo the message: {good.text!r}")
    if bad.outcome != "denied":
        out.append(f"{bad.tool} should be denied by policy: {bad.outcome}: {bad.text}")
    elif bad.policy_id != DENY_POLICY:
        out.append(f"{bad.tool} was denied by {bad.policy_id}, expected {DENY_POLICY}")
    return out


# --- The audit side ----------------------------------------------------------------------


def compose_logs() -> list[str]:
    """The gateway's stdout, where it writes one JSON line per audit event."""
    cmd = ["docker", "compose", "-f", str(COMPOSE_FILE)]
    cmd += ["logs", "--no-log-prefix", "--no-color", "gateway"]
    try:
        done = subprocess.run(cmd, capture_output=True, timeout=30, check=True)  # noqa: S603 - fixed command
    except (OSError, subprocess.SubprocessError) as exc:
        raise AuditUnavailable(f"could not read the gateway log ({type(exc).__name__})") from None
    return done.stdout.decode("utf-8", "replace").splitlines()


def audit_events(lines: Iterable[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for line in lines:
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        if isinstance(doc, dict) and doc.get("schema") == "mcpgw.audit/1":
            out.append(doc)
    return out


def wait_for(
    read: AuditReader, wanted: Callable[[dict[str, Any]], bool], count: int
) -> list[dict[str, Any]]:
    """Matching audit events, as soon as there are ``count`` of them."""
    deadline = time.monotonic() + AUDIT_WAIT_SECONDS
    while True:
        found = [e for e in audit_events(read()) if wanted(e)]
        if len(found) >= count or time.monotonic() > deadline:
            return found
        time.sleep(0.3)


def audit_problems(seen: Observed, events: list[dict[str, Any]]) -> list[str]:
    """The two calls must have exactly one matching record each."""
    out: list[str] = []
    for tool, decision, policy in (
        (ALLOWED, "allow", ALLOW_POLICY),
        (DENIED, "deny", DENY_POLICY),
    ):
        mine = [e for e in events if e.get("trace_id") == seen.calls[tool].trace_id]
        if len(mine) != 1:
            out.append(f"{len(mine)} audit records for the {tool} call, expected 1")
            continue
        want = {
            "method": "tools/call",
            "agent_name": AGENT,
            "agent_id": CLIENT_ID,
            "server": SERVER,
            "tool": tool,
            "decision": decision,
            "policy_id": policy,
        }
        wrong = {k: mine[0].get(k) for k, v in want.items() if mine[0].get(k) != v}
        if wrong:
            out.append(f"audit record of the {tool} call has unexpected values: {wrong}")
        # The gateway records an upstream status and time only when it forwarded the call.
        timing = mine[0].get("detail", {}).get("timing_ms", {})
        forwarded = "upstream_status" in mine[0] or "upstream" in timing
        if forwarded != (decision == "allow"):
            out.append(f"audit record of the {tool} call: forwarded upstream = {forwarded}")
    return out


def show_audit(events: Iterable[dict[str, Any]]) -> None:
    for e in events:
        print(f"  {str(e['decision']).upper()}")
        for key in AUDIT_FIELDS:
            if key in e:
                print(f"    {key:<15} {e[key]}")


# --- Command line ------------------------------------------------------------------------


def bad_token(kind: str) -> str:
    if kind == "expired":
        return dev_token.token(CLIENT_ID, ["Mcp.Tools.Invoke"], ttl=-600)
    # Same claims as a good token, but signed with a key the gateway does not know.
    good = dev_token.token(CLIENT_ID, ["Mcp.Tools.Invoke"])
    claims = jwt.decode(good, options={"verify_signature": False})
    other = dev_token.rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return jwt.encode(claims, other, algorithm="RS256", headers={"kid": dev_token.KID})


async def run_demo(http: httpx2.AsyncClient, url: str, read_audit: AuditReader | None) -> int:
    rejected: list[int] = []

    async def note_401(response: httpx2.Response) -> None:
        if response.status_code == 401:
            rejected.append(401)

    http.event_hooks["response"].append(note_401)
    try:
        seen = await observe(http, url)
    except Exception as exc:
        if rejected:
            print("FAIL  authentication: the gateway rejected the token (HTTP 401).")
            print("      No policy was evaluated. Was .dev/ re-created after the gateway started?")
            return UNAUTHENTICATED
        print(f"FAIL  the MCP session failed ({type(exc).__name__}); no policy decision was seen.")
        return UNREACHABLE

    good, bad = seen.calls[ALLOWED], seen.calls[DENIED]
    print(f"1. Tools visible to {AGENT}: {', '.join(seen.tools) or '(none)'}")
    print(f"2. Call {good.tool}: {good.outcome.upper()}")
    print(f"     {good.text}")
    print(f"3. Call {bad.tool} (not in the list, requested anyway): {bad.outcome.upper()}")
    print(f"     {bad.text}")
    problems = problems_in(seen)

    if read_audit is None:
        print("4. Audit records: skipped (--no-audit)")
    else:
        traces = {good.trace_id, bad.trace_id}
        try:
            events = wait_for(read_audit, lambda e: e.get("trace_id") in traces, 2)
        except AuditUnavailable as exc:
            print(f"4. Audit records: {exc}")
            problems.append(str(exc))
        else:
            print("4. Audit records of these two calls (matched by trace_id):")
            show_audit(events)
            problems += audit_problems(seen, events)
    for p in problems:
        print(f"FAIL  {p}")
    if problems:
        return UNEXPECTED
    print("PASS  same agent, same token: one call allowed, one denied by policy.")
    return OK


async def run_bad_token(
    http: httpx2.AsyncClient, url: str, kind: str, read_audit: AuditReader | None
) -> int:
    try:
        before = {e["event_id"] for e in audit_events(read_audit())} if read_audit else set()
        response = await http.post(
            url,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"Accept": "application/json, text/event-stream"},
        )
        print(f"Request with a token that is {kind}: HTTP {response.status_code}")
        if response.status_code != 401:
            print("FAIL  expected HTTP 401")
            return UNEXPECTED
        if read_audit:
            code = BAD_TOKENS[kind]
            events = wait_for(
                read_audit,
                lambda e: (
                    e["event_id"] not in before
                    and e.get("policy_id") == AUTH_POLICY
                    and e.get("error_code") == code
                ),
                1,
            )
            show_audit(events)
            if not events:
                print(f"FAIL  no new audit record with error_code {code}")
                return UNEXPECTED
    except AuditUnavailable as exc:
        print(f"FAIL  {exc}")
        return UNEXPECTED
    print("PASS  rejected before any policy decision: authentication, not a policy denial.")
    return OK


def open_http(token: str) -> httpx2.AsyncClient:
    return httpx2.AsyncClient(
        headers={"Authorization": f"Bearer {token}"}, timeout=30, trust_env=False
    )


async def main(
    argv: list[str] | None = None,
    *,
    connect: Callable[[str], httpx2.AsyncClient] = open_http,
    read_audit: AuditReader = compose_logs,
) -> int:
    ap = argparse.ArgumentParser(description="Quick Start demo: one allow, one deny.")
    port = os.environ.get("MCPGW_QUICKSTART_PORT", "8080")
    ap.add_argument("--url", default=f"http://localhost:{port}/mcp")
    ap.add_argument("--bad-token", choices=sorted(BAD_TOKENS), help="show an HTTP 401 instead")
    ap.add_argument("--no-audit", action="store_true", help="do not read the gateway log")
    args = ap.parse_args(argv)
    reader = None if args.no_audit else read_audit

    try:
        token = (
            bad_token(args.bad_token)
            if args.bad_token
            else dev_token.token(CLIENT_ID, ["Mcp.Tools.Invoke"])
        )
    except FileNotFoundError:
        print("FAIL  setup: no local signing key. Run: uv run python scripts/dev_token.py init")
        return UNREACHABLE

    async with connect(token) as http:
        try:
            health = await http.get(str(httpx2.URL(args.url).join("/healthz")))
            health.raise_for_status()
        except httpx2.HTTPError as exc:
            print(f"FAIL  the gateway is not reachable or not healthy ({type(exc).__name__}).")
            print("      No token was checked and no policy was evaluated.")
            return UNREACHABLE
        if args.bad_token:
            return await run_bad_token(http, args.url, args.bad_token, reader)
        return await run_demo(http, args.url, reader)


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
