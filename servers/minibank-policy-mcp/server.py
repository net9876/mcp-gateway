"""MiniBank policy MCP server (minibank-policy-mcp), the gateway's copy for onboarding (M6g).

The original reads the policy library from MiniBank's blob storage with a managed identity.
This copy keeps the same tool (name, description, argument, result shape and selection
rules) but reads the library from a folder in its own image: the synthetic, MIT-licensed
documents from net9876/minibank `data/policy-library`. It has no Azure SDK, no identity
and no network access to MiniBank. Served by docker/minibank-policy-mcp.Dockerfile behind
registry/servers/minibank-policy-mcp.yaml.
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from mcp.server.fastmcp import FastMCP

LIBRARY = Path(os.getenv("POLICY_DIR", Path(__file__).parent / "policy-library")).resolve()

mcp = FastMCP(
    "MiniBank Policy",
    host=os.getenv("MCP_HOST", "127.0.0.1"),
    port=8000,
    stateless_http=True,
    json_response=True,
)


def _read(relative: str) -> str:
    path = (LIBRARY / relative).resolve()
    if not path.is_relative_to(LIBRARY):  # a manifest entry must not leave the library
        raise ValueError("policy path outside the library")
    return path.read_text(encoding="utf-8-sig")


@mcp.tool()
def get_hold_policy(reason_code: str) -> dict[str, str]:
    """Read the currently effective MiniBank payment-hold policy for a reason code."""
    code = reason_code.strip().upper()
    now = datetime.now(timezone.utc)

    manifest = json.loads(_read("manifest.json"))

    matches = []
    for doc in manifest["documents"]:
        if doc["reasonCode"] != code:
            continue

        start = datetime.fromisoformat(doc["validFromUtc"])
        end = doc["validToUtc"]
        if start <= now and (end is None or now < datetime.fromisoformat(end)):
            matches.append(doc)

    if not matches:
        raise ValueError(f"No current MiniBank policy for reason code {code!r}")
    if len(matches) > 1:
        raise ValueError(f"Multiple current policies found for {code!r}")

    policy = matches[0]
    markdown = _read(policy["path"])

    return {
        "reasonCode": code,
        "policyId": policy["policyId"],
        "version": policy["version"],
        "sectionId": policy["sectionId"],
        "path": policy["path"],
        "markdown": markdown,
    }


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
