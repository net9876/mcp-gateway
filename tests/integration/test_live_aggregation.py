"""Live M3 acceptance: one aggregated list across real third-party servers.

Uses the repository's own registry/ (with its pins), locally signed tokens, and the real
Microsoft Learn, DeepWiki and (when ``MCPGW_SECRET_GITHUB_PAT`` is set) GitHub servers.
Run with: uv run pytest -m live
"""

from __future__ import annotations

import os
from pathlib import Path

import mcp_types as types
import pytest

from mcpgw.registry.manifest import DEFAULT_NAMESPACE
from mcpgw.registry.static import load_registry
from tests.conftest import SAMPLE_CLIENT_ID, Issuer, running_gateway

pytestmark = [pytest.mark.anyio, pytest.mark.live]
ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.req("REG-011")
@pytest.mark.req("SEC-006")
async def test_sample_agent_sees_all_servers_in_one_list(issuer: Issuer) -> None:
    reg = load_registry(
        ROOT / "registry",
        {"MCPGW_AGENT_SAMPLE_LAB_CLIENT_ID": SAMPLE_CLIENT_ID},
        namespace=DEFAULT_NAMESPACE,
    )
    async with running_gateway(issuer, registry=reg, real_network=True) as gw:
        async with gw.client(issuer.token()) as c:
            names = {t.name for t in (await c.list_tools()).tools}
            assert {"mslearn.microsoft_docs_search", "deepwiki.read_wiki_structure"} <= names
            if os.environ.get("MCPGW_SECRET_GITHUB_PAT"):
                github = {n for n in names if n.startswith("github.")}
                assert github, names
                assert not any("create" in n or "update" in n or "delete" in n for n in github)
            result = await c.call_tool(
                "deepwiki.read_wiki_structure", {"repoName": "modelcontextprotocol/python-sdk"}
            )
        text = "".join(x.text for x in result.content if isinstance(x, types.TextContent))
        assert not result.is_error and text
        # Pins in registry/ match what the servers serve today (otherwise tools are hidden).
        assert not [e for e in gw.audit.events if e.method == "registry/drift"]
