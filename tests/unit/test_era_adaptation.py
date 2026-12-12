"""2026 upstream tool definitions served to 2025-era clients (PROTO-001, PROTO-004).

Found in the lab on 2026-12-12: a 2026-07-28 upstream described a tool's output as
``{"oneOf": [{"type": "null"}, {"type": "array"}]}``. That is valid in 2026, but a 2025-era
``outputSchema`` must have ``type: "object"``, and the SDK validated the whole list, so no
2025 client could list any tool.
"""

from __future__ import annotations

from typing import Any

import mcp_types as types
import pytest

from mcpgw.dataplane.gateway import _result_for_client_era  # pyright: ignore[reportPrivateUsage]
from tests.conftest import Issuer, make_upstream, running_gateway

pytestmark = pytest.mark.anyio

ARRAY_OUTPUT = {"oneOf": [{"type": "null"}, {"type": "array", "items": {"type": "string"}}]}
TOOLS = [
    types.Tool(
        name="microsoft_docs_search",
        input_schema={"type": "object", "properties": {"query": {"type": "string"}}},
        output_schema={"type": "object", "properties": {"n": {"type": "integer"}}},
    ),
    types.Tool(name="list_items", input_schema={"type": "object"}, output_schema=ARRAY_OUTPUT),
]


@pytest.mark.req("PROTO-004")
@pytest.mark.parametrize("mode", ["2026-07-28", "legacy"])
async def test_listing_works_for_both_eras(issuer: Issuer, mode: str) -> None:
    async with running_gateway(issuer, upstream=make_upstream(TOOLS)) as gw:
        async with gw.client(issuer.token(), mode=mode) as c:
            tools = {t.name: t for t in (await c.list_tools()).tools}
        assert set(tools) == {"mslearn.microsoft_docs_search", "mslearn.list_items"}
        kept = tools["mslearn.microsoft_docs_search"].output_schema
        assert kept is not None and kept["type"] == "object"
        listed = next(e for e in gw.audit.events if e.method == "tools/list")
        if mode == "legacy":
            assert tools["mslearn.list_items"].output_schema is None
            assert listed.detail["output_schemas_dropped"] == 1
        else:
            assert tools["mslearn.list_items"].output_schema == ARRAY_OUTPUT
            assert "output_schemas_dropped" not in listed.detail


@pytest.mark.req("PROTO-004")
def test_non_object_structured_content_becomes_text_for_2025_clients() -> None:
    result = types.CallToolResult(content=[], structured_content=["a", "b"])  # type: ignore[arg-type]
    detail: dict[str, Any] = {}
    legacy = _result_for_client_era("2025-11-25", result, detail)
    assert legacy.structured_content is None and detail == {"structured_content_dropped": True}
    assert isinstance(legacy.content[0], types.TextContent)
    assert legacy.content[0].text == '["a", "b"]'
    assert _result_for_client_era("2026-07-28", result, {}) is result
    obj = types.CallToolResult(content=[], structured_content={"n": 1})
    assert _result_for_client_era("2025-11-25", obj, {}) is obj
