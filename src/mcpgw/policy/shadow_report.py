"""Shadow policy diff report (POL-004).

Reads audit events (JSON lines, as the gateway writes them to stdout and Log Analytics
keeps them in ``Log_s``) and sums up where the shadow policy disagreed with the enforced
one: how many decisions were compared, and which (agent, server, tool, enforced policy,
shadow policy) combinations differ, most frequent first.

Lines that are not audit events are skipped, so a raw container log works as input.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from typing import Any, cast

RESULTS = ("match", "would_allow", "would_deny", "error")
DiffKey = tuple[str, str, str, str, str, str]  # result, agent, server, tool, enforced, shadow


def _event(line: str) -> dict[str, Any] | None:
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        doc: object = json.loads(line)
    except ValueError:
        return None
    if not isinstance(doc, dict):
        return None
    event = cast(dict[str, Any], doc)
    return event if str(event.get("schema", "")).startswith("mcpgw.audit/") else None


def report(lines: Iterable[str], *, top: int = 50) -> dict[str, Any]:
    totals: dict[str, Counter[str]] = {"tools/call": Counter(), "tools/list": Counter()}
    diffs: Counter[DiffKey] = Counter()
    events = 0
    for line in lines:
        event = _event(line)
        if event is None:
            continue
        detail: Any = event.get("detail") or {}
        shadow: Any = (
            cast(dict[str, Any], detail).get("shadow") if isinstance(detail, dict) else None
        )
        method = event.get("method")
        if not isinstance(shadow, dict) or method not in totals:
            continue
        shadow = cast(dict[str, Any], shadow)
        events += 1
        agent = str(event.get("agent_name") or "")
        if method == "tools/call":
            result = str(shadow.get("result", "error"))
            totals[method][result] += 1
            if result != "match":
                diffs[
                    (
                        result,
                        agent,
                        str(event.get("server") or ""),
                        str(event.get("tool") or ""),
                        str(event.get("policy_id") or ""),
                        str(shadow.get("policy_id") or ""),
                    )
                ] += 1
            continue
        for result in RESULTS:
            totals[method][result] += int(shadow.get(result, 0) or 0)
        for d in cast(list[dict[str, Any]], shadow.get("diffs") or []):
            diffs[
                (
                    str(d.get("result", "")),
                    agent,
                    str(d.get("server", "")),
                    str(d.get("tool", "")),
                    str(d.get("enforced", "")),
                    str(d.get("shadow", "")),
                )
            ] += 1
    keys = ("result", "agent", "server", "tool", "enforced", "shadow")
    return {
        "events": events,
        "decisions": {
            method: {"compared": sum(c.values()), **{r: c[r] for r in RESULTS}}
            for method, c in totals.items()
        },
        "differences": [
            {**dict(zip(keys, key, strict=True)), "count": n} for key, n in diffs.most_common(top)
        ],
    }


def differs(summary: dict[str, Any]) -> bool:
    """True when the shadow policy would have decided any request differently."""
    return any(
        counts["would_allow"] or counts["would_deny"]
        for counts in cast(dict[str, dict[str, int]], summary["decisions"]).values()
    )
