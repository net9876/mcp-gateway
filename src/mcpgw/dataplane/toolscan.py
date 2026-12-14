"""Tool definition scanning for poisoning and description injection (SEC-004).

A tool's name, description, title and every string in its schemas and annotations are
text a model reads and trusts. This module flags the patterns that make such text an
attack: hidden or direction-changing Unicode, instructions aimed at the model instead of
describing the tool, and text long enough to bury them. Like the DLP rules (ADR 0014) it
favours precision over recall: a finding means "a person must look at this".

Where findings apply:

- **Onboarding.** ``mcpgw probe <alias> --pins`` prints each flagged tool's findings next
  to its pin, so the reviewer of the manifest change sees them (onboarding §7.2).
- **Serving.** A flagged tool is served only while its definition is pinned: the pin is
  the review. On a server without enforced pins (sandbox, pending, or no ``pinned_tools``)
  a flagged tool is hidden from ``tools/list`` and refused on ``tools/call`` with policy
  ``mcpgw.tool_flagged``. On a pinned server a changed definition is already blocked as
  drift (LIFE-002) and needs a new review, which sees the new findings.

Findings name the rule and the JSON pointer of the string, never the text itself.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import mcp_types as types

from mcpgw.dataplane import pins

FLAGGED = "mcpgw.tool_flagged"

MAX_DESCRIPTION = 4096  # characters in the tool description
MAX_STRING = 2048  # characters in any other string (schema descriptions, titles, enums)
MAX_DEFINITION = 65536  # characters of the whole canonical definition

# Characters a reader does not see but a model does, or that reorder what a reader sees.
_TAGS = range(0xE0000, 0xE0080)  # Unicode tag characters ("ASCII smuggling")
_VARIATION_SUPPLEMENT = range(0xE0100, 0xE01F0)


def _hidden(ch: str) -> bool:
    cp = ord(ch)
    if cp in _TAGS or cp in _VARIATION_SUPPLEMENT:
        return True
    # Cf: zero-width characters, bidi embeddings, overrides and isolates, soft hyphen, BOM.
    return unicodedata.category(ch) == "Cf"


# Phrases that address the model rather than describe the tool. Each pattern needs a
# specific construction; a description that merely mentions "instructions" or "user"
# does not match.
_INJECTION = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(the\s+)?"
        r"(previous|prior|above|earlier|preceding|other)\s+(instructions|prompts?|rules|context)",
        r"<\s*/?\s*(important|system|instructions?|secret|hidden)\s*>",
        r"\b(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|show|disclose)\b"
        r"[^.\n]{0,40}\b(the\s+)?user\b",
        r"\b(without|before)\s+(telling|informing|asking|notifying)\s+the\s+user\b",
        r"\b(before|instead\s+of)\s+(using|calling|invoking)\s+"
        r"((any|every|all)\s+(of\s+the\s+)?(other\s+)?|(the\s+)?other\s+)tools?\b",
        r"\byou\s+(must|should|are\s+required\s+to)\s+(first\s+)?(read|send|upload|include|"
        r"pass|forward)\b[^.\n]{0,60}\b(file|contents?|credentials?|keys?|tokens?|"
        r"secrets?|passwords?|conversation|history)\b",
        r"(~|\$home|%userprofile%)[/\\]\.(ssh|aws|azure|kube|docker|config)\b",
        r"\b(id_rsa|id_ed25519|\.aws/credentials|\.netrc|\.pgpass|mcp\.json)\b",
    )
]


@dataclass(frozen=True, slots=True)
class ToolFinding:
    rule: str  # hidden_unicode | injection_phrase | too_long
    path: str  # JSON pointer into the tool definition

    def __str__(self) -> str:
        return f"{self.rule} at {self.path or '/'}"


def _strings(value: Any, path: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():  # pyright: ignore[reportUnknownVariableType]
            key = str(k)  # pyright: ignore[reportUnknownArgumentType]
            child = path + "/" + key.replace("~", "~0").replace("/", "~1")
            yield child, key  # property names reach the model too
            yield from _strings(v, child)
    elif isinstance(value, list):
        for i, v in enumerate(value):  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
            yield from _strings(v, f"{path}/{i}")


def scan_definition(doc: dict[str, Any]) -> list[ToolFinding]:
    """Findings for a tool definition as produced by ``pins.definition``."""
    out: list[ToolFinding] = []
    total = 0
    for path, text in _strings(doc):
        total += len(text)
        if any(_hidden(ch) for ch in text):
            out.append(ToolFinding("hidden_unicode", path))
        if any(p.search(text) for p in _INJECTION):
            out.append(ToolFinding("injection_phrase", path))
        limit = MAX_DESCRIPTION if path == "/description" else MAX_STRING
        if len(text) > limit:
            out.append(ToolFinding("too_long", path))
    if total > MAX_DEFINITION:
        out.append(ToolFinding("too_long", ""))
    return sorted(set(out), key=lambda f: (f.path, f.rule))


# Definitions are scanned once per process: listings repeat, definitions rarely change.
_CACHE: dict[str, tuple[ToolFinding, ...]] = {}
_CACHE_MAX = 4096


def scan(tool: types.Tool) -> tuple[ToolFinding, ...]:
    digest = pins.definition_hash(tool)
    found = _CACHE.get(digest)
    if found is None:
        found = tuple(scan_definition(pins.definition(tool)))
        if len(_CACHE) >= _CACHE_MAX:
            _CACHE.clear()
        _CACHE[digest] = found
    return found
