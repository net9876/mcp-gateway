"""PolicyDecisionPoint port (AUZ-*, POL-*).

The input document is the stable PEP/PDP contract (implementation brief §5):

    {"principal": {...}, "action": "tools/call", "resource": {...}, "context": {...}}

Every decision carries the id of the policy that matched, so a denial can name it
(AUZ-008). The gateway fails closed: if the PDP cannot answer, the request is denied.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol, cast

PDP_UNAVAILABLE = "gateway.pdp_unavailable"
# The shadow policy could not be evaluated (POL-004); never affects the enforced decision.
SHADOW_UNAVAILABLE = "gateway.shadow_unavailable"


@dataclass(frozen=True, slots=True)
class Decision:
    allow: bool
    policy_id: str
    reason: str = ""
    # POL-004: the shadow policy's decision for the same input, when shadow mode is on.
    # Audited and counted, never enforced.
    shadow: Decision | None = None

    @classmethod
    def from_doc(cls, doc: Any) -> Decision:
        if not isinstance(doc, dict):
            return cls(False, PDP_UNAVAILABLE, "PDP returned no decision")
        doc = cast(dict[str, Any], doc)
        allow = doc.get("allow")
        policy_id = doc.get("policy_id")
        return cls(
            allow=allow is True,
            policy_id=str(policy_id) if policy_id else PDP_UNAVAILABLE,
            reason=str(doc.get("reason", "")),
        )


def deny_unavailable(reason: str) -> Decision:
    return Decision(False, PDP_UNAVAILABLE, reason)


def shadow_unavailable(reason: str) -> Decision:
    return Decision(False, SHADOW_UNAVAILABLE, reason)


class PolicyDecisionPoint(Protocol):
    async def decide(self, request: dict[str, Any]) -> Decision: ...

    async def decide_batch(self, requests: Sequence[dict[str, Any]]) -> list[Decision]: ...

    async def load_data(self, data: dict[str, Any]) -> None:
        """Push registry data (agents, grants, server states) the policies read."""
        ...
