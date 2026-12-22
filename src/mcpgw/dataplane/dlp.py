"""Data loss prevention, R1 subset (SEC-010): secrets and card numbers (PAN).

The scanner walks JSON values (tool arguments, tool results) and reports every string that
matches a rule. Rules favour precision over recall: well-known credential formats with a
fixed prefix or structure, private key blocks, and card numbers that pass the Luhn check
and start with a card-network prefix. Free-text PII and PHI are R2.

A finding names the rule and the JSON pointer of the string, never the matched value, so
audit events and errors stay free of the data they protect (DATA-003).

Actions (ADR 0014), set per deployment and per server in the manifest:

- request: ``block`` (refuse the call), ``log`` (audit only) or ``off``;
- response: ``block`` (withhold the result), ``redact`` (replace each match), ``log`` or
  ``off``.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal, cast

RequestAction = Literal["block", "log", "off"]
ResponseAction = Literal["block", "redact", "log", "off"]
REQUEST_ACTIONS: tuple[RequestAction, ...] = ("block", "log", "off")
RESPONSE_ACTIONS: tuple[ResponseAction, ...] = ("block", "redact", "log", "off")

# Findings kept in an audit event; the count is always exact.
MAX_REPORTED = 20
MAX_PATH = 200
# Base64 payloads of images, audio and blobs are not text: scanning them only finds noise.
BINARY_KEYS = frozenset({"data", "blob"})


Spans = Callable[[str], list[tuple[int, int]]]


@dataclass(frozen=True, slots=True)
class Rule:
    """A regular expression, or a function returning (start, end) spans where a regular
    expression alone would be slow or imprecise."""

    id: str
    kind: Literal["secret", "pan"]
    pattern: re.Pattern[str] | None = None
    spans: Spans | None = None

    def find(self, text: str) -> list[tuple[int, int]]:
        if self.spans is not None:
            return self.spans(text)
        assert self.pattern is not None
        return [m.span() for m in self.pattern.finditer(text)]


@dataclass(frozen=True, slots=True)
class Finding:
    rule: str
    kind: str
    path: str


def luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _card_prefix(d: str) -> bool:
    """Issuer prefixes of the major networks, with their lengths (13-19 digits)."""
    n = len(d)
    two, four, six = int(d[:2]), int(d[:4]), int(d[:6])
    return (
        (d[0] == "4" and n in (13, 16, 19))  # Visa
        or (51 <= two <= 55 and n == 16)  # Mastercard
        or (222100 <= six <= 272099 and n == 16)  # Mastercard 2-series
        or (two in (34, 37) and n == 15)  # American Express
        or ((four == 6011 or two == 65 or 644 <= int(d[:3]) <= 649) and 16 <= n <= 19)  # Discover
        or (3528 <= four <= 3589 and 16 <= n <= 19)  # JCB
        or ((two in (36, 38, 39) or 300 <= int(d[:3]) <= 305) and 14 <= n <= 19)  # Diners
        or (two == 62 and 16 <= n <= 19)  # UnionPay
    )


def _is_card(digits: str) -> bool:
    return (
        13 <= len(digits) <= 19 and len(set(digits)) > 1 and _card_prefix(digits) and luhn(digits)
    )


def is_pan(match: str) -> bool:
    """A card number, written with or without single spaces or dashes."""
    return _is_card(match.replace(" ", "").replace("-", ""))


# Runs of digits separated by at most one space or dash, not part of a longer number.
_DIGIT_RUN = re.compile(r"(?<!\d)\d+(?:[ -]\d+)*(?!\d)")
_GROUP = re.compile(r"\d+")
_DOUBLED = (0, 2, 4, 6, 8, 1, 3, 5, 7, 9)
# Card lengths by first digit, longest first (see _card_prefix); no network uses the others.
_LENGTHS = {
    "2": (16,),
    "3": (19, 18, 17, 16, 15, 14),
    "4": (19, 16, 13),
    "5": (16,),
    "6": (19, 18, 17, 16),
}


def _pan_spans(text: str) -> list[tuple[int, int]]:
    """Card numbers inside digit runs, written with or without single spaces or dashes. A run
    may hold more than the card ("4111 1111 1111 1111 0423"), so every window of whole groups
    is tried, longest first. The Luhn sum of a window comes from prefix sums: a text
    full of single digits must not stall the gateway."""
    spans: list[tuple[int, int]] = []
    for run in _DIGIT_RUN.finditer(text):
        if run.end() - run.start() < 13:
            continue
        digits = ""
        begins: list[tuple[int, int]] = []  # (position in digits, position in text)
        ends: dict[int, int] = {}
        for g in _GROUP.finditer(text, run.start(), run.end()):
            begins.append((len(digits), g.start()))
            group = g.group()  # \d also matches other scripts' digits: read them as 0-9
            digits += group if group.isascii() else "".join(str(int(ch)) for ch in group)
            ends[len(digits)] = g.end()
        if len(digits) < 13:
            continue
        # sums[p][i]: Luhn sum of digits[:i], doubling the digits whose index has parity p.
        sums = ([0], [0])
        for i, ch in enumerate(digits):
            plain = ord(ch) - 48
            sums[i % 2].append(sums[i % 2][-1] + _DOUBLED[plain])
            sums[1 - i % 2].append(sums[1 - i % 2][-1] + plain)
        done = 0
        for first, start in begins:
            if first < done:
                continue
            for length in _LENGTHS.get(digits[first], ()):
                stop = first + length
                if stop not in ends:
                    continue
                luhn = sums[stop % 2]  # the last digit, at stop - 1, is not doubled
                if (luhn[stop] - luhn[first]) % 10:
                    continue
                window = digits[first:stop]
                if len(set(window)) > 1 and _card_prefix(window):
                    spans.append((start, ends[stop]))
                    done = stop
                    break
    return spans


_KEY_BEGIN = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
_KEY_END = re.compile(r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----")
MAX_KEY_BLOCK = 16384


def _key_spans(text: str) -> list[tuple[int, int]]:
    """A private key block from BEGIN to its END (or the BEGIN line alone if no END
    follows within MAX_KEY_BLOCK). One pass for each marker: linear in the text."""
    ends = [m.end() for m in _KEY_END.finditer(text)]
    spans: list[tuple[int, int]] = []
    covered = -1
    for m in _KEY_BEGIN.finditer(text):
        if m.start() < covered:
            continue
        i = bisect.bisect_left(ends, m.end())
        stop = ends[i] if i < len(ends) and ends[i] - m.end() <= MAX_KEY_BLOCK else m.end()
        spans.append((m.start(), stop))
        covered = stop
    return spans


RULES: tuple[Rule, ...] = (
    Rule("pan", "pan", spans=_pan_spans),
    Rule("private_key", "secret", spans=_key_spans),
    Rule("aws_access_key_id", "secret", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    Rule(
        "github_token", "secret", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{22,})")
    ),
    Rule("slack_token", "secret", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    Rule("google_api_key", "secret", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    Rule("stripe_secret_key", "secret", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{16,}")),
    Rule("anthropic_api_key", "secret", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    Rule(
        "openai_api_key",
        "secret",
        re.compile(r"\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{48}\b)"),
    ),
    Rule("grafana_token", "secret", re.compile(r"\b(?:glc|glsa)_[A-Za-z0-9+/=_-]{32,}")),
    Rule(
        "jwt",
        "secret",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}"),
    ),
    Rule("azure_storage_key", "secret", re.compile(r"AccountKey=[A-Za-z0-9+/]{86}==")),
    Rule("azure_sas_signature", "secret", re.compile(r"[?&]sig=[A-Za-z0-9%+/=]{30,}")),
    Rule(
        "connection_string_password",
        "secret",
        re.compile(r"(?i)(?<![A-Za-z])(?:password|pwd)=[^;\s'\"<>{}]{6,}"),
    ),
)
RULE_IDS = frozenset(r.id for r in RULES)


def _escape(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def _matches(text: str) -> list[tuple[int, int, Rule]]:
    """Non-overlapping matches, earliest first; at one position the first rule wins."""
    found = [(start, stop, rule) for rule in RULES for start, stop in rule.find(text)]
    found.sort(key=lambda f: (f[0], -f[1]))
    out: list[tuple[int, int, Rule]] = []
    end = -1
    for start, stop, rule in found:
        if start >= end:
            out.append((start, stop, rule))
            end = stop
    return out


@dataclass(slots=True)
class Scan:
    findings: list[Finding] = field(default_factory=list[Finding])

    @property
    def count(self) -> int:
        return len(self.findings)

    @property
    def rules(self) -> list[str]:
        return sorted({f.rule for f in self.findings})

    @property
    def kinds(self) -> list[str]:
        return sorted({f.kind for f in self.findings})

    def report(self, action: str) -> dict[str, Any]:
        """Audit detail: rules and JSON pointers, never values."""
        return {
            "action": action,
            "count": self.count,
            "rules": self.rules,
            "findings": [{"rule": f.rule, "path": f.path} for f in self.findings[:MAX_REPORTED]],
        }


def _walk(value: Any, path: str, scan: Scan, redact: bool) -> Any:
    if isinstance(value, str):
        hits = _matches(value)
        if not hits:
            return value
        where = path[:MAX_PATH] or "/"
        scan.findings += [Finding(rule.id, rule.kind, where) for _, _, rule in hits]
        if not redact:
            return value
        parts: list[str] = []
        pos = 0
        for start, stop, rule in hits:
            parts += [value[pos:start], f"[REDACTED:{rule.id}]"]
            pos = stop
        parts.append(value[pos:])
        return "".join(parts)
    if isinstance(value, dict):
        items = cast(dict[Any, Any], value)
        return {
            k: v if str(k) in BINARY_KEYS else _walk(v, f"{path}/{_escape(str(k))}", scan, redact)
            for k, v in items.items()
        }
    if isinstance(value, list):
        return [_walk(v, f"{path}/{i}", scan, redact) for i, v in enumerate(cast(list[Any], value))]
    return value


def scan(value: Any) -> Scan:
    """Every rule match in ``value`` (any JSON value)."""
    result = Scan()
    _walk(value, "", result, redact=False)
    return result


def redact(value: Any) -> tuple[Any, Scan]:
    """A copy of ``value`` with each match replaced by ``[REDACTED:<rule>]``."""
    result = Scan()
    return _walk(value, "", result, redact=True), result


@dataclass(frozen=True, slots=True)
class DlpActions:
    request: RequestAction = "block"
    response: ResponseAction = "redact"

    def for_server(self, override: dict[str, Any] | None) -> DlpActions:
        """Manifest values replace the deployment defaults (ADR 0014)."""
        if not override:
            return self
        request = override.get("request", self.request)
        response = override.get("response", self.response)
        return DlpActions(
            request=request if request in REQUEST_ACTIONS else self.request,
            response=response if response in RESPONSE_ACTIONS else self.response,
        )
