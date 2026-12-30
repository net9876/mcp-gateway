# ADR 0020: A manifest can name the result fields an agent may get

- Status: **proposed**; implemented locally, not deployed
- Date: 2026-12-29
- Requirements: DATA-004, SEC-010, POL-006
- Related: ADR 0014 (DLP), ADR 0018 (user identity), ADR 0019 (task grants). Counterpart: A2A Gateway ADR 0017, which decides what an agent gives its model.

## Context

The gateway checks a tool's result for size, secrets and card numbers, and then passes on all of it. A pinned tool definition fixes the description and the schemas. It does not stop a server whose output schema is open from returning one more field. `get_hold_policy` already returns two that no agent uses: a section ID and a path inside the server's library.

An agent may filter what its model sees, and the agents of the A2A Gateway will. That protects the model. It does not protect the agent, or anyone who takes it over.

## Decision

1. **Optional `result_fields` per tool, under `limits.tools` in the server manifest:** a list of top-level fields of `structuredContent`. Others are removed. Without the entry nothing changes, so other servers are not affected. The three MiniBank servers get a list. It lives in the limits document of the registry, so there is no migration.
2. **Text is rebuilt, not searched.** A tool with structured output usually repeats it as JSON text. For a tool with `result_fields` the text is replaced by the filtered JSON. A result without `structuredContent` is withheld.
3. **Order:** size limit, field list, DLP. Errors of a tool (`isError`) pass as before, through DLP.
4. **The audit counts removed fields.** It has no names and no values, since a name comes from the server.
5. **No paging and no shortening here.** A result over its limit is refused, as today. A tool with long lists should offer pages itself; each page is then an ordinary call, with the full check.

## Alternatives

- **Only in the agent.** Enough for a well-behaved agent. The gateway is the place that also covers the others.
- **In the policy engine.** OPA would have to receive every result (ADR 0014 decided against that).
- **Fields per agent, not per tool.** More exact, and more to maintain. The three task agents already use different tools, so nothing needs it yet.

## Consequences and limits

- A manifest change is a reviewed pull request, like any other.
- Removing a field that the tool's output schema requires makes the result invalid for clients that check it. Nothing checks this before the first call, so list every required field.
- Top-level fields only. A nested record passes whole or not at all.
- No cost in Azure, and one more pass over a small JSON document per call.
