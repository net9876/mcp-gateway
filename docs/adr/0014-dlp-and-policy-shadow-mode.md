# ADR 0014: DLP for secrets and card numbers, and policy shadow mode

- Status: accepted; implemented in M6f
- Date: 2026-12-13
- Requirements: SEC-010 (R1 subset: secrets + PAN), POL-004; DATA-003, OBS-006
- Related: ADR 0011 (refusals and metrics), ADR 0012 (audit chain), ADR 0013 (metrics export), onboarding procedure §9 ("no bank or personal data in arguments" for external servers)

## Context

SEC-010 asks the gateway to detect and act on secrets, credentials, PII, PCI and PHI in requests and responses; R1 needs secrets and card numbers (PAN). The onboarding procedure already promises that external servers never receive arguments with secret or PAN patterns, but nothing enforced it before M6f.

POL-004 asks for policy shadow mode: evaluate a policy change and log what it would do, without enforcing it, with a diff report against the enforced policy. Until now a policy change went straight from `opa test` to enforcement.

## Decision

### DLP (`mcpgw.dataplane.dlp`)

1. **In the gateway, not in OPA.** Matching runs in Python over the JSON values: tool arguments before anything is forwarded, and the tool result after the size check. OPA decides who may call what; sending every argument and result through the PDP would cost a copy of the payload per call and make payloads part of the policy input. The rule set is code, reviewed like code.
2. **Precision over recall.** R1 rules match formats with a fixed prefix or structure: AWS access key IDs, GitHub, Slack, Google, Stripe, Anthropic, OpenAI and Grafana tokens, JWTs, private key blocks, Azure storage account keys and SAS signatures, and `Password=`/`Pwd=` in connection strings. A card number must have 13 to 19 digits (single spaces or dashes allowed), start with a card network's prefix, and pass the Luhn check. Free-text PII and PHI, entropy-based secret guessing, and classifier-based detection are R2.
3. **Actions.** Request: `block` (the call is refused with `-32003`, policy `mcpgw.dlp_request`, and never reaches the upstream), `log` or `off`. Response: `block` (the result is withheld, policy `mcpgw.dlp_response`; the error says the tool did run), `redact` (each match becomes `[REDACTED:<rule>]`), `log` or `off`. Deployment defaults: `MCPGW_DLP_REQUEST_ACTION=block`, `MCPGW_DLP_RESPONSE_ACTION=redact`.
4. **Per server, in Git.** A manifest may set `dlp.request` and `dlp.response`. A third-party remote server may not relax the request action to `log` or `off`: manifest validation refuses it. An internal server that handles card data on purpose (for example, a payments test server) can relax both, and that change goes through manifest review. The values live in a new `server.dlp` column (migration 0009).
5. **No values anywhere.** A finding names the rule and the JSON pointer of the string, never the match. The audit event gets `detail.dlp.{request,response}` with the action, count, rules and up to 20 findings. Error messages name rules and argument paths only. The `mcpgw.dlp.findings` counter is labelled by direction, rule, action and server (all bounded).
6. **Cost.** Scanning is linear in the payload: the card matcher tries windows of at most 19 digits and takes their Luhn sums from prefix sums (since 2026-12-22; before that a crafted text cost up to five times as much), and private key blocks are found by pairing BEGIN and END markers in one pass. The time is the `dlp` stage of `detail.timing_ms` and of the stage histogram. Base64 `data`/`blob` fields (images, audio, binary resources) are not scanned.

### Shadow mode (`policies/mcpgw/shadow.rego`)

1. **A second package next to the enforced one.** `data.mcpgw.shadow` holds the candidate: by default it returns exactly `data.mcpgw.authz`. A tightening is written as an extra deny reason in `candidate_reasons`; a loosening is written by changing `base`. Both packages ship in the same OPA bundle (the sidecar image), so a candidate is deployed like any policy change.
2. **Off by default.** With `MCPGW_SHADOW_POLICY=true` the gateway sends each decision's input to both packages at the same time. The shadow result is attached to the enforced decision, audited and counted, and never enforced. If the shadow query fails or the package is missing, the enforced decision is unchanged and the comparison is counted as `error`.
3. **Where the comparison goes.** `tools/call` audit events get `detail.shadow` with the result (`match`, `would_allow`, `would_deny`, `error`), the shadow decision and its policy id. `tools/list` events get counts per result and up to 20 differing tools. The `mcpgw.policy.shadow` counter is labelled by method, result and server.
4. **Diff report.** `mcpgw policy shadow-report [FILES]` reads audit JSON lines (stdin, a file saved from Log Analytics, or raw container logs) and prints the totals and the differing (agent, server, tool, enforced policy, shadow policy) combinations, most frequent first. `--fail-on-diff` exits 1 when any decision would change, for use as a gate before promoting a candidate.

## Consequences

- External servers now refuse arguments carrying credentials or card numbers, and results that carry them reach agents redacted. A legitimate use (for example, a tool that is meant to look up a test card) needs an internal server with a manifest override.
- Redacting a result can make `structuredContent` invalid against the tool's `outputSchema` (for example, a `pattern`). Clients that validate will reject that result instead of seeing the data. Servers that are meant to return such data need `dlp.response` set in their manifest.
- False positives are possible with the fixed formats (a documentation page with an example JWT is redacted). They show in the `mcpgw.dlp.findings` counter by rule, so a noisy rule can be found and tuned.
- Shadow mode doubles the OPA queries per request while it is on. Both run in parallel against the sidecar on localhost, so the added latency is close to zero, but it stays off unless a candidate is being tried.
- R2 work: PII and PHI detection, classification-driven defaults (DATA-004), redact and transform as policy outcomes (POL-003), and argument-level policy.
