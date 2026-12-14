# MCP Server Onboarding & Lifecycle Management Procedure

| | |
|---|---|
| Document | `docs/onboarding-procedure.md` |
| Version | 0.2 (updated with decisions DEC-01..04 of 2026-12-10) |
| Date | 2026-12-10 (v0.1: 2026-12-09) |
| Owner | Gateway Platform Team (TBD: named person) |
| First environment | Azure, project **minibank**, resource group **rg-minibank-lab** (lab only, nothing deployed by this doc) |
| Related | `docs/requirements.md` (decisions DEC-01..04 in §3.3), `docs/architecture.md`, `docs/implementation-brief.md` |

**What changed in v0.2.** Servers are added one by one, starting with publicly available MCP servers (DEC-03); see the new §9a. The Git and CI platform is GitHub (DEC-04), so the registry repository, PR reviews and CODEOWNERS live there. APIM plays no part in onboarding (DEC-01). Risk tiers here (T1 Critical .. T4 Low) are now the single scale; `requirements.md` ONB-004 was aligned to it.

**Conventions.** `MUST / SHOULD / MAY` follow RFC 2119. Items marked **[ASSUMPTION]** are my best guess and need a decision. Items marked **[OPEN]** are listed again in §14. Facts about the MCP specification were checked against modelcontextprotocol.io on 2026-12-09 (sources in §15).

---

## 1. Purpose and scope

This procedure defines how an MCP server goes from "someone wants to use it" to "agents and users can call it through the gateway", and how it is kept healthy, changed, and eventually removed. It is written for a fleet of **hundreds to thousands** of heterogeneous servers, so every step is designed to be automated by default with humans only at risk-based decision points.

In scope:

* Internal servers built by minibank teams, third-party remote (SaaS) servers, and open-source/packaged servers run by us.
* All MCP transports and protocol versions the gateway supports (see §8).
* Tools, resources and prompts exposed by those servers.

Out of scope (covered elsewhere): gateway's own SDLC, end-user/agent onboarding (only touched where it intersects), the detailed role-permission matrix (lives in requirements/architecture; this doc only defines how servers plug into it).

## 2. Core principles

1. **Default deny.** Nothing a server exposes is callable until it is explicitly allowlisted, per tool, per consumer role.
2. **The gateway is the only path.** Agents never connect to MCP servers directly in production; server endpoints accept traffic only from the gateway (network + identity).
3. **Pin what you reviewed.** Approval binds to a specific server version *and* the hash of every tool/resource/prompt definition. Any drift is treated as an unreviewed change (defends against "rug-pull" tool redefinition).
4. **No token passthrough.** The gateway never forwards a caller's token to an upstream server. It obtains a token whose audience is that specific server (RFC 8707 resource indicators), as the MCP authorization spec requires.
5. **Risk-proportional friction.** Low-risk read-only servers get a fast automated lane; high-risk servers get full human review.
6. **Every decision leaves evidence.** All approvals, scans, and state changes are written to the immutable audit store with who/what/when/why.
7. **Everything as code.** Registration, policy and allowlists are declarative files in Git (GitOps), validated in CI and applied by the control plane. The portal/API is a front-end to the same flow.

## 3. Key terms

| Term | Meaning |
|---|---|
| **Server record** | The registry entry for a logical server (e.g. `bank.minibank/payments-lookup`). Owns metadata, owner, tier, state. |
| **Server version** | An immutable, reviewed release of a server record (artifact digest + endpoint + definition hashes). |
| **Manifest** | The registration file submitted by the owner (§7.1). Superset of the official `server.json` format. |
| **Capability inventory** | The tools/resources/prompts actually discovered from the running server, with hashes. |
| **Tier** | Risk classification (§4) that drives review depth, approvers and SLAs. |
| **Consumer** | An agent, application or user group that calls the server through the gateway. |
| **Private registry** | Our internal registry, implementing the official MCP Registry OpenAPI so host apps can consume it. |

## 4. Risk tiering

Tier is computed automatically from the manifest, then confirmed by Security in review. The **highest** matching row wins.

| Tier | Typical profile | Examples |
|---|---|---|
| **T1 Critical** | Writes or moves money, changes customer/account data, touches regulated data (PCI, PII at scale), executes code/shell, or has open-world egress with write ability. | payments initiation, core banking writes, code execution sandbox |
| **T2 High** | Reads confidential/customer data; writes to internal systems of record; third-party SaaS that receives our data. | CRM read, ticketing write, third-party document AI |
| **T3 Moderate** | Reads internal non-customer data; writes to low-impact internal systems. | wiki search, internal calendar |
| **T4 Low** | Read-only, public or non-sensitive data, no outbound data sharing. | FX reference rates, public docs search |

Tier modifiers **[ASSUMPTION]**: +1 tier if third-party hosted, if the server uses local `stdio` binaries from public package registries, or if it requests user-delegated (on-behalf-of) access. Data classification scheme to be aligned with minibank's existing scheme **[OPEN]**.

## 5. Roles

| Role | Who (proposed) | Responsibility |
|---|---|---|
| **Server Owner (Publisher)** | Team that builds or procures the server | Submits manifest, fixes findings, owns runtime, on-call, versioning |
| **Business Sponsor** | Head of the consuming business area | Justifies need, accepts residual business risk |
| **Gateway Platform Team (GPT)** | Owners of the gateway | Runs the pipeline, conformance testing, registry, runtime integration, monitoring |
| **Security Architecture / AppSec** | InfoSec | Threat model, scan triage, pentest, tool risk classification, final security approval |
| **IAM Team** | Identity | Workload identities, app registrations, scopes, credential policy |
| **Data Owner / Privacy (DPO)** | Data governance | Data classification, DPIA where personal data, cross-border transfers |
| **Risk & Compliance** | 2nd line | Regulatory fit, third-party risk (TPRM) for vendors, control evidence |
| **Change Advisory Board (CAB)** | IT change mgmt | Production change approval for T1/T2 |
| **SOC** | Security operations | Detections, incident response, emergency suspension |
| **Consumer Owner** | Owner of an agent/app | Requests access to specific tools, accepts usage terms |

## 6. Lifecycle state machine

```
             ┌──────────── Rejected
             │
Draft ─► Submitted ─► Automated-Checks ─► In-Review ─► Approved-Staging ─► Certified ─► Active
                          │ fail             │ changes                       │ fail       │   │
                          └──► Draft ◄───────┘ requested                    └─► In-Review  │   │
                                                                                          │   ▼
                                    Suspended (kill switch, any time) ◄───────────────────┘  Deprecated ─► Retired ─► Archived
```

* Only **Active** versions receive production traffic. **Approved-Staging** versions are reachable only from the staging gateway.
* **Suspended** is entered automatically (drift, critical CVE, health, SOC trigger) or manually; it blocks all calls instantly but keeps the record and credentials frozen for forensics.
* Every transition emits an audit event and a notification to the owner and affected consumers.

## 7. Procedure stages

Each stage lists inputs, steps, exit criteria, and who decides. SLAs are in §11.

### 7.1 Stage 1: Registration request

**Input:** a manifest committed to the `mcp-registry` Git repo (PR) or submitted via portal/API (which opens the PR on the owner's behalf).

The manifest is the official MCP Registry `server.json` (so public servers can be imported as-is) plus a `_meta` block under our own reverse-DNS namespace for governance fields.

```yaml
# server.json fields (official schema)
name: bank.minibank/payments-lookup
description: Read-only lookup of payment status by reference
version: 1.4.0
repository: { url: https://github.com/<org>/payments-mcp, source: github }
remotes:
  - type: streamable-http
    url: https://payments-mcp.internal.minibank/mcp
packages: []            # or OCI/npm/PyPI entries for servers we run ourselves

# governance extension
_meta:
  bank.minibank/gateway:
    owner_team: payments-platform
    owner_contacts: [payments-oncall@...]
    business_sponsor: head-of-payments-ops
    hosting: internal            # internal | third-party-remote | packaged-run-by-us
    protocol_versions: ["2025-11-25", "2026-07-28"]
    transports: ["streamable-http"]
    auth_to_server: oauth-client-credentials   # mtls | oauth-client-credentials | obo | api-key(legacy)
    data_classification: confidential
    data_categories: [payment-reference, customer-name]
    personal_data: true
    data_residency: [EU]          # [ASSUMPTION]
    egress_destinations: []       # declared outbound hosts
    requested_tools:
      - name: get_payment_status
        action_class: read
        justification: "Agents answer customer status questions"
    intended_consumers: [cs-assistant-agent]
    slo: { availability: "99.9", p95_latency_ms: 800 }
    support_hours: 24x7
    sbom_ref: oci://acr.minibank/payments-mcp@sha256:...sbom
```

**Steps**
1. Schema validation (JSON Schema of `server.json` + our `_meta` schema) in CI.
2. Namespace check: `name` must sit in a namespace the submitter's team owns (internal: `bank.minibank/<team>-*`; imported public servers keep their original name and get an internal alias).
3. Duplicate/overlap detection: similar names, same upstream package, or tools that duplicate an existing Active server's function. Flag for reuse rather than rejecting.
4. Auto-tier (§4) and route to the review lane.

**Exit:** valid manifest, owner and sponsor confirmed (sponsor approval in the PR), tier assigned. State → `Submitted`.

### 7.2 Stage 2: Automated checks (sandbox)

The pipeline deploys the candidate into an isolated **sandbox** (no production network, no real data, egress denied except declared hosts) and runs:

| Check | Tooling (proposed, **[ASSUMPTION]**) | Blocks on |
|---|---|---|
| Supply chain: SBOM, SCA, licence | Syft/CycloneDX, Grype or Defender for Cloud, licence policy | Critical/High CVE without fix plan; disallowed licence |
| Provenance & signing | Sigstore cosign / Notation signature on image, SLSA provenance | Unsigned artifact (T1–T2); unpinned image tag |
| SAST + secrets scan (if source available) | Semgrep/CodeQL, gitleaks | Hard-coded secrets; High findings |
| Container/IaC hardening | Trivy, Checkov | Runs as root, privileged, writable root FS |
| **Capability discovery** | Gateway conformance harness calls `server/discover` (2026-07-28) or `initialize` (older), then `tools/list`, `resources/list`, `prompts/list` | Server exposes tools not declared in `requested_tools` |
| **Tool definition scan** | LLM-assisted + rule-based scanner over names, descriptions, schemas | Hidden instructions / prompt injection in descriptions, Unicode/invisible chars, instructions referencing other tools, name shadowing of existing tools, excessively broad schemas (free-form `command`, `url`, `sql` params) |
| **Behavioural probes** | Fuzzed tool calls with fixtures; egress monitoring | Undeclared egress; SSRF to metadata endpoints; response content containing injection payloads |
| Protocol conformance | §8 test suite | Failed mandatory checks for declared versions/transports |

**Implemented (M6g, ADR 0015):** the rule-based part of the tool definition scan. `mcpgw probe <alias>` lists the findings per tool (hidden or bidi Unicode, phrases addressed to the model, text over the length limits), and `--pins` writes them as a `# REVIEW (SEC-004)` comment next to the pin, so the reviewer of the manifest change sees them. Until a flagged tool is pinned, the gateway neither lists nor calls it (`mcpgw.tool_flagged`). The LLM-assisted scan, name shadowing against other servers' tools, and broad-schema checks are not built.

Output: a **capability inventory** with a SHA-256 hash per tool/resource/prompt definition (canonical JSON of name + description + inputSchema + outputSchema + annotations), stored with the candidate version.

**Exit:** no blocking findings, or findings with an accepted exception ticket. State → `In-Review` (T1–T3) or straight to `Approved-Staging` for the **T4 fast lane** **[ASSUMPTION]**.

### 7.3 Stage 3: Security, privacy and compliance review

Depth by tier:

| Activity | T1 | T2 | T3 | T4 |
|---|---|---|---|---|
| Threat model (STRIDE + MCP-specific: tool poisoning, confused deputy, token theft, cross-server data exfiltration, excessive agency) | Full | Lightweight | Checklist | — |
| Manual review of scan findings | ✓ | ✓ | ✓ | auto |
| Penetration test (or vendor pentest report < 12 months old) | ✓ | vendor report OK | — | — |
| DPIA / privacy review | if personal data | if personal data | if personal data | — |
| Third-party risk assessment (vendor-hosted) | ✓ | ✓ | ✓ | light |
| Data residency / cross-border check | ✓ | ✓ | ✓ | — |
| Human review of every tool description | ✓ | ✓ | sample | — |

MCP-specific review points that MUST be answered in the review record:

* Does the server receive end-user identity? If so, via what mechanism, and is it validated by the server (audience check) rather than trusted blindly?
* Can any tool cause an irreversible or financial effect? → classify `destructive`/`financial`, require human-in-the-loop or step-up policy (§7.5).
* Does the server use deprecated features (Sampling, Roots, Logging, HTTP+SSE) per the 2026-07-28 deprecation registry? → allowed only with a migration date.
* Does output include untrusted third-party content (web pages, emails, documents)? → mark `untrusted_output: true` so the gateway applies output filtering and so agent policies can avoid mixing it with high-privilege tools in one session.

**Exit:** reviewers sign off in the PR (required reviewers enforced by branch policy). State → `Approved-Staging`.

### 7.4 Stage 4: Identity and credential issuance

Two directions of trust are established per server version.

**Gateway → server (southbound)**

| Server hosting | Preferred mechanism | Notes |
|---|---|---|
| Internal on Azure | Entra ID: gateway's managed identity gets an app-role on the server's app registration; token audience = server's resource URI | No secrets. Server validates `aud`, `iss`, roles. |
| Internal, needs end-user context | OAuth 2.0 On-Behalf-Of (Entra) or token exchange (RFC 8693) with down-scoped audience | Never pass the user's original token through. |
| Third-party remote with OAuth | Gateway is the OAuth client; credentials keyed by issuer (2026-07-28 rule); client registration via Client ID Metadata Document where supported, DCR only as legacy fallback | Refresh tokens stored encrypted in Key Vault-backed store |
| Third-party with static API key | Allowed only T3/T4, key in Key Vault, rotation ≤ 90 days **[ASSUMPTION]** | Flag as tech debt |
| Packaged/stdio run by us | Runs in its own container; gateway reaches it via a stdio-to-HTTP bridge on a private network with mTLS | Server's own downstream creds from Key Vault via managed identity |

**Server → gateway / network**
* Server ingress allowed only from gateway subnets/private endpoints (NSG/private link); public endpoints disabled for internal servers.
* Each server gets its own workload identity for its downstream calls. Shared identities across servers are prohibited.

**Credential policy**
* Secrets only in Azure Key Vault; no secrets in manifests, env files or images.
* Automatic rotation where the provider supports it; expiry monitored (§7.9), alert at 30/7/1 days.
* Credentials are issued separately for staging and production. Staging credentials never reach production data.

**Exit:** identities created by IAM pipeline (IaC, reviewed), connectivity test from staging gateway passes.

### 7.5 Stage 5: Tool allowlisting and policy binding

1. For each discovered tool, the reviewer assigns an **action class**: `read`, `write`, `destructive`, `financial`, `external-communication`, `code-execution`. MCP tool annotations (`readOnlyHint`, `destructiveHint`, etc.) are used as *input only*; the spec treats them as untrusted hints, and so do we.
2. Tools are exposed under a gateway namespace to avoid collisions across servers: `<server-alias>.<tool-name>` **[ASSUMPTION: exact separator TBD with architecture]**.
3. Allowlist entries bind `(server version, tool name, definition hash)` → set of roles/consumers from the role-permission matrix. Unlisted tools are hidden from `tools/list` and rejected on `tools/call`.
4. Optional per-tool policy (policy-as-code, e.g. OPA/Rego or Cedar **[OPEN]**): argument constraints (e.g. `amount <= 1000`), rate limits, time windows, required step-up/human approval for `financial`/`destructive`, data-loss-prevention on outputs.
5. Resources and prompts follow the same pattern (allowlist by URI template / prompt name + hash).

**Exit:** allowlist PR approved by Security (T1–T3) and the server owner; policies pass unit tests in CI.

### 7.6 Stage 6: Protocol and transport certification (staging)

Runs the conformance suite (§8) against the staging gateway path end-to-end: consumer → gateway → server, for every declared protocol version and transport, with the real staging credentials. Also: load test to the declared SLO (T1–T2), failure injection (server timeout, 5xx, malformed JSON-RPC) to verify gateway circuit breaking.

**Exit:** report attached to the version record. State → `Certified`.

### 7.7 Stage 7: Approval and activation

| Tier | Approvers for production activation |
|---|---|
| T1 | Security Architecture + Data Owner + Risk & Compliance + Business Sponsor + CAB |
| T2 | Security + Data Owner + Business Sponsor + CAB (standard change) |
| T3 | Security (or delegated AppSec champion) + Gateway Platform Team |
| T4 | Automated (all checks green) + Gateway Platform Team on-duty acknowledgement |

Activation steps (automated):
1. Publish version to the private registry with status `active` and visibility to the intended consumer groups only.
2. Canary: route a small share of consumers or a pilot agent first for T1–T2 **[ASSUMPTION: 24h canary]**.
3. Approval is **time-boxed**: recertification due in 6 months (T1), 12 months (T2/T3), 24 months (T4) **[ASSUMPTION]**.

### 7.8 Stage 8: Versioning and change management

Server versions follow SemVer, but the gateway decides the review path from **what actually changed**, not the version number:

| Detected change | Path |
|---|---|
| Image/artifact rebuild, same capability hashes, no new High CVEs | Automated (Stage 2 + 6), auto-activate |
| Tool description or annotation changed | Re-run tool definition scan; human review for T1–T2 |
| Tool input/output schema changed (compatible) | Stage 2, 5, 6; T3–T4 automated |
| Tool added | Stage 2–7 for that tool only (new allowlist entry) |
| Tool removed or breaking schema change | Requires deprecation of the old version (§7.10) and consumer notice |
| New protocol version or transport | Stage 6 for the new combination |
| New egress destination, new data category, hosting change | Full re-review at current tier (tier may change) |

* Multiple versions MAY be Active at once; consumers can pin to a version or follow the `stable` channel.
* Rollback = re-pointing the alias to the previous Active version; it is a pre-approved standard change.
* **Runtime drift detection:** the gateway re-hashes capability lists on every refresh (and honours the 2026-07-28 `ttlMs` cache hints). A hash not matching the approved inventory → affected tool is hidden immediately, server owner and SOC alerted. Whole server is `Suspended` if T1/T2 **[ASSUMPTION]**.

### 7.9 Stage 9: Health monitoring and continuous assurance

| Signal | Mechanism | Action on breach |
|---|---|---|
| Liveness/readiness | Synthetic probe through the gateway: `server/discover` for 2026-07-28 servers; `initialize`/`ping` for older ones (`ping` was removed in 2026-07-28) | Circuit breaker opens; owner paged per support hours |
| SLO (availability, latency, error rate) | OpenTelemetry metrics from the gateway, trace context propagated via `_meta` `traceparent` | Error budget alerts; repeated breach → review in ops forum |
| Capability drift | Hash comparison (§7.8) | Hide tool / suspend |
| New CVEs in deployed artifacts | Continuous SBOM re-scan | Critical: 72h to patch or suspend **[ASSUMPTION]** |
| Credential expiry | Key Vault events | Alert 30/7/1 days |
| Anomalous usage | SOC analytics on audit logs (volume spikes, new consumer patterns, sensitive arg values, denied-call bursts) | SOC triage; may suspend |
| Owner validity | HR/directory sync: owner team or contacts no longer exist | Mark **orphaned**; 30 days to reassign, then deprecate |
| Recertification due | Scheduler | Reminder at 60/30 days; lapse → deprecate (T3/T4) or suspend (T1/T2) |
| Unused servers | No calls in 90 days **[ASSUMPTION]** | Owner asked to justify or deprecate |

### 7.10 Stage 10: Deprecation

1. Owner (or GPT for policy reasons) opens a deprecation PR with reason, replacement and sunset date.
2. Minimum notice to consumers **[ASSUMPTION]**: T1/T2 90 days, T3/T4 30 days; security-driven deprecation can be immediate.
3. Registry status → `deprecated`; the gateway adds a deprecation notice in result `_meta` and emits usage reports per consumer so owners can migrate.
4. New consumers cannot be granted access to deprecated versions.

### 7.11 Stage 11: Offboarding (retirement)

Checklist, executed by automation with evidence captured:

- [ ] Traffic is zero for 7 days (or forced cutoff on sunset date)
- [ ] Remove allowlist entries and policies
- [ ] Revoke tokens; delete app-role assignments; disable and then delete workload identities and Key Vault secrets (soft-delete retention kept)
- [ ] Remove network rules / private endpoints
- [ ] Tear down runtime (for servers we host)
- [ ] Vendor: terminate data-processing agreement, obtain data deletion confirmation (third-party)
- [ ] Registry status → `retired`; record archived (read-only) with full history
- [ ] Audit logs retained per retention policy (**[OPEN]**: e.g. 7 years for banking records?)

### 7.12 Emergency suspension (kill switch)

Any of SOC, Security, GPT on-call or the Server Owner can suspend a server, a version, or a single tool. Suspension takes effect at the gateway within **60 seconds** **[ASSUMPTION]** across all instances, needs no CAB approval, and is reviewed afterwards. Reinstatement requires Security approval and a root-cause note.

## 8. Protocol version and transport compatibility

### 8.1 What the gateway has to handle (checked 2026-12-09)

| Protocol version | Transports | Notable for the gateway |
|---|---|---|
| 2024-11-05 | stdio, HTTP+SSE | Legacy. HTTP+SSE now formally Deprecated. |
| 2025-03-26 | stdio, Streamable HTTP (HTTP+SSE deprecated) | First OAuth authorization spec. |
| 2025-06-18 | stdio, Streamable HTTP | Resource indicators (RFC 8707) required, structured tool output, elicitation, no JSON-RPC batching. |
| 2025-11-25 | stdio, Streamable HTTP | Sessions via `Mcp-Session-Id`; experimental tasks; URL-mode elicitation; Client ID Metadata Documents. |
| **2026-07-28 (current)** | stdio, Streamable HTTP (stateless) | No `initialize` handshake and no sessions; version + capabilities in every request's `_meta`; mandatory `server/discover`; `Mcp-Method`/`Mcp-Name` headers; `subscriptions/listen`; Multi Round-Trip Requests replace server-initiated requests; `ttlMs`/`cacheScope` cache hints; Roots, Sampling, Logging and DCR deprecated (12-month minimum window). |

### 8.2 Gateway compatibility policy **[ASSUMPTION, to align with architecture]**

* **Northbound (to agents):** gateway speaks 2026-07-28 and 2025-11-25; older client versions supported only on request.
* **Southbound (to servers):** gateway supports all five versions above via per-version adapters. New onboardings MUST support 2025-06-18 or later; 2024-11-05 and HTTP+SSE accepted only for existing/vendor servers with a migration date.
* **stdio servers** are never run on gateway hosts or user machines. They run in isolated containers behind a stdio↔Streamable HTTP bridge managed by the platform.
* **Stateful (pre-2026) servers** behind a stateless (2026) front: the gateway maintains the upstream session and maps it; requires sticky routing to the adapter instance. Servers that rely on server-initiated sampling/elicitation are translated to MRTR `input_required` results where possible; where not, those capabilities are disabled and the server is marked "partial compatibility".
* A **compatibility matrix** per server version (which version/transport pairs passed certification) is stored in the registry and used for routing.

### 8.3 Conformance suite (minimum)

1. Version negotiation: correct version selection, `UnsupportedProtocolVersion` handling, behaviour when the client sends an unknown version.
2. Discovery: `server/discover` (2026) or `initialize` (older) returns consistent identity and capabilities.
3. Listing: deterministic `tools/list` ordering, cache hints present (2026), pagination.
4. Each allowlisted tool: valid call with fixture, invalid arguments → proper JSON-RPC error, output conforms to `outputSchema` where declared.
5. Transport: required headers (2026: `Mcp-Method`, `Mcp-Name`, header/body mismatch rejection), timeouts, large payloads, stream interruption behaviour.
6. Auth: rejects missing/expired/wrong-audience tokens; does not accept the caller's token if passed through.
7. Notifications: `subscriptions/listen` (2026) or `listChanged` (older) triggers gateway re-inventory.
8. Error resilience: gateway behaviour when the server returns malformed messages.

## 9. Operating at fleet scale

* **Curated mirror of public registries.** A scheduled job pulls the official MCP Registry (and selected aggregators) into a *quarantine* catalog. Nothing there is callable; teams pick a public server and the import becomes a normal registration request with metadata prefilled. Our private registry implements the official Registry OpenAPI so host applications can use it directly.
* **Self-service first.** Owners drive everything through PRs/portal; GPT only intervenes on failures. Target: T4 onboarding in under 1 business day without a human meeting.
* **Policy-as-code and reviewer routing.** CODEOWNERS-style rules route each PR to the right approvers based on tier and data category.
* **Batch operations.** Bulk re-scan on new CVE, bulk recertification campaigns, bulk suspension by tag (e.g. all servers using a vulnerable SDK version).
* **Fleet dashboards:** servers by state/tier/owner, protocol version distribution (drives deprecation campaigns), recertification backlog, orphaned servers, drift events, SLO compliance.
* **Quotas and cost attribution** per server and per consumer (tokens, calls), tagged to cost centres.

## 9a. External public servers and the first onboarding wave (added in v0.2)

Decision DEC-03 makes public, third-party MCP servers the first things the gateway governs. They are useful for proving the gateway and they are also the riskiest class of upstream we do not control, so they get these extra rules on top of §7:

1. **Hosting = `third-party-remote`** (or `packaged-run-by-us` for public packages we run). The +1 tier modifier in §4 applies, so a read-only public docs server lands at T3, not T4.
2. **No bank or personal data in arguments.** The gateway refuses arguments that contain secrets or card numbers, and a third-party manifest cannot relax that (SEC-010 R1 subset, ADR 0014); results that contain them are redacted by default. PII patterns are R2. In the lab, only synthetic data exists anyway.
3. **Pin everything.** Tool definitions are hashed at approval; any drift hides the changed tool until re-approved (LIFE-002). Packaged servers are pinned by image digest or package hash, never a floating tag (ONB-007).
4. **Egress per host.** Each server's manifest declares the exact hosts it may be reached on; the gateway's outbound client refuses anything else (architecture §10.4).
5. **Credentials are ours, not the agent's.** Where a public server needs a token (for example a GitHub PAT), it is a dedicated low-privilege credential stored in Key Vault and injected by the gateway, scoped to a test resource. Agent tokens never reach the upstream (IDN-003).
6. **Terms check.** The reviewer records the provider's terms-of-use URL and whether automated/enterprise use is allowed; recertify every 90 days **[ASSUMPTION]**.
7. **Exit plan.** Each external server records what breaks if the provider disappears and the replacement (DORA third-party register, CMP-005).

**First wave (proposed order, details and sources in `implementation-brief.md` §6):**

| # | Server | Why it is in the first wave | Expected tier |
|---|---|---|---|
| 1 | Microsoft Learn MCP server (remote, no auth) | Simplest real upstream: read-only, Streamable HTTP, no credentials | T3 (T4 + third-party) |
| 2 | `@modelcontextprotocol/server-everything` (packaged, run by us) | Official test server: all primitives, both protocol eras, stdio / Streamable HTTP / legacy SSE. Conformance fixture, not a business tool | T3 (packaged) |
| 3 | DeepWiki MCP server (remote, no auth, also has a legacy SSE endpoint) | Second public upstream for aggregation and namespacing; real legacy-SSE upstream | T3 |
| 4 | GitHub MCP server (remote, fine-grained PAT from Key Vault, scoped to a scratch repo) | First credentialed upstream. Starts read-only (`X-MCP-Readonly: true` set by the gateway); later write tools are enabled against the scratch repo to test deny-by-default and destructive-tool policy | T2 |
| 5 | MiniBank servers (`minibank-policy-mcp`, `minibank-mcp-l2`) | First internal servers; switch from "external" to "internal" rules | per review |

## 10. RACI

R = Responsible, A = Accountable, C = Consulted, I = Informed.

| Activity | Server Owner | Business Sponsor | Gateway Platform | Security | IAM | Data Owner / DPO | Risk & Compliance | CAB | SOC | Consumer Owner |
|---|---|---|---|---|---|---|---|---|---|---|
| Submit registration manifest | **R/A** | C | C | I | I | I | I | – | – | C |
| Tier assignment | C | I | R | **A** | – | C | C | – | – | – |
| Automated checks / sandbox | I | – | **R/A** | C | – | – | – | – | – | – |
| Security review & threat model | C | I | C | **R/A** | C | C | C | – | C | – |
| Privacy review / DPIA | C | C | I | C | – | **R/A** | C | – | – | – |
| Third-party risk assessment | C | C | I | C | – | C | **R/A** | – | – | – |
| Identity & credential issuance | C | – | C | C | **R/A** | – | – | – | – | – |
| Tool allowlisting & policies | C | C | R | **A** | – | C | I | – | – | C |
| Protocol/transport certification | C | – | **R/A** | I | – | – | – | – | – | – |
| Production approval (T1/T2) | C | R | C | R | – | R | R | **A** | I | I |
| Production approval (T3/T4) | C | I | R | **A** | – | – | – | I | – | I |
| Versioning / change submission | **R/A** | I | C | C | – | – | – | C | – | I |
| Health monitoring & SLO | R | I | **A** | – | – | – | – | – | C | I |
| Drift / anomaly response | R | I | R | C | – | – | – | – | **A** | I |
| Emergency suspension | C | I | R | C | – | – | I | I | **A** | I |
| Recertification | **R** | C | C | **A** | C | C | C | – | – | I |
| Deprecation | **R/A** | C | C | I | – | – | I | I | – | C |
| Offboarding & evidence | R | I | **A** | C | R | C | C | I | I | I |

## 11. Service levels for the procedure **[ASSUMPTION]**

| Tier | Target time from submission to production | Max review rounds before escalation |
|---|---|---|
| T1 | 15 business days | 3 |
| T2 | 10 business days | 3 |
| T3 | 5 business days | 2 |
| T4 | 1 business day | 1 |

## 12. Evidence and audit

Per server version, the following are retained immutably and linked from the registry record: manifest, capability inventory with hashes, scan reports, SBOM, signatures/provenance, threat model, review decisions and approvers, exceptions with expiry, certification report, allowlist and policy versions, every state transition, and deprecation/offboarding evidence. These map to control evidence for the compliance frameworks chosen in requirements **[OPEN]**.

## 13. Azure mapping for minibank lab (indicative only, nothing deployed)

| Need | Candidate Azure service **[ASSUMPTION; confirm in architecture.md]** |
|---|---|
| Registry DB & control plane | Azure Container Apps + Azure Database for PostgreSQL |
| Git / CI / reviewer routing | **GitHub** + GitHub Actions + CODEOWNERS (DEC-04); OIDC federation to Azure |
| Identities | Microsoft Entra ID (managed identities, app registrations, app roles) |
| Secrets | Azure Key Vault (RBAC mode, soft-delete + purge protection) |
| Artifacts & scanning | Azure Container Registry + Microsoft Defender for Containers |
| Sandbox / runtime for hosted servers | Separate Container Apps environment per stage, private VNet, egress via Azure Firewall |
| Telemetry & audit | Azure Monitor / Log Analytics, immutable storage (WORM) for audit archive, Microsoft Sentinel for SOC |
| Policy guardrails | Azure Policy on rg-minibank-lab |

## 14. Open questions

1. Which regulatory frameworks apply to minibank (e.g. PCI DSS, GDPR, DORA, SOC 2, ISO 27001, local banking regulator)? Drives tiering, retention and evidence.
2. Does minibank have an existing data classification scheme and TPRM process we should plug into?
3. ~~Git platform and CI?~~ **Answered (DEC-04):** GitHub; Claude Code implements and opens PRs, people review.
4. Policy engine preference: OPA/Rego, Cedar, or built-in Python rules?
5. Audit log retention period.
6. Is a T4 fully automated fast lane acceptable to Security, or must every server have a human approver?
7. Which older protocol versions must be supported on day one (do you already have 2024-11-05 / HTTP+SSE servers)?
8. Expected fleet size in year 1, and roughly what share is third-party vs internal? **Partly answered (DEC-03):** no list yet; servers arrive one by one, public third-party servers first.

## 15. Sources checked

* MCP specification 2026-07-28 changelog: https://modelcontextprotocol.io/specification/2026-07-28/changelog
* MCP 2026-07-28 release post: https://blog.modelcontextprotocol.io/posts/2026-07-28/
* MCP Registry overview (preview status, private registries, namespace verification, OpenAPI): https://modelcontextprotocol.io/registry/about
* MCP 2025-11-25 and 2025-06-18 changelogs: https://modelcontextprotocol.io/specification/2025-11-25/changelog, https://modelcontextprotocol.io/specification/2025-06-18/changelog
