# MCP Gateway: Requirements Specification

| Field | Value |
| --- | --- |
| Document | `docs/requirements.md` |
| Version | 0.2.3 (decisions DEC-01..11; 0.2.2 confirmed the scale targets, 0.2.3 adds license and budget) |
| Date | 2026-12-11 (v0.1: 2026-12-09) |
| Owner | Andrey |
| Status | Draft. Assumptions are marked **[A-nn]**, open questions **[Q-nn]** |
| Companion documents | `docs/architecture.md`, `docs/onboarding-procedure.md`, `docs/status-report-2026-12-10.md`, `docs/implementation-brief.md` (this document is the source of the requirement IDs the others trace to) |

---

## 1. Purpose and scope

### 1.1 Purpose

This document specifies the functional and non-functional requirements for an enterprise-grade **MCP Gateway**: a Python service that sits between MCP clients (people using AI hosts, and autonomous agents) and a large, heterogeneous fleet of MCP servers. The gateway is the single control point for discovery, identity, authorization, policy, audit and compliance for every MCP interaction in the organisation.

### 1.2 In scope

- A central **registry and catalog** of MCP servers, their tools, resources and prompts, with discovery for clients and agents.
- **Governance**: ownership, risk classification, approval workflow, versioning and lifecycle of servers and tools.
- **Authentication** of users, agents (workload/non-human identities) and MCP servers, and **authorization** through a role permissions matrix plus attribute-based policy.
- **Policy enforcement** in the request path (allow/deny, redaction, rate limits, human approval, content inspection).
- **Audit** and evidence for compliance (SOC 2, ISO/IEC 27001:2022, GDPR, HIPAA where relevant, and banking-sector rules where relevant).
- **Protocol and transport compatibility** across multiple MCP protocol revisions and transports (stdio, legacy HTTP+SSE, Streamable HTTP), including translation between them.
- **Onboarding and lifecycle** of hundreds to thousands of MCP servers, including bulk and automated onboarding.
- Deployment on **Azure first** (subscription/project "minibank", resource group `rg-minibank-lab`), with the design kept portable to **AWS** later.

### 1.3 Out of scope (this release)

- Building the MCP servers themselves (the gateway governs them; it does not implement business tools).
- Acting as an LLM gateway for model inference traffic (token metering of LLM calls, model routing). The gateway may integrate with one later; see [Q-07].
- Hosting a public MCP registry. The gateway runs a **private** registry, which the official registry explicitly recommends for private servers ([MCP Registry, "Relationship with Server Developers"](https://modelcontextprotocol.io/registry/about)).
- Any deployment action. This document does not create Azure resources.

---

## 2. Verified protocol baseline

The requirements below depend on the state of the MCP specification. These facts were checked against primary sources on 2026-12-09.

| Fact | Source |
| --- | --- |
| The **current** MCP revision is **2026-07-28**. Revisions are dated `YYYY-MM-DD` and marked Draft, Current or Final; individual features can be Deprecated with a minimum 12-month window. | [Versioning](https://modelcontextprotocol.io/docs/learn/versioning) |
| 2026-07-28 makes MCP **stateless**: the `initialize` handshake and the `Mcp-Session-Id` header are removed. Each request carries `io.modelcontextprotocol/protocolVersion` and client capabilities in `_meta`; on Streamable HTTP the version is also in the `MCP-Protocol-Version` header. | [2026-07-28 changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog), items 1-2 |
| New mandatory `server/discover` RPC advertises supported versions, capabilities and identity. Unsupported versions return `UnsupportedProtocolVersionError` (code `-32022`). | Same, items 3 and minor 12 |
| HTTP GET stream and `resources/subscribe` replaced by `subscriptions/listen`; SSE resumability (`Last-Event-ID`) removed. | Same, items 4 and 9 |
| Server-initiated requests (sampling, elicitation, roots) replaced by **Multi Round-Trip Requests** (`resultType: "input_required"`). | Same, items 7-8 |
| Streamable HTTP POSTs must carry `Mcp-Method` and `Mcp-Name` headers; list/read results carry `ttlMs` and `cacheScope` (`public`/`private`). OpenTelemetry `traceparent`/`tracestate`/`baggage` in `_meta` are documented. | Same, minor 2, 4, 5 |
| Tasks moved to an official extension `io.modelcontextprotocol/tasks`. | Same, item 6 |
| **Deprecated** in 2026-07-28: Roots, Sampling, Logging; the HTTP+SSE transport (deprecated since 2025-03-26); OAuth Dynamic Client Registration (in favour of Client ID Metadata Documents). | Same, "Deprecated" 1-4 |
| 2025-11-25 added: OIDC Discovery for AS discovery, incremental scope consent via `WWW-Authenticate`, URL-mode elicitation, Client ID Metadata Documents (CIMD), experimental tasks, tool-name guidance, HTTP 403 for invalid `Origin`. | [2025-11-25 changelog](https://modelcontextprotocol.io/specification/2025-11-25/changelog) |
| **Authorization** (HTTP transports): MCP server is an OAuth 2.1 resource server; MUST publish Protected Resource Metadata (RFC 9728); clients MUST send `resource` (RFC 8707); servers MUST validate the token audience and **MUST NOT accept or transit any other tokens** (no token passthrough); 401 for invalid tokens, 403 + `insufficient_scope` for step-up; RFC 9207 `iss` validation. stdio implementations SHOULD NOT use this flow and take credentials from the environment. | [Authorization (current)](https://modelcontextprotocol.io/specification/latest/basic/authorization) |
| Official auth **extensions**: OAuth Client Credentials (machine-to-machine) and Enterprise-Managed Authorization (enterprise IdP-controlled access). Both are opt-in and negotiated via the `extensions` capability. | [Authorization extensions](https://modelcontextprotocol.io/extensions/auth/overview) |
| The official MCP Registry is in **preview**, defines `server.json` and an OpenAPI interface that private registries can implement, and does not accept private servers. Its codebase is not designed for self-hosting. | [MCP Registry](https://modelcontextprotocol.io/registry/about) |
| Official Python SDK `mcp` 2.x is stable (2.0.0 released 2026-07-28, Python >= 3.10), implements 2026-07-28 and serves 2025-11-25 clients; client falls back from `server/discover` to `initialize`. WebSocket transport removed. | [PyPI mcp 2.0.0](https://pypi.org/project/mcp/2.0.0/), [Python SDK "What's new"](https://py.sdk.modelcontextprotocol.io/whats-new/) |
| Azure API Management can expose REST APIs or existing MCP servers as MCP servers, but supports **tools only** (no resources/prompts) and applies policies per MCP server, not per tool. | [APIM MCP overview](https://learn.microsoft.com/en-us/azure/api-management/mcp-server-overview) |

Not re-verified in this pass (from prior knowledge, to confirm in architecture): 2024-11-05 used HTTP+SSE; 2025-03-26 introduced Streamable HTTP and the first OAuth model; 2025-06-18 removed JSON-RPC batching, added structured tool output and elicitation, and made resource indicators mandatory.

**Consequence for the design.** The fleet the gateway governs will span at least five protocol revisions with two fundamentally different models (handshake/session-based up to 2025-11-25, stateless from 2026-07-28). Protocol bridging is therefore a core capability, not an edge case.

---

## 3. Assumptions and open questions

### 3.1 Assumptions

| ID | Assumption |
| --- | --- |
| A-01 | Microsoft Entra ID is the enterprise IdP for users, groups and workload identities in the first deployment. AWS deployment will federate with the same IdP or use Amazon Cognito / IAM Identity Center. |
| A-02 | The first deployment is a **lab** in `rg-minibank-lab` that processes **synthetic data only** (consistent with the MiniBank repository README). Compliance controls are built and evidenced, but no formal certification is in scope for the lab. |
| A-03 | Scale targets, **confirmed by Andrey on 2026-12-11 (DEC-09)** as the design target for R2 (production-grade); R1 does not have to reach them, but its data model must not rule them out. R1 onboards servers one at a time (DEC-03): up to **2,000** registered MCP servers, **50,000** tools, **20,000** human users, **5,000** agent identities, **2,000** requests/second sustained per region. |
| A-04 | Python 3.12+ with the official `mcp` 2.x SDK, an ASGI stack (e.g. FastAPI/Starlette + uvicorn) and asyncio. |
| A-05 | ~~APIM as edge~~ **Superseded by decision DEC-01 (2026-12-10):** Azure API Management is not part of the gateway flow for now. Agents connect directly to the gateway; the gateway terminates TLS behind its own ingress. |
| A-06 | Upstream MCP servers are owned by different teams and cannot all be upgraded on our schedule, so the gateway must adapt to them, not the reverse. |
| A-07 | Cost matters for the lab: the environment follows MiniBank's start/stop lifecycle and must tolerate being scaled to zero. |
| A-08 | Banking-style regulatory context (DORA, PCI DSS) is relevant as a design target because the host project is a banking sandbox, even though no real financial data is processed. |

### 3.2 Open questions

| ID | Question | Why it matters |
| --- | --- | --- |
| Q-01 | ~~Keep APIM in front of the gateway?~~ **Answered (DEC-01):** no APIM; direct access to the gateway. Whether to add App Gateway WAF / Front Door later stays open for R2. | Changes edge auth, cost and latency budget. |
| Q-02 | Does the target Entra tenant support what clients need for MCP auth (CIMD or pre-registration, RFC 8707 `resource`, RFC 9207 `iss`)? If not, the gateway needs its own OAuth authorization-server facade federated to Entra. | Determines whether NFR "standards conformance" can be met with Entra alone. |
| Q-03 | Which agent identity model: Entra workload identities / managed identities only, or also a dedicated agent identity product where available? **Partly answered (DEC-02):** the first clients are agents, so R1 uses Entra app registrations / managed identities with client-credentials tokens and app roles. Dedicated agent identity products stay open. | Shapes IDN requirements for agents. |
| Q-04 | Is HIPAA in scope for any real tenant later, or only as a template? | Drives PHI handling and BAA requirements. |
| Q-05 | Data residency: single region (e.g. West Europe) or multi-region? Is EU-only processing required? | GDPR transfer rules and DR design. |
| Q-06 | Audit retention period required by the organisation (default proposed below: 1 year searchable, 7 years archived). | Storage cost and legal hold. |
| Q-07 | Should the gateway later also mediate LLM traffic (sampling is deprecated, but agents still call models)? | Affects scope of R3. |
| Q-08 | Which policy language: OPA/Rego, Cedar, or both behind an abstraction? | Developer experience and AWS portability (Cedar is native to Amazon Verified Permissions). |
| Q-09 | Is a web admin portal required in R1, or are API + CLI + GitOps enough? **Working assumption (not confirmed):** API + CLI + GitOps on GitHub for R1. | Large effect on R1 effort. |

### 3.3 Decisions (2026-12-10, from Andrey)

| ID | Decision | Effect on this document |
| --- | --- | --- |
| DEC-01 | **APIM is not part of the MCP Gateway flow**, at least for now. | A-05 superseded; Q-01 answered; INT-002 deferred; APIM-exposed MCP APIs removed from R1 fixtures (DEP-004). |
| DEC-02 | **Clients are agents** (a set of existing and new agents) that **connect directly** to the gateway. | Agent identity and client-credentials auth come first (IDN-006, IDN-013); interactive human hosts (IDE/chat) move behind agents in R1 ordering but remain in scope. |
| DEC-03 | **MCP servers are added one by one.** There is no fixed list yet. Start with **publicly available MCP servers**, then add new ones through the onboarding procedure. | Bulk onboarding (ONB-002) and auto-discovery move to R2; external-server controls (egress allow-list, SSRF, tool pinning) are R1-critical; new REG-011. |
| DEC-04 | **Code lives on GitHub; Claude Code implements** the requirements and has GitHub and Azure access. | GitHub + GitHub Actions is the Git/CI platform (onboarding Q3 answered); new NFR-MAINT-003 on agent-friendly repo conventions. |
| DEC-05 | The gateway is a **universal product** to be published and shared; the client agents and their SDKs are not known. | PROTO-001/005 client-side support is needed in full for R1; NFR-PORT applies to deployment config, not only cloud; new NFR-MAINT-004 (publish-safe, deployment-neutral code). |
| DEC-06 | Claude Code creates the Entra app registrations and reports what it created and what needs a person. | IDN-013 objects are Terraform-managed. |
| DEC-07 | Repository `net9876/mcp-gateway`. | None beyond DEC-04. |
| DEC-08 | All infrastructure in Terraform; the environment is destroyed after testing and redeployed when needed. Budget to be decided. | New NFR-OPS-DR-001: destroy/redeploy without manual steps; registry state reproducible from Git. |
| DEC-09 | Scale targets in A-03 confirmed (2026-12-11): 2,000 servers, 50,000 tools, 20,000 users, 5,000 agents, 2,000 req/s per region. | A-03 marked confirmed; targets bind R2 design, R1 data model must not preclude them. |
| DEC-10 | License: MIT, same as Andrey's other public repos (2026-12-11). | NFR-MAINT-004 publish-safety applies from the first commit. |
| DEC-11 | Budget is set after implementation, based on a cost estimate (2026-12-11). | NFR-COST: the M4 deliverable includes a per-resource cost estimate. |

---

## 4. Actors and identities

| Actor | Description | Typical identity |
| --- | --- | --- |
| End user | A person using an AI host (IDE, chat app, Copilot Studio, custom app) that calls tools through the gateway. | Entra user (OIDC), groups |
| AI host / MCP client | The application that speaks MCP to the gateway on behalf of a user or agent. | OAuth client (CIMD URL, pre-registered client, or DCR for legacy) |
| Agent | An autonomous or semi-autonomous workload that calls tools without a person in the loop, or on behalf of one (delegation). | Workload identity / managed identity / client-credentials client; optional delegated user context |
| MCP server (upstream) | A tool provider behind the gateway: remote (HTTP) or local (stdio, run by the gateway). | Server identity: service principal, mTLS certificate, signed package |
| Server owner | Team accountable for an MCP server. | Entra user/group |
| Platform administrator | Operates the gateway itself. | Entra user with privileged role (PIM) |
| Security / governance officer | Approves servers, writes policy, reviews risk. | Entra user/group |
| Auditor / compliance | Read-only access to audit evidence. | Entra user/group |
| SOC / incident responder | Investigates alerts, can trigger kill switches. | Entra user/group |

---

## 5. Conventions

- **IDs**: `<AREA>-<nnn>`. Areas: PROTO, REG, ONB, LIFE, IDN, AUZ, POL, SEC, DATA, AUD, OBS, TEN, ADM, INT (functional); NFR-PERF, NFR-SCAL, NFR-AVAIL, NFR-SEC, NFR-PRIV, NFR-OPS, NFR-PORT, NFR-COST, NFR-MAINT, NFR-TEST (non-functional); CMP (compliance).
- **Priority** (MoSCoW): **M** = Must, **S** = Should, **C** = Could.
- **Release**: **R1** = MVP on Azure lab; **R2** = production-grade hardening and scale; **R3** = AWS and advanced features.
- Normative words MUST / SHOULD / MAY follow RFC 2119.

---

## 6. Functional requirements

### 6.1 Protocol and transport compatibility (PROTO)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| PROTO-001 | The gateway MUST accept client connections over **Streamable HTTP** for protocol revisions 2025-03-26, 2025-06-18, 2025-11-25 and 2026-07-28. | M | R1 |
| PROTO-002 | The gateway MUST support the **stateless 2026-07-28 model** (per-request `_meta` version and capabilities, `server/discover`, `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` headers, `resultType`, `subscriptions/listen`). | M | R1 |
| PROTO-003 | The gateway MUST support the **handshake/session model** (`initialize`, `Mcp-Session-Id`) for revisions up to 2025-11-25, on both its client-facing and upstream sides. | M | R1 |
| PROTO-004 | The gateway MUST **translate between protocol revisions** so that a client on revision X can use an upstream server on revision Y, including: session emulation for stateless upstreams and vice versa; mapping server-initiated requests (sampling, elicitation, roots) to and from Multi Round-Trip Requests where semantically possible; and returning a clear error where a feature cannot be bridged. | M | R1 (core pairs) / R2 (all pairs) |
| PROTO-005 | The gateway MUST support the legacy **HTTP+SSE** transport (2024-11-05) on both sides for backwards compatibility, flagged as **deprecated** in the catalog, with telemetry on remaining usage to drive retirement. | S | R1 |
| PROTO-006 | The gateway MUST run **stdio MCP servers** as managed, sandboxed workloads (container per server instance) and expose them to clients over Streamable HTTP. stdio servers MUST receive credentials from the environment/secret store, never from client tokens (per the spec's stdio guidance). | M | R1 |
| PROTO-007 | The gateway SHOULD let local clients reach the gateway through a **stdio bridge** (a small CLI that speaks stdio locally and Streamable HTTP to the gateway), so desktop hosts that only support stdio can be governed. | S | R2 |
| PROTO-008 | The gateway MUST implement version negotiation per revision: answer `server/discover` with the intersection of versions it can serve for that virtual server; return `UnsupportedProtocolVersionError` (or the pre-2026 equivalent) with the supported list. | M | R1 |
| PROTO-009 | The gateway MUST support tools, resources, resource templates, prompts, completions, progress and cancellation, list-changed notifications and subscriptions, for every revision where they exist. (APIM's tools-only limitation is a reason this is a Python component.) | M | R1 tools / R2 rest |
| PROTO-010 | The gateway SHOULD support the official **tasks extension** (`io.modelcontextprotocol/tasks`) and the experimental tasks of 2025-11-25, including long-running calls that outlive one HTTP request. | S | R2 |
| PROTO-011 | The gateway MUST honour and propagate `ttlMs` / `cacheScope`; it MUST NOT cache `cacheScope: "private"` results across principals. | M | R1 |
| PROTO-012 | The gateway MUST validate JSON-RPC 2.0 framing and MCP schemas (JSON Schema 2020-12 for tool input/output, including `$ref` resolution bounds) and reject malformed messages before they reach policy or upstreams. | M | R1 |
| PROTO-013 | The gateway MUST validate the `Origin` header on HTTP transports and respond 403 to invalid origins. | M | R1 |
| PROTO-014 | The transport layer MUST be pluggable so a future transport (or a new revision) can be added without changing the policy, audit or registry modules. | M | R1 |
| PROTO-015 | The gateway SHOULD expose **virtual MCP servers**: a single endpoint that composes selected tools from several upstreams (with namespacing to avoid name collisions), filtered per caller. | S | R2 |
| PROTO-016 | The gateway MUST handle broken streams per revision: for 2026-07-28, no resumability (client re-issues); for 2025-11-25 and earlier, support `Last-Event-ID` resumption where the upstream supports it. | M | R2 |
| PROTO-017 | The gateway MUST propagate W3C trace context (`traceparent`, `tracestate`, `baggage`) between HTTP headers and `_meta`. | M | R1 |

### 6.2 Registry and discovery (REG)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| REG-001 | The gateway MUST maintain a **private registry** of MCP servers whose server record is a superset of the official `server.json` format (name in reverse-DNS namespace, version, packages/remotes, transport, description). | M | R1 |
| REG-002 | The registry MUST expose a read API compatible with the **official MCP Registry OpenAPI** so that existing MCP hosts and aggregators can consume it. | S | R2 |
| REG-003 | Each server record MUST hold governance metadata: owner (team + accountable person), support contact, environment(s), data classification, risk tier, compliance tags (e.g. `pii`, `phi`, `pci`), approval state, supported protocol revisions and transports, auth method to upstream, SLA, cost centre. | M | R1 |
| REG-004 | The registry MUST keep a **tool/resource/prompt inventory** per server version, captured at onboarding and refreshed on change, including names, descriptions, input/output schemas, annotations (e.g. read-only, destructive, idempotent, open-world hints) and a content hash. | M | R1 |
| REG-005 | Discovery for callers MUST be **permission-filtered**: `tools/list` and catalog search return only what the caller may invoke. | M | R1 |
| REG-006 | The catalog MUST support search and filtering by name, capability, tag, owner, risk tier, data classification and status, for people (portal/CLI) and for agents (an MCP "catalog" server or REST API). | M | R1 (API) / R2 (portal) |
| REG-007 | The registry SHOULD import from upstream registries (official MCP Registry, vendor catalogs) into a **quarantine** state; imported entries are never callable until approved. | S | R2 |
| REG-008 | The registry MUST support multiple versions of the same server side by side, with routing by version label (e.g. `stable`, `canary`) and pinning per consumer. | M | R2 |
| REG-009 | The registry MUST record **health and conformance** status per server (last probe, supported revisions detected via `server/discover` or `initialize`, auth discovery result, latency). | M | R1 |
| REG-010 | The registry MUST be the source of truth for the gateway's routing table; changes MUST propagate to all gateway instances within 30 seconds. | M | R1 |
| REG-011 | The registry MUST distinguish **external public** servers (third-party, internet-hosted, not controlled by us) from internal ones, and apply stricter defaults to them: pinned tool definitions, egress allow-list entry per host, no user or bank data in arguments by default (DATA-004), and periodic re-verification of the provider's terms and endpoint (DEC-03). | M | R1 |

### 6.3 Onboarding (ONB)

Detailed procedure: `docs/onboarding-procedure.md`. The requirements it must satisfy:

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| ONB-001 | Onboarding MUST be **declarative**: a server is described by a manifest (YAML/JSON, `server.json`-compatible plus governance fields) stored in Git, and applied through API, CLI or a GitOps pipeline. | M | R1 |
| ONB-002 | Onboarding MUST support **bulk** operations (hundreds of manifests per run) with validation, dry-run, idempotency and per-item results. R1 needs only idempotent single-manifest apply (DEC-03). | M | R2 |
| ONB-003 | Onboarding MUST run an automated **intake pipeline**: schema validation, namespace ownership check, connectivity probe, protocol/transport detection, auth discovery (RFC 9728 PRM, AS metadata), capability and tool inventory, and a security scan (see SEC-010..014). | M | R1 |
| ONB-004 | Onboarding MUST assign a **risk tier** using the scale in `onboarding-procedure.md` §4 (**T1 Critical, T2 High, T3 Moderate, T4 Low**; aligned in v0.2, replacing the T0–T3 example of v0.1) from declared metadata plus scan results, and route to the approval workflow for that tier. | M | R1 |
| ONB-005 | New servers MUST start in **sandbox** state (callable only by owners and test identities) until approved. | M | R1 |
| ONB-006 | Onboarding SHOULD support **auto-discovery** of candidate servers (e.g. scanning Azure resources with an MCP tag, APIM MCP APIs, Kubernetes services with a label) to propose manifests for owners to confirm. | S | R2 |
| ONB-007 | stdio servers MUST be onboarded from a **pinned, signed artifact** (container image digest or package hash from an allow-listed registry), never from a floating tag. | M | R1 |
| ONB-008 | Onboarding MUST produce an audit record and an evidence bundle (scan results, approvals, manifest hash). | M | R1 |

### 6.4 Lifecycle management (LIFE)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| LIFE-001 | Each server MUST have a lifecycle state: `draft` → `sandbox` → `pending-approval` → `approved` → `deprecated` → `retired`, plus `suspended` (reachable from any active state). Transitions are audited and role-gated. | M | R1 |
| LIFE-002 | Any change to a server's **tool set, descriptions or schemas** (detected by hash comparison on refresh) MUST be treated as a new version that requires re-approval according to its risk tier. Until re-approved, the gateway serves the last approved definition or blocks the changed tools (configurable). This mitigates "rug-pull" / tool-poisoning attacks. | M | R1 |
| LIFE-003 | The platform MUST support a **kill switch**: suspend a server, a single tool, a client, an agent or a user globally within 60 seconds. | M | R1 |
| LIFE-004 | Deprecation MUST notify consumers (from audit data on who used it) and support a sunset date after which calls fail with a clear error. | S | R2 |
| LIFE-005 | Owners MUST re-certify their servers periodically (default every 180 days); unattested servers move to `suspended` after a grace period. | S | R2 |
| LIFE-006 | Credential rotation for upstream access (secrets, certificates) MUST be automated or alerted before expiry. | M | R1 |
| LIFE-007 | Managed stdio servers MUST support scale-to-zero, idle timeout and per-server resource limits (CPU, memory, wall-clock, egress). | M | R1 |

### 6.5 Identity and authentication (IDN)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| IDN-001 | Toward clients, the gateway MUST act as an **OAuth 2.1 resource server** per the MCP authorization spec: publish Protected Resource Metadata (RFC 9728) for every exposed endpoint, return 401 with `WWW-Authenticate` (`resource_metadata`, `scope`) when unauthenticated, and 403 `insufficient_scope` for step-up. | M | R1 |
| IDN-002 | Each exposed (virtual) MCP endpoint MUST have its own **canonical resource URI**, and the gateway MUST validate that the access token audience matches that URI (RFC 8707). | M | R1 |
| IDN-003 | The gateway MUST **never pass client tokens through** to upstream servers. Upstream calls use credentials obtained by the gateway: token exchange / on-behalf-of (RFC 8693, Entra OBO) for user-delegated calls, client credentials or managed identity for gateway-as-itself, mTLS, or per-server secrets from Key Vault. | M | R1 |
| IDN-004 | The gateway MUST support client registration by **pre-registration** and **Client ID Metadata Documents**, and SHOULD support Dynamic Client Registration only for legacy clients (deprecated in 2026-07-28). If the IdP lacks these features, the gateway MUST provide an authorization-server facade federated to the IdP [Q-02]. | M | R1 |
| IDN-005 | Users MUST authenticate through the enterprise IdP (OIDC) with MFA and Conditional Access enforced by the IdP; the gateway MUST consume `acr`/`amr` claims to allow policies such as "destructive tools require phishing-resistant MFA". | M | R1 |
| IDN-006 | **Agents** MUST have first-class identities distinct from users and from the host application: each agent has an ID, owner, purpose, allowed servers/tools, and credential type (managed identity, workload identity federation, client credentials, certificate). Anonymous or shared agent identities MUST be rejected. | M | R1 |
| IDN-007 | The gateway MUST support **delegation chains**: when an agent acts on behalf of a user, both identities (actor and subject) are carried (e.g. RFC 8693 `act` claim) and evaluated by policy, and recorded in audit. | M | R2 |
| IDN-008 | The gateway SHOULD support the official MCP auth extensions: **OAuth Client Credentials** (machine-to-machine) and **Enterprise-Managed Authorization** (IdP-issued identity assertions). | S | R2 |
| IDN-009 | **MCP servers MUST authenticate to the gateway** where they initiate contact (registration callbacks, health reports, notifications) and the gateway MUST authenticate upstream servers it calls (TLS server certificate validation with pinned CA or private endpoint; optional mTLS). | M | R1 |
| IDN-010 | The gateway MUST validate tokens fully: signature via JWKS with key rotation, `iss`, `aud`, `exp`/`nbf`, `azp`/client, token type, and reject tokens from non-allow-listed issuers. Opaque tokens MUST be introspected. | M | R1 |
| IDN-011 | The gateway MUST support short-lived credentials only toward upstreams (default access-token lifetime ≤ 60 minutes) and MUST cache exchanged tokens per (subject, actor, upstream, scope) without cross-principal reuse. | M | R1 |
| IDN-012 | Administrative access MUST require privileged, time-bound role activation (e.g. Entra PIM) and MFA. | M | R1 |
| IDN-013 | **Agents connect directly** (DEC-02): the gateway MUST accept Entra client-credentials access tokens (app registration with certificate or federated credential, or managed identity) whose audience is the gateway's application ID URI, map the token's `appid`/`azp` to a registered agent record (IDN-006), and authorize by app roles assigned to that agent. Client secrets SHOULD be allowed only in the lab. | M | R1 |
| IDN-013 | The gateway SHOULD support **user consent** to upstream third-party OAuth servers (e.g. SaaS tools) through a gateway-managed credential vault, with the user able to see and revoke grants. | S | R2 |

### 6.6 Authorization and role permissions matrix (AUZ)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| AUZ-001 | Authorization MUST be evaluated on **every** MCP request (list, call, read, get, subscribe), not only at connection time. | M | R1 |
| AUZ-002 | The authorization model MUST combine **RBAC** (roles assigned to users, groups, agents, clients) with **ABAC** (attributes of subject, actor, client, server, tool, arguments, data classification, time, location/network, device compliance, risk score). | M | R1 |
| AUZ-003 | Permissions MUST be expressible at granularity **tenant → server → tool/resource/prompt → argument constraint** (e.g. `payments.lookup` allowed only where `account_id` belongs to caller's branch). | M | R1 (tool) / R2 (argument) |
| AUZ-004 | The gateway MUST map MCP scopes and tool-level permissions consistently: scopes advertised in PRM (`scopes_supported`) are minimal; tool-specific scopes are requested via step-up. | M | R1 |
| AUZ-005 | Default MUST be **deny**. An agent or client can never exceed the permissions of the user it acts for (intersection rule) when delegating. | M | R1 |
| AUZ-006 | The system MUST enforce **separation of duties**: a server owner cannot approve their own server for T2/T3; a policy author cannot deploy their own policy to production without a second approver. | M | R2 |
| AUZ-007 | The platform MUST support **just-in-time** elevation for tools marked high-risk (time-bound grant with justification and approval). | S | R2 |
| AUZ-008 | Authorization decisions MUST be explainable: each decision records the policy IDs and versions that matched, and admins can run "why was X denied?" queries. | M | R1 |
| AUZ-009 | Access reviews: the platform MUST produce periodic access-review campaigns (who/what can call which T2/T3 tools) for owners to confirm or revoke. | S | R2 |

**Baseline role permissions matrix** (platform roles; tool-level permissions are separate and data-driven).

Legend: ✔ allowed · ◐ allowed for own servers/scope only · ✖ not allowed · ⚑ requires second approver

| Capability | Platform admin | Security officer | Server owner | Policy author | Developer | Agent operator | End user | Agent (runtime) | Auditor | SOC responder |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Configure gateway, tenants, IdP trust | ✔⚑ | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ |
| Register / update server manifest | ✔ | ✖ | ◐ | ✖ | ◐ (sandbox) | ✖ | ✖ | ✖ | ✖ | ✖ |
| Approve server T0–T1 | ✔ | ✔ | ✖ (own) | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ |
| Approve server T2–T3 | ✖ | ✔⚑ | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ |
| Suspend / kill switch | ✔ | ✔ | ◐ | ✖ | ✖ | ◐ (own agents) | ✖ | ✖ | ✖ | ✔ |
| Author policy | ✖ | ✔ | ✖ | ✔ | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ |
| Deploy policy to production | ✔⚑ | ✔⚑ | ✖ | ✖ (own) | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ |
| Grant tool access to users/groups | ✔ | ✔ | ◐ | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ |
| Register agent identity | ✔ | ✖ | ✖ | ✖ | ✖ | ✔ | ✖ | ✖ | ✖ | ✖ |
| Grant tool access to agents | ✔ | ✔ | ◐ (T0–T1) | ✖ | ✖ | ✖ (request only) | ✖ | ✖ | ✖ | ✖ |
| Browse catalog | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ (filtered) | ✔ (filtered) | ✔ | ✔ |
| Invoke tools | ✖ (by default) | ✖ | ◐ (sandbox) | ✖ | ◐ (sandbox) | ✖ | per grant | per grant | ✖ | ✖ |
| Read audit (metadata) | ✔ | ✔ | ◐ | ✖ | ✖ | ◐ | own activity | ✖ | ✔ | ✔ |
| Read audit payloads (may contain PII) | ✖ | ⚑ | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ | ⚑ | ⚑ |
| Export evidence | ✖ | ✔ | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ | ✔ | ✖ |
| Manage secrets for upstreams | ✔ | ✖ | ◐ (write-only) | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ | ✖ |

Notes: Platform admins do not get data-plane tool access by default (separation of duties). Payload access (⚑) is break-glass with justification and is itself audited.

### 6.7 Policy enforcement (POL)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| POL-001 | The gateway MUST have a **policy decision point (PDP)** separate from the enforcement point, with policies as code, versioned in Git, tested in CI, and hot-reloaded without restart [Q-08]. | M | R1 |
| POL-002 | Policies MUST be evaluable at these hooks: connection/auth, discovery (`list`), pre-invoke (request args), post-invoke (response content), notifications/subscriptions, and admin operations. | M | R1 |
| POL-003 | Policy outcomes MUST include: allow, deny (with safe error), **redact/transform** (request or response), **require human approval** (step-up via elicitation/MRTR or out-of-band approval, e.g. Teams), rate-limit, log-only (shadow mode). | M | R1 (allow/deny/log/rate) / R2 (rest) |
| POL-004 | Policies MUST support **shadow mode** (evaluate and log, don't enforce) for safe rollout, with a diff report against the enforced policy. | M | R1 |
| POL-005 | The gateway MUST enforce **rate limits and quotas** with burst and sustained limits and hard per-agent caps (per hour and per UTC day; per task in R2). Scopes: gateway-wide, agent, agent+server, agent+server+tool, server (upstream protection), and destructive tools as a separate cap; tenant, user and client scopes in R2 (TEN-002, delegated identity). Every key is derived from the verified token and the registry, never from a header or argument the caller controls. Semantics are in POL-010. Limit values in docs and manifests are configurable examples, not approved defaults. *(Clarified 2026-12-12: task 01M9MGWK; R1 implemented per replica in M3, shared in M6.)* | M | R1 (agent, server, tool, global, destructive; hour/day) / R2 (tenant, user, client, task) |
| POL-010 | **Admission semantics** for POL-005: (a) a rate is a token bucket (capacity = burst, continuous refill = sustained rate); (b) a quota is a hard count in a **fixed UTC window** (hour starting at :00, day starting at 00:00 UTC) that resets at the window boundary; rolling windows are not used in R1; (c) one admission check covers all applicable scopes and is **all or nothing**: when any scope refuses, none is debited; (d) every admitted `tools/call` counts, including ones that later fail upstream or time out; a retry is a new attempt and is counted again; (e) a tool MAY carry a weight (default 1) that it consumes from rates and quotas; (f) the refusal reports the scope, the limit and the time until the next token or window (POL-013). Concurrency is POL-012; cost attribution is OBS-005 and call counts are not a dollar budget. | M | R1 |
| POL-011 | **Traffic-control configuration** lives in Git with the registry (gateway settings plus manifest `limits`), is validated by schema in CI, and is applied as part of the same atomic registry snapshot: an invalid snapshot is refused and the last known good one stays active (NFR-AVAIL-003). Audit events carry the snapshot revision. All applicable limits must pass; a server or tool limit can only tighten the gateway baseline, and tenant overrides cannot go below the baseline floor (POL-009, R2). OPA decides authorization; the stateful counters run in the gateway's admission stage after an allow, so a denied call never consumes quota. | M | R1 |
| POL-012 | **Concurrency limits**: at most N in-flight `tools/call` per agent, per server (bulkhead, NFR-AVAIL-004) and optionally per agent+tool, held as leases with a request ID and a TTL. A lease is released exactly once on success, error, timeout or client cancellation; an expired lease (crashed replica) frees the slot even if the upstream keeps working, which is documented as the accepted gap. No queueing by default: a call that finds no free slot is refused at once. | M | R1 |
| POL-013 | **Refusals are protocol-correct and consistent.** Before an MCP request is parsed (abuse limits on the HTTP endpoint), the gateway answers HTTP 429 with `Retry-After`. For an admitted MCP request it answers a JSON-RPC error: `-32004` for rate, quota and concurrency, with `data` = `policy_id`, `scope`, `limit`, `retry_after_seconds` and `request_id`; `-32007` when the state store or another gateway dependency is unavailable (the HTTP-level equivalent is 503). The response never reveals other agents' usage. Conformance tests cover both client eras. | M | R1 |
| POL-006 | The gateway MUST enforce **payload limits** (request/response size, nesting depth, number of items) and **timeouts** per tool. | M | R1 |
| POL-007 | Policies MUST be able to restrict tool **chaining** for agents (e.g. an agent that has read from a T2 data source may not call an open-world tool in the same task) to reduce exfiltration paths. | S | R2 |
| POL-008 | Policy evaluation latency MUST meet NFR-PERF-002; on PDP unavailability the gateway MUST **fail closed** for T1–T3 and MAY fail open (configurable, audited) for T4. | M | R1 |
| POL-009 | The platform MUST ship a **baseline policy pack** (default deny, destructive-tool approval, PII redaction, egress allow-list, per-tier rate limits) that tenants can extend but not weaken below a floor. | M | R1 |

### 6.8 Threat protection (SEC)

Driven by the MCP security best practices and authorization security considerations, plus OWASP guidance for LLM and agentic applications.

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| SEC-001 | Prevent **confused deputy**: the gateway's own upstream credentials are scoped per server; consent for third-party AS flows is per client and per user; no static client ID shared across tenants without per-client consent. | M | R1 |
| SEC-002 | Prevent **token passthrough** (IDN-003) and **token leakage**: tokens never in URLs, logs or audit payloads; strip `Authorization` and custom auth headers before forwarding. | M | R1 |
| SEC-003 | Prevent **SSRF**: outbound calls (upstreams, PRM/AS metadata, CIMD URLs) only to allow-listed destinations; block link-local, metadata endpoints (e.g. 169.254.169.254) and private ranges unless explicitly allowed. | M | R1 |
| SEC-004 | Mitigate **tool poisoning / description injection**: scan tool names, descriptions and schemas at onboarding and on change for injection patterns, hidden Unicode, excessive length; flag and require review. | M | R1 |
| SEC-005 | Mitigate **indirect prompt injection in responses**: optional response inspection (classifier or rules) with actions block, annotate or redact; configurable per risk tier. | S | R2 |
| SEC-006 | Prevent **tool name shadowing / collision** across servers in a virtual endpoint by mandatory namespacing and collision detection. | M | R1 |
| SEC-007 | **Session/request hijacking**: for session-based revisions, session IDs are random, bound to the authenticated principal, and never used for authentication. | M | R1 |
| SEC-008 | **Sandbox** managed stdio servers: non-root, read-only filesystem, seccomp/AppArmor default, no host mounts, egress restricted to declared destinations, per-server identity. | M | R1 |
| SEC-009 | **Supply chain**: SBOM and vulnerability scan for every managed server image; block critical CVEs at onboarding; signature verification (e.g. Sigstore/Notation). | M | R1 |
| SEC-010 | **DLP**: detect and act on secrets, credentials, PII, PCI (PAN) and PHI patterns in requests and responses, per policy. | M | R2 (R1: secrets + PAN) |
| SEC-011 | **Anomaly detection**: alert on unusual call volume, new tool use by an agent, off-hours privileged use, repeated denials, scope-escalation loops. | S | R2 |
| SEC-012 | The gateway itself MUST pass OWASP ASVS Level 2 for its admin API and portal. | M | R2 |
| SEC-013 | **Human-in-the-loop** for destructive or open-world tools (annotations or policy) using elicitation/MRTR where the client supports it, otherwise out-of-band approval. | M | R2 |

### 6.9 Data protection (DATA)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| DATA-001 | All traffic MUST use TLS 1.2+ (TLS 1.3 preferred); internal traffic MUST stay on private networking (VNet, private endpoints) where the upstream supports it. | M | R1 |
| DATA-002 | Data at rest (registry, policy store, audit, token cache) MUST be encrypted; customer-managed keys MUST be supported for audit and token stores. | M | R1 (platform keys) / R2 (CMK) |
| DATA-003 | Tool request/response **payloads are not stored by default**. Payload capture is opt-in per server/tool with retention, redaction and access controls. | M | R1 |
| DATA-004 | Data classification of each server/tool MUST drive policy defaults (e.g. `restricted` → payload logging off, DLP on, region pinning). | M | R1 |
| DATA-005 | The platform MUST support **data residency**: pin processing and storage of a tenant to configured regions [Q-05]. | S | R2 |
| DATA-006 | Secrets MUST live only in a managed secret store (Azure Key Vault; AWS Secrets Manager later), accessed with managed identity. | M | R1 |

### 6.10 Audit (AUD)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| AUD-001 | Every MCP request MUST produce an audit event with at least: timestamp (UTC, ms), request ID, trace ID, tenant, subject (user), actor (agent), client ID, source IP/network, gateway instance, server ID+version, method, tool/resource/prompt name, argument **hash** (and redacted args if enabled), decision, matched policy IDs+versions, upstream status, latency, bytes, error code. | M | R1 |
| AUD-002 | Every administrative and governance action (manifest change, approval, policy deploy, role grant, kill switch, break-glass) MUST be audited with before/after state. | M | R1 |
| AUD-003 | Audit records MUST be **tamper-evident**: append-only store, hash chaining or signed batches, and storage with immutability (e.g. Azure Blob immutable storage / WORM). | M | R1 |
| AUD-004 | Audit MUST be streamable to a SIEM (Microsoft Sentinel first; generic via OpenTelemetry/syslog/Event Hubs). | M | R1 |
| AUD-005 | Retention MUST be configurable per tenant; default proposal: 1 year searchable, 7 years archived, legal hold supported [Q-06]. | M | R1 |
| AUD-006 | Audit search MUST answer within 10 s for the last 30 days: "who called tool X", "what did agent Y do in task Z", "which users accessed server S". | S | R2 |
| AUD-007 | Personal data in audit MUST be minimised and support GDPR erasure via pseudonymisation of subject identifiers (keyed hash with tenant key) where legal retention allows. | M | R2 |
| AUD-008 | Audit loss MUST be prevented: if the audit pipeline is unavailable, the gateway buffers durably and, beyond a configured threshold, **fails closed** for T2–T3 tools. | M | R1 |

### 6.11 Observability (OBS)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| OBS-001 | OpenTelemetry traces, metrics and logs for every hop (client → gateway → PDP → upstream), exported over OTLP to a backend chosen by configuration; the R1 lab uses Grafana Cloud (ADR 0013). | M | R1 |
| OBS-002 | Standard metrics: requests, errors, latency percentiles per server/tool/client, policy decisions, upstream health, token-exchange latency, protocol revision mix, deprecated-transport usage. | M | R1 |
| OBS-003 | Per-server **health checks** (synthetic `server/discover`/`initialize` + `tools/list`) with circuit breaking and automatic suspension after configurable failure thresholds. | M | R1 |
| OBS-004 | Dashboards for owners (their servers), platform (fleet), and security (denials, anomalies). | S | R2 |
| OBS-005 | Usage and cost attribution per tenant, team, agent and server. | S | R2 |
| OBS-006 | Traffic-control metrics: admitted and refused calls by scope type and reason, in-flight leases, limit-store errors and latency, breaker state per server, effective limits. Metric labels stay low-cardinality (server, scope type, reason); per-agent and per-user detail goes to the audit log, not to metric labels. | M | R1 |

### 6.12 Multi-tenancy (TEN)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| TEN-001 | The data model MUST be tenant-aware from R1 (tenant = business unit or environment), even if the lab runs one tenant. | M | R1 |
| TEN-002 | Tenants MUST be isolated for registry visibility, policy, audit, quotas and keys; cross-tenant server sharing is explicit and audited. | M | R2 |
| TEN-003 | Environments (dev/test/prod) MUST be separable either as tenants or as separate deployments, with promotion of manifests and policies through Git. | M | R1 |

### 6.13 Administration and interfaces (ADM)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| ADM-001 | A versioned **admin REST API** (OpenAPI 3.1) covers every administrative capability; the portal and CLI use only this API. | M | R1 |
| ADM-002 | A **CLI** (`mcpgw`) for onboarding, bulk operations, policy test/deploy, and audit queries. | M | R1 |
| ADM-003 | **GitOps**: manifests, policies and role bindings can be managed as code with CI validation and PR-based approval. | M | R1 |
| ADM-004 | A **web portal** for catalog browsing, approvals, access requests and dashboards [Q-09]. | S | R2 |
| ADM-005 | **Self-service access requests**: users/agent operators request tool access; requests route to owners/approvers with SLA and expiry. | S | R2 |
| ADM-006 | The gateway SHOULD expose its own **management MCP server** (read-only catalog and audit queries by default) so administrators can use AI hosts to operate it, under the same policies. | C | R3 |

### 6.14 Integrations (INT)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| INT-001 | Microsoft Entra ID (OIDC, groups, app roles, managed identities, OBO, PIM). | M | R1 |
| INT-002 | Azure API Management as optional edge or as an upstream source of MCP servers (APIM-exposed REST-as-MCP). **Deferred by DEC-01.** | C | R3 |
| INT-003 | Microsoft Sentinel / Log Analytics for SIEM; Microsoft Defender for Cloud for posture. | M | R1 |
| INT-004 | ITSM/approval channel (Teams adaptive cards or Power Automate, consistent with MiniBank's existing approval assets). | S | R2 |
| INT-005 | AWS equivalents (Cognito or IAM Identity Center federation, Secrets Manager, CloudWatch, Security Hub, Amazon Verified Permissions if Cedar is chosen). | M | R3 |

---

## 7. Non-functional requirements

### 7.1 Performance (NFR-PERF)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| NFR-PERF-001 | Gateway-added latency (excluding upstream time) p95 ≤ **30 ms**, p99 ≤ **80 ms** for `tools/call` with cached token and policy decision. | M | R2 (R1 target p95 ≤ 75 ms) |
| NFR-PERF-002 | Policy decision p95 ≤ 5 ms (in-process or sidecar PDP). | M | R1 |
| NFR-PERF-003 | Token exchange (cache miss) p95 ≤ 250 ms; cache hit ratio ≥ 90 % in steady state. | S | R2 |
| NFR-PERF-004 | Support streaming responses and long-running calls up to 30 minutes (longer via tasks). | M | R1 |

### 7.2 Scalability (NFR-SCAL)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| NFR-SCAL-001 | Horizontally scalable, stateless data plane; any shared state (session mapping for pre-2026 revisions, rate limits, quotas, concurrency leases, token cache) in an external store behind the `StateStore`-style ports. R1 lab: PostgreSQL (owner decision 2026-12-12); Redis when load needs it, and before the R2 target (DEC-09). The in-process store is allowed **only with one data-plane replica**, enforced by configuration validation and Terraform, so limits never silently become per replica. | M | R1 |
| NFR-SCAL-005 | **Shared-state failure:** when the limit store is unreachable, admission fails closed for hard caps (quotas), concurrency and destructive tools (`-32007`); a server MAY be configured to keep serving non-destructive calls under its local token buckets only, and each such call is audited as degraded. After a restart or failover, hard caps are recovered from durable state or conservatively (the window counts as used up to its cap). Multi-region quota consistency is R3. | M | R1 |
| NFR-SCAL-002 | Meet the scale targets in [A-03]; registry operations O(log n) or better in number of servers and tools. | M | R2 |
| NFR-SCAL-003 | Bulk onboarding of 500 manifests completes in ≤ 30 minutes, excluding human approval. | S | R2 |
| NFR-SCAL-004 | Managed stdio server pool scales per server independently, including to zero. | M | R1 |

### 7.3 Availability and resilience (NFR-AVAIL)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| NFR-AVAIL-001 | Production SLO: **99.9 %** monthly for the data plane (R2), 99.95 % with multi-region (R3). The lab has no SLO and may be stopped [A-07]. | M | R2 |
| NFR-AVAIL-002 | Zone-redundant deployment in production; no single point of failure in data plane, PDP, cache, or audit buffer. | M | R2 |
| NFR-AVAIL-003 | Control-plane outage MUST NOT stop the data plane: instances keep serving from last-known-good registry and policy snapshots for at least 24 h. | M | R1 |
| NFR-AVAIL-004 | Upstream isolation: bulkheads, timeouts, retries with jitter only for idempotent operations, circuit breakers per server. | M | R1 |
| NFR-AVAIL-006 | **Circuit breaker per upstream** (NFR-AVAIL-004, OBS-003): states closed, open and half-open; opens after a configurable number of failures in a rolling window, counting only transport errors, timeouts, HTTP 5xx and 429 (not tool errors or `isError` results); stays open for a cool-down (honouring the upstream's `Retry-After` when longer), then lets a bounded number of probe calls through. Open circuits refuse calls at once with `-32002`. Each transition is audited. The breaker is temporary and separate from governance suspension (LIFE-003, OBS-003 auto-suspend). Per replica in R1; shared in R2. Non-idempotent or destructive calls are never retried automatically. | M | R1 |
| NFR-AVAIL-007 | **Adaptive throttling** per upstream from latency, error, timeout and 429 signals (AIMD or equivalent) with configured minimum and maximum, hysteresis and gradual recovery; never above the static limits; safe defaults when telemetry is stale. Needs no new cloud resource. | S | R2 |
| NFR-AVAIL-005 | Disaster recovery: RPO ≤ 15 min for registry/policy, ≤ 0 for audit already acknowledged; RTO ≤ 4 h (R2), ≤ 1 h (R3). | S | R2 |

### 7.4 Security (NFR-SEC)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| NFR-SEC-001 | Secure SDLC: threat model (STRIDE) per release, SAST, dependency and container scanning, secret scanning, signed builds, SBOM. | M | R1 |
| NFR-SEC-002 | No long-lived secrets in code, config or pipelines; managed identity / workload identity federation everywhere possible. | M | R1 |
| NFR-SEC-003 | Annual penetration test (production), including MCP-specific abuse cases (token passthrough, SSRF via metadata URLs, tool poisoning). | M | R2 |
| NFR-SEC-004 | Hardened runtime: minimal base images, non-root, read-only root FS, network policies, private endpoints for PaaS dependencies. | M | R1 |
| NFR-SEC-005 | Cryptography: FIPS 140-validated modules where the platform offers them; keys in Key Vault/Managed HSM. | S | R2 |

### 7.5 Privacy (NFR-PRIV)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| NFR-PRIV-001 | Privacy by design and by default (data minimisation, payload capture off, pseudonymised audit IDs). | M | R1 |
| NFR-PRIV-002 | Record of processing activities and a DPIA template for the gateway and for each T2/T3 server. | M | R2 |
| NFR-PRIV-003 | Support data-subject access and erasure requests within the limits of legal retention. | M | R2 |

### 7.6 Operability (NFR-OPS)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| NFR-OPS-001 | Infrastructure as code (Terraform, consistent with MiniBank `infra/`), with environment parameters and no manual portal steps. | M | R1 |
| NFR-OPS-002 | Zero-downtime upgrades (rolling/blue-green) and backward-compatible config/schema migrations. | M | R2 |
| NFR-OPS-003 | Runbooks for: kill switch, upstream outage, IdP outage, audit pipeline outage, key rotation, incident response. | M | R2 |
| NFR-OPS-004 | Configuration and policy changes are versioned, reviewable and roll-back-able in ≤ 5 minutes. | M | R1 |

### 7.7 Portability (NFR-PORT)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| NFR-PORT-001 | Cloud-specific services MUST sit behind interfaces (identity provider, secret store, cache, audit sink, object store, container runtime, metrics exporter) so that an AWS implementation is an adapter, not a rewrite. | M | R1 |
| NFR-PORT-002 | The gateway MUST run as an OCI container on Azure Container Apps or AKS (Azure), and on ECS/Fargate or EKS (AWS), and locally via Docker Compose for development. | M | R1 (Azure + local) / R3 (AWS) |
| NFR-PORT-003 | No proprietary policy or data formats: manifests are `server.json`-compatible, policies are OPA/Rego or Cedar, audit is OpenTelemetry/OCSF-compatible JSON. | S | R2 |

### 7.8 Cost (NFR-COST)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| NFR-COST-001 | The lab deployment MUST support **stop/start** and scale-to-zero consistent with the MiniBank lifecycle scripts; idle cost target ≤ a small fixed amount per day (to be set by owner). | M | R1 |
| NFR-COST-002 | Per-tenant cost visibility (OBS-005) and budgets with alerts. | S | R2 |

### 7.9 Maintainability and testability (NFR-MAINT, NFR-TEST)

| ID | Requirement | Pri | Rel |
| --- | --- | --- | --- |
| NFR-MAINT-001 | Python 3.12+, typed (mypy strict on core), formatted and linted (ruff), modular packages: transport, protocol adapters, registry, identity, policy, audit, admin. | M | R1 |
| NFR-MAINT-002 | One protocol adapter per revision (2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25, 2026-07-28), isolated so a revision can be retired by removing one adapter. Same model as `onboarding-procedure.md`. | M | R1 |
| NFR-MAINT-003 | The code is implemented by an AI coding agent (Claude Code) on GitHub (DEC-04). The repository MUST therefore carry a `CLAUDE.md` with build/test commands and conventions, keep every requirement ID traceable from code/tests (`# req: AUZ-001` markers or test names), gate merges on CI (lint, type check, tests, policy tests, IaC validate), use short-lived OIDC federation from GitHub Actions to Azure (no stored cloud secrets), and require human review of every PR that changes infrastructure, policy floors or identity code. | M | R1 |
| NFR-MAINT-004 | The code base MUST be deployment-neutral and safe to publish (DEC-05): no tenant, subscription, organisation-specific names or personal data in code, tests, docs or history; organisation-specific values (issuer, audience, governance `_meta` namespace, names, tags) are configuration; a quick start runs without any cloud account. | M | R1 |
| NFR-OPS-DR-001 | Each environment MUST be destroyable and recreatable from Terraform and Git alone (DEC-08): the registry is rebuilt from Git manifests, lab-only settings allow clean destroy (no locked immutability, no purge-protected names blocking redeploy), and any inputs that cannot be recreated are documented. | M | R1 |
| NFR-TEST-001 | Conformance test suite run against every supported revision × transport pair (client side and upstream side), using reference servers built with the official SDK. | M | R1 |
| NFR-TEST-002 | ≥ 85 % line coverage on policy, identity and audit modules; property-based tests for protocol translation. | M | R1 |
| NFR-TEST-003 | Security regression tests for every SEC requirement; policy unit tests required for every policy change. | M | R1 |
| NFR-TEST-004 | Load tests demonstrating NFR-PERF and NFR-SCAL before each production release. | M | R2 |

---

## 8. Compliance requirements (CMP)

The gateway does not make an organisation compliant by itself; it provides controls and evidence. The mapping below names the control families the gateway supports. For the lab [A-02] the target is "control implemented and evidence producible", not certification.

| ID | Framework | Gateway obligations | Main requirement IDs | Pri |
| --- | --- | --- | --- | --- |
| CMP-001 | **SOC 2** (Trust Services Criteria: Security, Availability, Confidentiality; Processing Integrity optional) | Logical access (CC6), system operations and monitoring (CC7), change management (CC8), risk mitigation incl. vendors (CC9). Evidence export for access reviews, change approvals, incidents. | IDN, AUZ, AUD, LIFE, ADM-003, NFR-OPS | M |
| CMP-002 | **ISO/IEC 27001:2022** Annex A | 5.15 access control, 5.16 identity management, 5.17 authentication information, 5.18 access rights, 5.19–5.23 supplier and cloud services (MCP servers as suppliers), 8.2 privileged access, 8.5 secure authentication, 8.15 logging, 8.16 monitoring, 8.24 cryptography, 8.25–8.28 secure development. | IDN, AUZ, AUD, OBS, DATA, NFR-SEC, REG-003 | M |
| CMP-003 | **GDPR** | Art. 5 principles (minimisation, storage limitation), Art. 25 data protection by design/default, Art. 30 records of processing, Art. 32 security of processing, Art. 33 breach notification support (detection + evidence), Art. 35 DPIA, Chapter V transfers (region pinning). | DATA, AUD-007, NFR-PRIV, DATA-005 | M |
| CMP-004 | **HIPAA** Security Rule (where PHI is processed, [Q-04]) | §164.312(a) access control incl. unique user ID and emergency access, (b) audit controls, (c) integrity, (d) person or entity authentication, (e) transmission security; BAA with cloud provider; PHI-tagged servers get DLP and payload capture off. | IDN, AUZ, AUD, DATA, SEC-010 | S |
| CMP-005 | **DORA** (EU Digital Operational Resilience Act; banking context [A-08]) | ICT risk management, incident classification and reporting support, resilience testing, ICT third-party risk (register of MCP servers as ICT services, exit strategy). | REG-003, LIFE, OBS, NFR-AVAIL, NFR-SEC-003 | S |
| CMP-006 | **PCI DSS v4.0.x** (only if cardholder data flows through tools) | Req. 3/4 protect stored and transmitted CHD (DLP for PAN, no payload capture), Req. 7 least privilege, Req. 8 authentication/MFA, Req. 10 logging and log review. | SEC-010, AUZ, IDN-005, AUD | C |
| CMP-007 | **EU AI Act / NIST AI RMF** (governance of AI agents using tools) | Traceability of agent actions, human oversight for high-impact actions, record keeping. Exact obligations depend on the AI systems built on top; the gateway supplies logs and oversight hooks. | AUD, SEC-013, IDN-006/007 | S |
| CMP-008 | **OWASP Top 10 for LLM Applications** and OWASP agentic AI guidance | Prompt injection, excessive agency, sensitive information disclosure, supply chain. | SEC, POL-007, AUZ-005 | M |
| CMP-009 | Evidence | The platform MUST generate a compliance evidence pack on demand: access review exports, approval history, policy change log, audit integrity proof, vulnerability status of managed servers. | AUD, ADM | M |

---

## 9. First deployment constraints (Azure lab)

| ID | Constraint |
| --- | --- |
| DEP-001 | Subscription/project: **minibank**; resource group: **`rg-minibank-lab`**. Resource naming and tags follow the MiniBank Terraform conventions. |
| DEP-002 | Runtime proposal for R1: Azure Container Apps (gateway, PDP sidecar, managed stdio servers as separate apps/jobs with scale-to-zero); to be confirmed in `architecture.md`. |
| DEP-006 | `rg-minibank-lab` is owned by the MiniBank Terraform state (region `eastus`). Gateway Terraform MUST reference it as a data source, use its own state key, follow MiniBank naming/tags (`project = minibank`, `environment = lab`, plus `component = mcp-gateway`) and reuse the existing Log Analytics workspace and Application Insights. |
| DEP-003 | Dependencies: Entra ID, Key Vault, Azure Cache for Redis (or Managed Redis), PostgreSQL Flexible Server (registry/policy metadata), Storage with immutability (audit archive), Log Analytics + Application Insights, optional Event Hubs → Sentinel. |
| DEP-004 | First onboarding wave (DEC-03): **publicly available MCP servers** (see `implementation-brief.md` §6), plus the self-hosted reference server `@modelcontextprotocol/server-everything` as the protocol conformance fixture. Existing MiniBank MCP servers (minibank-policy-mcp, minibank-mcp-l2) follow as the first internal servers through the onboarding procedure. APIM-exposed MCP APIs are not used (DEC-01). |
| DEP-005 | No deployment is performed as part of this requirements work. |

---

## 10. Release scope summary

| Release | Scope |
| --- | --- |
| **R1 (MVP, Azure lab)** | Agents as first clients (client-credentials, DEC-02), direct access without APIM (DEC-01); Streamable HTTP + stdio-managed + legacy SSE; revisions 2025-03-26 → 2026-07-28 with core bridging; private registry with governance metadata and external-server controls (REG-011); declarative one-by-one onboarding with intake scans, starting with public MCP servers (DEC-03); lifecycle states, change detection and kill switch; Entra-based OAuth resource server, no token passthrough, OBO/managed identity upstream; RBAC + tool-level ABAC; PDP with baseline policy pack, shadow mode, rate limits; tamper-evident audit to Log Analytics/Sentinel; OTel; admin API + CLI + GitOps; Terraform; conformance tests. |
| **R2 (production-grade)** | Bulk onboarding and auto-discovery, optional WAF edge, full revision bridging, tasks, virtual composed servers, argument-level authorization, delegation chains, auth extensions, human approval flows, DLP and response inspection, anomaly detection, portal and self-service, access reviews, multi-tenant isolation, CMK, residency, HA/DR, performance targets, evidence packs. |
| **R3 (multi-cloud and advanced)** | AWS adapters and deployment, multi-region active/active, management MCP server, LLM-gateway integration [Q-07]. |

---

## 11. Acceptance criteria (R1, summary)

0. An agent authenticated with an Entra client-credentials token (no APIM in the path) lists and calls tools on the Microsoft Learn MCP server through the gateway; an agent without the required app role sees an empty tool list and gets a policy-explained denial (DEC-01, DEC-02, IDN-013, REG-005).
1. A 2025-11-25 client and a 2026-07-28 client can both list and call tools on a stateless 2026-07-28 upstream and on a session-based 2025-era upstream through the gateway (PROTO-001..004). Fixture: `server-everything` in both modes.
2. A stdio server from a signed image is onboarded via manifest, runs sandboxed, and is callable over Streamable HTTP (PROTO-006, ONB-007, SEC-008).
3. A token issued for gateway endpoint A is rejected on endpoint B, and no client token ever appears in upstream request logs (IDN-002, IDN-003).
4. A user without the role cannot see or call a T2 tool; the denial is explained by policy ID (AUZ-001, AUZ-008, REG-005).
5. Changing a tool description on an approved server blocks that tool until re-approval (LIFE-002).
6. The kill switch disables a server across all instances in ≤ 60 s (LIFE-003).
7. Every call in the tests above has a complete, hash-chained audit record visible in Log Analytics (AUD-001, AUD-003).
8. Onboarding the same manifest twice is idempotent, and each of the first-wave public servers is onboarded one by one through the documented procedure with an evidence bundle (ONB-001, ONB-008, DEC-03). Bulk onboarding of 50 manifests moves to R2 (ONB-002).
9. The lab can be stopped and restarted with the documented scripts (NFR-COST-001).
10. With two data-plane replicas sharing the limit store, an agent's hourly cap and concurrency limit hold in aggregate; a refusal from one scope debits no other scope; concurrent calls release their leases on success, error and cancellation; an unreachable store refuses capped calls with `-32007`; an upstream returning 5xx/timeouts opens the breaker, the half-open probe closes it, and tool errors do not count (POL-005, POL-010..013, NFR-SCAL-001, NFR-SCAL-005, NFR-AVAIL-006). Deterministic-clock tests cover bucket refill, the UTC window boundary and weights. The 2,000 req/s load test (DEC-09) belongs to R2.

---

## 12. References

Primary sources checked on 2026-12-09:

- MCP Versioning: https://modelcontextprotocol.io/docs/learn/versioning
- MCP 2026-07-28 Key Changes: https://modelcontextprotocol.io/specification/2026-07-28/changelog
- MCP 2025-11-25 Key Changes: https://modelcontextprotocol.io/specification/2025-11-25/changelog
- MCP Authorization (current): https://modelcontextprotocol.io/specification/latest/basic/authorization
- MCP Authorization Extensions: https://modelcontextprotocol.io/extensions/auth/overview
- MCP Registry: https://modelcontextprotocol.io/registry/about
- MCP Python SDK, What's new in v2: https://py.sdk.modelcontextprotocol.io/whats-new/
- PyPI `mcp` 2.0.0: https://pypi.org/project/mcp/2.0.0/
- Azure API Management MCP server overview: https://learn.microsoft.com/en-us/azure/api-management/mcp-server-overview

Standards referenced (not re-fetched): OAuth 2.1 draft, RFC 6750, RFC 7591, RFC 8414, RFC 8693, RFC 8707, RFC 9207, RFC 9728, OpenID Connect Discovery 1.0, W3C Trace Context, OWASP ASVS, SOC 2 TSC, ISO/IEC 27001:2022, GDPR, HIPAA Security Rule (45 CFR 164.312), DORA (Regulation (EU) 2022/2554), PCI DSS v4.0.x.
