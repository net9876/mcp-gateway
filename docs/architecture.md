# MCP Gateway: Reference Architecture

| | |
|---|---|
| Status | Draft v0.2, 2026-12-10 (updated with Andrey's decisions DEC-01..04; v0.1 2026-12-09) |
| Scope | Logical and physical architecture, protocol bridging, scaling, Azure mapping (AWS equivalents), Python stack, trade-offs |
| First target | Azure, project **minibank**, resource group **rg-minibank-lab** (lab, not production) |
| Companion docs | `requirements.md` (requirements, decisions DEC-01..04), `onboarding-procedure.md` (server onboarding lifecycle), `implementation-brief.md` (MVP task for Claude Code), `status-report-2026-12-10.md` |

**What changed in v0.2 (2026-12-10).** APIM is removed from the request path (DEC-01): agents call the gateway directly. The first clients are agents using client-credentials tokens (DEC-02). The first upstreams are public internet MCP servers added one at a time (DEC-03), so egress control and tool pinning matter from day one. GitHub + GitHub Actions is the delivery platform and Claude Code implements (DEC-04). The R1 lab topology is trimmed for cost (section 10.4).

**How to read the claims in this document**

- **[Spec]** = verified against the MCP specification or official docs on 2026-12-09 (see Sources).
- **[Inference]** = engineering conclusion drawn from verified facts.
- **[Guess]** = assumption or estimate not verified; needs a decision or a test.

---

## 1. Goals and design principles

The gateway is a single, governed entry point between MCP **clients** (IDEs, chat hosts, autonomous agents, internal apps) and a large, heterogeneous fleet of MCP **servers** (internal, vendor, open-source; remote or local-only). It must authenticate every caller, authorize every operation down to the individual tool, record every decision, and hide protocol-version and transport differences from both sides.

Principles:

1. **Stateless data plane by default.** MCP 2026-07-28 removed protocol sessions, so any replica can serve any modern request [Spec]. State that remains (legacy sessions, multi-round-trip parking) lives in Redis, never in process memory.
2. **Separate control plane from data plane.** Registry, policy authoring, onboarding and admin API change rarely; proxying is hot-path. They scale, deploy and fail independently.
3. **Zero trust on both sides.** Clients are untrusted; MCP servers are untrusted too (tool poisoning, data exfiltration, confused deputy). The gateway never forwards the client's token to an upstream server [Spec: token passthrough is forbidden].
4. **Policy as code, decisions as data.** Every allow/deny is produced by a policy engine from versioned policy, and every decision is an audit event.
5. **Spec-aligned, not spec-forked.** Use MCP's own constructs (`server.json`, `server/discover`, `Mcp-Method`/`Mcp-Name` headers, OAuth 2.1 protected-resource metadata, extensions) so standard clients work unmodified.
6. **Cloud-portable core.** Cloud specifics sit behind small adapters (secrets, identity, event stream, blob). Azure first, AWS later.

---

## 2. Protocol baseline (what the gateway must speak)

### 2.1 Versions

| Revision | Status (Dec 2026) | Gateway support | Notes |
|---|---|---|---|
| **2026-07-28** | Current [Spec] | Primary, both sides | Stateless core; no `initialize`; `server/discover`; MRTR; `subscriptions/listen`; required `Mcp-Method`/`Mcp-Name` headers; cacheable list results (`ttlMs`, `cacheScope`); extensions framework |
| 2025-11-25 | Previous | Full, both sides | `initialize` + `Mcp-Session-Id`; server-initiated requests (elicitation, sampling, roots); experimental tasks |
| 2025-06-18 | Older | Full, both sides | Same session model; structured tool output; OAuth resource-server model |
| 2025-03-26 | Older | Best effort | Introduced Streamable HTTP; HTTP+SSE deprecated from here |
| 2024-11-05 | Legacy | Upstream adapter only | HTTP+SSE transport (`/sse` + `/messages`) |

Key 2026-07-28 changes that shape this design [Spec, changelog]:

- `initialize`/`notifications/initialized` and `Mcp-Session-Id` are removed. Each request carries `io.modelcontextprotocol/protocolVersion` and `io.modelcontextprotocol/clientCapabilities` in `_meta`; mismatches return `UnsupportedProtocolVersionError` (`-32022`).
- `server/discover` is mandatory for servers; clients may call it first or use it as a backward-compatibility probe.
- Server-initiated requests (`elicitation/create`, `sampling/createMessage`, `roots/list`) are replaced by **Multi Round-Trip Requests**: the server returns `resultType: "input_required"` and the client retries with `inputResponses`.
- Streamable HTTP POSTs must carry `Mcp-Method` and `Mcp-Name` headers, so gateways and WAFs can route and meter without parsing JSON bodies. Mismatch between header and body is `HeaderMismatchError` (`-32020`).
- `tools/list`, `resources/list`, `prompts/list`, `resources/read`, `server/discover` return `ttlMs` and `cacheScope` (`public`/`private`).
- SSE resumability (`Last-Event-ID`) is removed; a broken stream means the client re-issues the request.
- Tasks moved to the `io.modelcontextprotocol/tasks` extension; Enterprise-Managed Authorization and MCP Apps are also extensions.
- OpenTelemetry context (`traceparent`, `tracestate`, `baggage`) has a defined `_meta` convention.
- **Deprecated** (12-month minimum window under the new lifecycle policy): Roots, Sampling, Logging, HTTP+SSE transport, Dynamic Client Registration (in favor of Client ID Metadata Documents).

### 2.2 Transports

| Transport | Client → gateway | Gateway → server |
|---|---|---|
| Streamable HTTP | **Yes, the only public ingress** | Yes (preferred) |
| HTTP+SSE (legacy) | Optional compatibility listener, off by default, removed when the deprecation window ends | Yes, via adapter |
| stdio | No (a gateway is remote by nature) | Yes, via a **stdio host** that runs the server in a container and exposes it over Streamable HTTP internally |
| WebSocket / custom | No | Only via a custom adapter plug-in [Guess: not needed in v1] |

### 2.3 Implications for a gateway [Inference]

- Header-based routing (`Mcp-Method`, `Mcp-Name`) lets an edge (ingress, a future WAF) apply coarse rules cheaply; the gateway still validates headers against the body to prevent smuggling.
- Cacheable list results let the gateway serve `tools/list` from its catalog cache, respecting `cacheScope: private` for per-user filtered views.
- Legacy clients and servers still need session state. The gateway keeps that in Redis and maps a client-facing session to per-upstream sessions.
- Converting between MRTR (2026) and server-initiated requests (2025) is the hardest bridging case (section 5.3).

---

## 3. Logical architecture

```mermaid
flowchart LR
  subgraph Clients
    IDE[IDE / chat host]
    AG[Autonomous agents]
    APP[Internal apps]
  end

  subgraph Edge
    WAF[Container Apps ingress<br/>TLS, IP allow-list<br/>WAF later R2]
  end

  subgraph DataPlane[Gateway data plane - stateless replicas]
    IN[Ingress adapter<br/>Streamable HTTP, legacy SSE]
    AUTHN[AuthN<br/>token validation]
    PEP[Policy enforcement point]
    RT[Router and aggregator<br/>tool namespacing, virtual servers]
    BR[Protocol bridge<br/>version and transport translation]
    TB[Token broker client]
    GRD[Guardrails<br/>schema, DLP, prompt-injection scan]
    OB[Telemetry and audit emitter]
  end

  subgraph ControlPlane[Control plane]
    ADM[Admin API]
    REG[(Registry and catalog)]
    POL[Policy service<br/>bundles, versioning]
    IDB[Identity and token broker]
    ONB[Onboarding workflow<br/>scan, review, approve]
  end

  subgraph Shared
    PDP[Policy engine PDP<br/>OPA sidecar]
    REDIS[(Redis<br/>sessions, rate limits, cache)]
    KV[(Secrets vault)]
    EVT[[Audit event stream]]
  end

  subgraph Upstreams[MCP servers]
    R1[Remote HTTP servers]
    R2[Legacy SSE servers]
    STD[stdio servers in stdio host containers]
    PUB[Public internet MCP servers<br/>first onboarding wave]
  end

  IDP[(Entra ID)]
  SIEM[(SIEM / audit store)]

  AG --> WAF
  IDE & APP -.later.-> WAF
  WAF --> IN
  IN --> AUTHN --> PEP --> RT --> GRD --> BR --> R1 & R2 & STD & PUB
  PEP <--> PDP
  RT <--> REG
  BR --> TB --> IDB
  IDB <--> IDP
  IDB <--> KV
  AUTHN <--> IDP
  DataPlane <--> REDIS
  OB --> EVT --> SIEM
  ADM --> REG & POL & ONB
  POL --> PDP
```

### 3.1 Data plane request pipeline

Each request passes through ordered stages. A stage can short-circuit with an MCP-correct error.

1. **Ingress and framing.** Accept POST on `/mcp` (or `/{virtual-server}/mcp`). Enforce size limits, content type, `Origin` validation (DNS-rebinding protection), and validate `Mcp-Method`/`Mcp-Name` against the JSON-RPC body.
2. **Version detection.** Read `io.modelcontextprotocol/protocolVersion` from `_meta` (2026) or the negotiated session version (2025-era, via `Mcp-Session-Id` lookup in Redis). Answer `server/discover` and legacy `initialize` locally from the catalog.
3. **Authentication.** Validate the bearer token (issuer, audience = gateway resource URI, signature, expiry, tenant). Resolve the **principal**: human user, agent (workload identity, possibly acting on behalf of a user), or service. Unauthenticated requests get `401` with `WWW-Authenticate` pointing to the gateway's protected-resource metadata [Spec: authorization].
4. **Context enrichment.** Attach principal attributes (groups, app roles, agent ID, on-behalf-of user, device/CA claims), target server and tool metadata from the catalog (owner, data classification, risk tier, approval state).
5. **Authorization (PEP → PDP).** Ask the PDP: *can principal P perform action A (e.g. `tools/call`) on resource R (server/tool/resource/prompt) with context C?* Decision includes obligations (redact fields, require human confirmation, rate class, log level).
6. **Admission (rate limits, quotas, concurrency).** Runs only after an allow from the PDP. One all-or-nothing check over every applicable scope against the shared limit store, then a concurrency lease (section 3.3).
7. **Routing.** Resolve namespaced tool name to upstream server and version; choose healthy endpoint; apply circuit breaker.
8. **Input guardrails.** Validate arguments against the pinned `inputSchema`; optional DLP and prompt-injection scanning on arguments.
9. **Credential brokering.** Obtain the upstream credential for this server and principal (section 6.3). Never forward the inbound token.
10. **Bridge and forward.** Translate version/transport if needed, propagate `traceparent`, stream responses back.
11. **Output guardrails.** Validate `structuredContent` against `outputSchema`; redact per obligations; scan for injected instructions [Guess: scanning on by default only for high-risk tiers, for latency].
12. **Audit and telemetry.** Emit a decision event and a call-completion event (section 8).

### 3.2 Control plane components

| Component | Responsibility |
|---|---|
| **Registry and catalog** | Source of truth for servers, versions, endpoints, transports, protocol versions, tools/resources/prompts snapshots, owners, classification, lifecycle state. Schema is a superset of MCP `server.json` [Spec: registry]. Exposes the MCP Registry OpenAPI read API so standard hosts can discover approved servers. |
| **Onboarding workflow** | Intake → automated checks (SBOM, image scan, `server/discover` probe, schema lint, tool-description review) → security/owner approval → canary → active. Detail in `onboarding-procedure.md`. |
| **Policy service** | Stores policies in Git, builds and signs bundles, distributes to PDPs, supports dry-run and shadow mode. |
| **Identity and token broker** | Registers each upstream's auth profile; performs OBO, client-credentials, token exchange; stores per-user upstream OAuth tokens encrypted in vault-backed storage. |
| **Admin API** | REST (FastAPI) with OpenAPI spec; RBAC-protected; every mutation audited. Backs a thin admin UI and CI/CD automation. |
| **Health and drift monitor** | Periodically calls `server/discover` and list methods on each upstream; detects tool-definition drift (hash change) and quarantines changed tools until re-approved. |

---

### 3.3 Traffic control (POL-005, POL-010..013, NFR-SCAL-005, NFR-AVAIL-006)

Added 2026-12-12 after the requirements review in Collab task 01M9MGWK. Status: shared rates and quotas (M6c); leases, breaker, ingress limit and metrics (M6d). Open: the degraded mode under store outage, per agent+tool concurrency, and the effective-limit metric (ADR 0011, implementation notes).

**Layers, cheapest first.**

| Layer | Where | What | Refusal |
|---|---|---|---|
| Abuse limits | HTTP middleware, before auth and parsing | body size (done), request rate per source IP (R2, at the edge) | HTTP 413 / 429 + `Retry-After` |
| Authorization | OPA (PDP) | who may call what | `-32003` |
| Admission | gateway (PEP), after allow | rates, quotas, concurrency | `-32004`, or `-32007` if the store is down |
| Upstream protection | gateway, around the call | timeout, circuit breaker | `-32002` |

**Admission algorithm.** Build the scope list for the call (gateway, agent, agent+server, agent+server+tool, server, destructive), each with its rate (token bucket), quotas (hour and day, fixed UTC windows) and weight. In one store operation: read every key, refuse if any key would go over, otherwise debit every key. Nothing is debited on refusal. The refusal names the first scope that refused and the longest wait among the refusing scopes.

**Store.** An `AdmissionStore` port with three back ends, like the session `StateStore`:

- *memory*: tests and single-replica only. The app refuses to start with it when `MCPGW_DATAPLANE_REPLICAS` is greater than 1, and the lab Terraform sets that variable from `max_replicas`.
- *PostgreSQL* (R1 lab, owner decision 2026-12-12): one transaction locks the scope rows in sorted key order (`SELECT … FOR UPDATE`, which rules out deadlocks), checks them and updates them. Buckets are stored as GCRA "theoretical arrival time", one timestamp per key. Quotas are `(key, window_start, used)`. Leases are rows with `request_id` and `expires_at`. Expired rows are purged on write.
- *Redis* (R2): one Lua script per admission. All keys of one call share a hash tag on the agent so the script stays in one cluster slot. The gateway-wide key is the exception (see below).

**Hot keys.** A gateway-wide limit serialises every call on one row or key. In R1 each replica enforces its share (limit ÷ configured replicas), declared approximate in audit and docs. Per-agent hard caps are exact.

**Concurrency leases.** Acquired after the rate check, in the same transaction; released in a `finally` block by request ID, which is idempotent, so a double release is harmless. The TTL is the tool timeout plus a margin. A crashed replica's leases expire after their TTL, and the upstream may still be working at that moment; this is the accepted gap.

**Store outage (NFR-SCAL-005).** Fail closed (`-32007`) for quotas, concurrency and destructive tools. An opt-in `degraded: local-buckets` per server keeps non-destructive calls flowing on per-replica buckets, and every such call is audited with `admission: degraded`.

**Circuit breaker (NFR-AVAIL-006).** One per upstream server, per replica in R1. It counts transport errors, timeouts, HTTP 5xx and 429 over a rolling window, opens on a threshold, cools down (at least the upstream's `Retry-After`), then lets a bounded number of half-open probes through. Tool errors (`isError`, JSON-RPC errors from the tool) do not count. The kill switch (LIFE-003) and auto-suspension (OBS-003) are governance states and stay separate.

**Audit and metrics.** Each request has one decision event and, if admitted, one completion event, correlated by `request_id` and `trace_id` (AUD-001). Refusals record the scope, limit, usage-after and snapshot revision, never arguments or tokens. Metrics follow OBS-006.

**Not covered in R1.** Adaptive throttling (NFR-AVAIL-007), per-task budgets (they need a verified task identity), tenant/user/client scopes, quotas consistent across regions (R3), and the 2,000 req/s load test (R2, DEC-09).

## 4. Registry and discovery

### 4.1 Data model (summary)

```mermaid
erDiagram
  SERVER ||--o{ SERVER_VERSION : has
  SERVER_VERSION ||--o{ ENDPOINT : exposes
  SERVER_VERSION ||--o{ TOOL : declares
  SERVER_VERSION ||--o{ RESOURCE_TEMPLATE : declares
  SERVER_VERSION ||--o{ PROMPT : declares
  SERVER ||--|| AUTH_PROFILE : uses
  SERVER }o--|| OWNER_TEAM : owned_by
  VIRTUAL_SERVER ||--o{ TOOL_BINDING : includes
  TOOL_BINDING }o--|| TOOL : references
  TOOL ||--o{ APPROVAL : approved_by

  SERVER {
    string name "reverse-DNS name"
    string classification
    string risk_tier
    string lifecycle
  }
  SERVER_VERSION {
    string version
    json server_json "raw server.json"
    string protocol_versions
    string status
  }
  ENDPOINT {
    string transport "streamable-http, sse or stdio-host"
    string url
    string region
    int weight
  }
  TOOL {
    string name
    string namespaced_name
    string definition_hash
    json input_schema
    json output_schema
    json annotations
  }
  AUTH_PROFILE {
    string mode "none, client-credentials, obo, user-oauth, api-key, ema"
    string kv_secret_ref
  }
```

- **Names** use reverse-DNS like the public registry (`com.minibank/payments`), which also gives the default tool namespace prefix.
- **Tool definition hash** (name + description + schemas + annotations) is pinned at approval. Any upstream change creates a pending version; the gateway keeps serving the pinned definition or hides the tool until re-approval. This is the main defense against "rug-pull" tool poisoning [Inference].
- **Virtual servers** are curated bundles of tools from many upstreams (for example, `payments-ops` for an operations agent). They keep tool counts per client small, which matters for model accuracy and context cost [Inference].

### 4.2 Discovery surfaces

1. **MCP-native:** each virtual server endpoint answers `server/discover` and `tools/list` with the principal-filtered catalog (`cacheScope: private` when filtered per user).
2. **Registry API:** read-only endpoint implementing the MCP Registry OpenAPI spec, so hosts that support custom registries can list approved servers [Spec: registry says private registries can implement it].
3. **Azure API Center (optional):** sync the catalog to API Center for a portal experience; API Center supports MCP server registration [Spec: Microsoft Learn]. The gateway's own DB stays the source of truth.

---

## 5. Protocol and transport bridging

### 5.1 Bridging matrix

| Client ↓ / Server → | 2026-07-28 HTTP | 2025-xx HTTP | Legacy SSE | stdio |
|---|---|---|---|---|
| **2026-07-28** | Pass-through with policy | Gateway opens/caches upstream session; translates `_meta` ↔ initialize capabilities | SSE adapter + session | stdio host |
| **2025-11-25 / 06-18** | Gateway terminates session, injects per-request `_meta` upstream | Pass-through with session mapping | SSE adapter | stdio host |
| **Legacy SSE client** | Compatibility listener (optional) | Same | Same | Same |

### 5.2 Session handling for 2025-era peers

- **Client side:** gateway issues its own `Mcp-Session-Id` (opaque, random, bound to principal and token `jti`/`sub`), stored in Redis with TTL. Any replica can serve the session; no sticky routing needed [Inference].
- **Upstream side:** upstream sessions are keyed by *(upstream endpoint, principal, credential)*, never shared across users, because upstream state may hold user context. Pooled with idle TTL.
- **Upstream statefulness:** if a 2025-era upstream keeps in-memory session state and runs multiple replicas, the upstream itself needs affinity. That's the server owner's problem, but onboarding should record it.

### 5.3 MRTR ↔ server-initiated requests

```mermaid
sequenceDiagram
  autonumber
  participant C as 2026 client
  participant G as Gateway
  participant R as Redis
  participant S as 2025 server
  C->>G: tools/call (no inputResponses)
  G->>S: tools/call on upstream session (SSE response stream)
  S-->>G: elicitation/create (server-initiated, on stream)
  G->>R: park upstream request: handle H, pending elicitation id, replica id
  G-->>C: result resultType=input_required, inputRequests=[elicitation], requestState=signed(H)
  C->>G: retry tools/call with inputResponses + requestState
  G->>R: resolve H (route to owning replica if stream is pinned)
  G->>S: response to elicitation/create
  S-->>G: final tools/call result
  G-->>C: result resultType=complete
```

The upstream stream is a live connection held by one replica, so the retry must reach that replica (internal forward by replica id) or fail cleanly with a timeout. **Recommendation:** support this in phase 2; in phase 1, return an MCP error for elicitation and sampling across version boundaries and log it [Inference]. The reverse direction (2025 client, 2026 server returning `input_required`) is simpler: the gateway turns `inputRequests` into server-initiated requests on the client's open stream and performs the retry itself.

`requestState` must be signed and encrypted with a key shared by all replicas (the Python SDK v2 defaults to a per-process key and recommends passing shared keys when scaled out [Spec: Python SDK v2]).

### 5.4 stdio servers

stdio servers never run inside the gateway. The **stdio host** is a small container image (gateway-owned base image) that launches the server process and exposes it over internal Streamable HTTP:

- One container per server version for multi-tenant-safe servers; one per user or per agent for servers that hold user state or credentials [Guess: use Azure Container Apps dynamic sessions or per-user ACA apps; needs a spike].
- Secrets injected from Key Vault via managed identity, filesystem read-only, egress through the firewall allow-list.
- This is also how "local-only" open-source servers get centrally governed.

### 5.5 Legacy SSE

An adapter speaks `/sse` + `/messages` to old upstreams and maps them to Streamable HTTP semantics. The inbound SSE listener is optional and off by default; the HTTP+SSE transport is formally Deprecated as of 2026-07-28 [Spec].

---

## 6. Identity, authentication and token brokering

### 6.1 Principals

| Principal | How it authenticates to the gateway | Identity in policy |
|---|---|---|
| Human via MCP host (IDE, chat) | OAuth 2.1 auth code + PKCE against Entra ID; token audience = gateway resource | `sub`/`oid`, groups, app roles, CA claims |
| Agent acting for a user | Agent obtains a delegated token (OBO or Enterprise-Managed Authorization) | agent id **and** user id (both evaluated) |
| Autonomous agent / service | Managed identity or workload identity federation → client-credentials token | app id / agent identity, app roles |
| Partner or external client | Separate Entra app registration or B2B; stricter policy tier | tenant, app id |

**R1 priority (DEC-02).** The first clients are agents connecting directly. R1 therefore implements the *autonomous agent* row first: each agent is an Entra app registration (certificate or federated credential; secret allowed only in the lab) or a managed identity, requests a token for `api://<gateway-app>/.default`, and is mapped by `azp`/`appid` to an agent record in the registry with an owner and allowed servers. App roles on the gateway app registration carry coarse permissions; per-tool rules live in OPA. The interactive user flow below (6.2) stays in the design and is built after the agent path. **Built in M7 (ADR 0016):** users through a pre-registered host and agents acting for users (Entra OBO toward the gateway, intersection rule in policy); steps 9–11 of 6.2 (OBO toward the upstream) are built for internal servers that decide on the user themselves (ADR 0018). Agents of one task are also held to its arguments and shared budget (ADR 0019).

The gateway is an OAuth **resource server** to its clients: it publishes Protected Resource Metadata (RFC 9728) pointing to Entra ID as the authorization server, and expects resource indicators (RFC 8707) so tokens are audience-bound to the gateway [Spec: authorization]. Clients built to 2026-07-28 prefer Client ID Metadata Documents over DCR [Spec]. **Entra ID does not support DCR or CIMD natively** [Guess, verify], so v1 uses pre-registered and pre-authorized client apps (the minibank pattern already does this with `validate-jwt` and a `Payments.Read` scope).

**Enterprise-Managed Authorization** (`io.modelcontextprotocol/enterprise-managed-authorization`, ID-JAG flow) fits this gateway well: the IdP decides which servers a user may reach [Spec: extension]. Microsoft's current guidance maps EMA concepts to Entra with App Service auth but a public sample states its Entra path "does not issue or exchange an ID-JAG" [Source: app-service-ema-mcp]. Treat native Entra ID-JAG as **not yet available** and design the token broker so EMA can be switched on later.

### 6.2 Authentication flow (user via host)

```mermaid
sequenceDiagram
  autonumber
  participant H as MCP host
  participant G as Gateway
  participant E as Entra ID
  participant P as PDP (OPA)
  participant B as Token broker
  participant S as Upstream MCP server
  H->>G: POST /mcp (no token)
  G-->>H: 401 + WWW-Authenticate (resource_metadata URL)
  H->>G: GET /.well-known/oauth-protected-resource
  G-->>H: authorization_servers=[Entra], scopes
  H->>E: auth code + PKCE (resource=gateway)
  E-->>H: access token (aud=gateway)
  H->>G: POST /mcp tools/call (Bearer)
  G->>G: validate JWT, resolve principal
  G->>P: allow? (principal, tools/call, com.minibank/payments:get_payment)
  P-->>G: allow + obligations
  G->>B: credential for upstream payments, principal
  B->>E: OBO (or client credentials)
  E-->>B: token (aud=payments API)
  B-->>G: upstream token (cached until near expiry)
  G->>S: tools/call (upstream token, traceparent)
  S-->>G: result
  G-->>H: result (filtered per obligations)
```

### 6.3 Upstream credential modes (per server auth profile)

| Mode | Use when | Mechanism |
|---|---|---|
| `obo` | Upstream is an Entra-protected API that needs user identity | Entra on-behalf-of exchange |
| `client-credentials` | Upstream trusts the gateway as a service; user identity passed as signed context header | Managed identity → token for upstream audience |
| `user-oauth` | Third-party SaaS server needing the user's own consent | Gateway runs the OAuth dance once per user; refresh tokens encrypted (Key Vault-wrapped DEK) in DB |
| `api-key` | Legacy servers | Key in Key Vault, injected per request, rotated |
| `ema` | Upstream supports Enterprise-Managed Authorization | ID-JAG from IdP → upstream AS (future) |
| `none` | Internal low-risk read-only servers on private network | Network isolation + mTLS only |

Upstream tokens are cached per *(principal, upstream, scope)* in Redis, encrypted, with TTL below expiry.

---

## 7. Authorization and policy enforcement

### 7.1 Model

Attribute-based with roles as attributes (RBAC inside ABAC):

- **Subjects:** user, agent, service; attributes include groups, app roles, tenant, agent owner, on-behalf-of user, device compliance.
- **Resources:** `server`, `tool`, `resource` (URI pattern), `prompt`, `virtual-server`; attributes include owner, classification (public/internal/confidential/restricted), risk tier, tool annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`).
- **Actions:** MCP methods (`tools/list`, `tools/call`, `resources/read`, `prompts/get`, `subscriptions/listen`, ...) plus admin actions (`server.register`, `tool.approve`, `policy.publish`, ...).
- **Decision output:** `allow`/`deny` + obligations (`redact`, `require_confirmation`, `max_rate`, `log_payload`, `step_up_auth`).

Key rule for agents: an agent acting for a user gets the **intersection** of the agent's and the user's permissions [Inference, standard least-privilege pattern]. The full role permissions matrix belongs in `requirements.md`.

### 7.2 Policy engine: OPA vs Cedar

| | OPA (Rego) | Cedar |
|---|---|---|
| Maturity / ecosystem | CNCF graduated, very wide adoption, bundles, decision logs | Newer; AWS Verified Permissions is a managed Cedar service |
| Fit for ABAC on resources | Good, but Rego is harder to read and review | Excellent; schema-validated, analyzable, readable by reviewers |
| Python integration | HTTP/gRPC sidecar on localhost | Community Python bindings (`cedarpy`) [Guess: maturity unverified] or Verified Permissions API (AWS-only) |
| Azure fit | Runs anywhere; Azure Policy and AKS Gatekeeper use it | Self-hosted |
| Latency | Sidecar call, typically sub-millisecond to low ms [Guess] | In-process, very low |

**Recommendation:** OPA as a sidecar for v1 (decision logs, bundle signing, operational maturity), behind a small `PolicyDecisionPoint` interface so Cedar can be plugged in later, especially for the AWS deployment where Verified Permissions is attractive. Cache allow decisions for list filtering briefly (seconds) to protect latency.

---

## 8. Audit and compliance pipeline

```mermaid
flowchart LR
  GW[Gateway replicas] -- decision and call events --> EH[[Event Hubs]]
  ADM[Admin API] -- config change events --> EH
  PDP[OPA decision logs] --> EH
  EH --> SA[(Storage, immutable WORM container)]
  EH --> LA[(Log Analytics / Sentinel)]
  EH --> ADX[(Optional: Azure Data Explorer for long queries)]
  GW -- OTel traces and metrics, OTLP --> AI[OTLP backend: Grafana Cloud in the lab]
```

- **Event schema:** time, request id, `traceparent`, principal (user/agent/on-behalf-of), client id, method, server, tool, tool definition hash, decision + policy version + reason, obligations applied, upstream status, latency, bytes. Payloads are **not** logged by default; hash or redacted payload logging is an obligation for high-risk tools.
- **Integrity:** events batched into hash-chained segments written to an immutable (WORM, time-based retention) storage container [Inference]. R1 status: the hash chain is kept in PostgreSQL, and each batch's chain head is also written to Log Analytics (ADR 0012). A daily job exports the chain to a blob container with a time-based retention policy, with a manifest per export that `mcpgw audit verify-export` checks without the database (ADR 0012; unlocked retention in the lab).
- **Retention:** driven by compliance scope in `requirements.md` (for example SOC 2, ISO 27001, GDPR, DORA for financial services) [Guess: confirm which regimes apply to minibank].
- **Admin actions** (register server, approve tool, change policy) are audited with before/after diffs.

---

## 9. Scaling to many MCP servers

| Concern | Approach |
|---|---|
| Thousands of servers in catalog | Catalog in PostgreSQL; hot subset in Redis and in-process LRU with short TTL, invalidated by events from control plane |
| Large tool counts per client | Virtual servers and per-principal filtering; optional "tool search" meta-tool that returns relevant tools on demand [Inference] |
| Request routing | Header-based (`Mcp-Method`, `Mcp-Name`) fast path, body validation always |
| Horizontal scale | Stateless replicas behind round-robin; autoscale on concurrent requests (KEDA HTTP scaler in ACA) |
| Long-running calls and streams | Async I/O; per-upstream concurrency bulkheads; idle/overall timeouts; tasks extension pass-through for long jobs |
| Noisy or failing upstreams | Circuit breaker, retry only idempotent read methods, health-based endpoint ejection |
| Upstream connection reuse | HTTP/2 keep-alive pools per upstream; upstream session pools for 2025-era servers |
| Change notifications | `subscriptions/listen` fan-out through a gateway-side subscription hub; legacy `listChanged` mapped to it |
| Multi-region (later) | Active/active data plane per region, control plane primary + read replicas, audit per region with central aggregation |

Rough capacity target for the lab [Guess]: 2 replicas × 1 vCPU handle a few hundred tool calls per second when upstream latency dominates. To be validated with a load test.

---

## 10. Azure deployment (with AWS equivalents)

### 10.1 Service mapping

| Capability | Azure (first deployment) | AWS equivalent |
|---|---|---|
| Gateway data plane | Azure Container Apps (workload profiles, VNet-integrated, internal ingress) | ECS on Fargate or EKS |
| Alternative at large scale | AKS | EKS |
| Edge / WAF | Application Gateway WAF v2 (internal + public) or Front Door Premium | ALB + AWS WAF, or CloudFront |
| API facade | **Not used (DEC-01).** API Management may return later as an optional edge or REST-to-MCP source | Amazon API Gateway; Bedrock AgentCore Gateway [Guess: verify capabilities when AWS phase starts] |
| Registry database | Azure Database for PostgreSQL Flexible Server | Amazon RDS / Aurora PostgreSQL |
| Cache, sessions, rate limits | Azure Managed Redis | ElastiCache (Redis/Valkey) |
| Secrets and keys | Key Vault (+ managed HSM for prod) | Secrets Manager + KMS |
| Workforce identity | Entra ID (app registrations, app roles, CA) | Keep Entra via federation, or IAM Identity Center / Cognito |
| Workload identity | Managed identities, workload identity federation, Entra Agent ID [Guess: evaluate] | IAM roles, IRSA / ECS task roles |
| Policy engine | OPA sidecar in ACA; bundles in Blob Storage or ACR (OCI) | OPA sidecar; or Amazon Verified Permissions (Cedar) |
| Audit stream | Event Hubs | Kinesis Data Streams / MSK |
| Audit store | Storage immutable blobs + Log Analytics / Sentinel; ADX optional | S3 Object Lock + CloudWatch Logs / Security Lake; Athena |
| Observability | OpenTelemetry over OTLP (lab: Grafana Cloud, ADR 0013; Azure Monitor through an OTLP collector) | ADOT → CloudWatch / X-Ray |
| Discovery portal | Azure API Center | none native: self-host (registry API) |
| Hosted MCP servers | ACA apps, ACA jobs, ACA dynamic sessions, Functions | ECS, Lambda |
| Content safety | Azure AI Content Safety (Prompt Shields) | Bedrock Guardrails |
| Images | Azure Container Registry | ECR |
| Network | VNet, Private Endpoints, Private DNS, Azure Firewall (egress allow-list) | VPC, PrivateLink, Network Firewall |
| IaC | Terraform (`azurerm` + `azapi`, matches existing minibank infra) | Terraform (`aws`) |

### 10.2 Deployment topology (minibank lab)

```mermaid
flowchart TB
  subgraph Internet
    U[Agents - existing and new]
  end
  subgraph RG[rg-minibank-lab]
    subgraph VNET[VNet]
      subgraph SNACA[snet-aca - Container Apps env]
        AGW[ACA external ingress<br/>TLS, IP restrictions]
        GWA[mcpgw-dataplane<br/>+ OPA sidecar]
        CPA[mcpgw-controlplane<br/>admin API, onboarding, drift monitor]
        STDH[stdio host apps]
      end
      subgraph SNPE[snet-private-endpoints]
        PG[(PostgreSQL Flexible)]
        RD[(Managed Redis)]
        KV[(Key Vault)]
        EH[[Event Hubs]]
        ST[(Storage WORM)]
      end
      FW[Azure Firewall<br/>egress allow-list]
    end
    LAW[(Log Analytics + App Insights)]
    ACR[(ACR)]
    APIC[(API Center - optional)]
  end
  ENTRA[(Entra ID)]
  EXT[Public MCP servers<br/>first wave]
  MB[minibank MCP servers<br/>second wave]

  U --> AGW --> GWA
  GWA --> MB
  GWA --> STDH
  GWA --> FW --> EXT
  GWA & CPA --> PG & RD & KV & EH
  EH --> ST & LAW
  GWA & CPA -.-> ENTRA
  CPA -.sync.-> APIC
```

### 10.3 Existing minibank assets and APIM (updated 2026-12-10)

**Decision DEC-01: APIM is not in the MCP Gateway flow for now.** The local repo `minibank\infra\mcp-gateway\main.tf` defines an API Management Developer_1 instance tagged `lifecycle = "mcp-disposable"` that exposes the payments REST API as MCP tools. The gateway neither sits behind it nor uses it as an upstream. Whether that instance is deployed was not checked; it is out of scope.

Consequences:

- The gateway owns TLS termination (Container Apps ingress), coarse request limits and IP restrictions in R1. A WAF (Application Gateway WAF v2 or Front Door) is an R2 option, not a prerequisite.
- REST-to-MCP conversion, if ever needed, becomes a gateway OpenAPI adapter (R3) or comes back through APIM as a registered upstream after a new decision.
- MiniBank's own MCP servers (`minibank-policy-mcp`, `minibank-mcp-l2`) are the second onboarding wave, after the public servers, through the normal procedure.
- `rg-minibank-lab` (region `eastus`) is created by the MiniBank Terraform state, which also owns the shared Log Analytics workspace and Application Insights. Gateway Terraform reads them as data sources and keeps its own state key.

### 10.4 R1 lab trade-offs (cost and speed)

The full topology above is the target. For the first lab release the following are deliberately simplified; each is listed so it is not forgotten. [Inference]

| Target component | R1 lab choice | Risk accepted | Upgrade trigger |
|---|---|---|---|
| Azure Firewall egress allow-list | Egress allow-list enforced **in the gateway's outbound HTTP client** (per-server host list from the registry, private/link-local ranges blocked, SEC-003) | A compromised container could bypass an app-level control | Before any non-public data flows, or R2 |
| Event Hubs audit stream | Audit events go to Log Analytics as stdout JSON lines, with a hash chain kept in PostgreSQL and a daily export to an immutable (WORM) blob container | No streaming fan-out to other consumers | SIEM integration or > 1 consumer |
| Azure Managed Redis | Not deployed. Shared state (2025-era sessions since M5; limits, quotas and leases from M6) lives in the lab PostgreSQL behind the `StateStore` / `AdmissionStore` ports (owner decision 2026-12-12). The in-process store only runs with one replica | Database load from admission; gateway-wide limits approximate | Measured store latency or load beyond the PostgreSQL back end, or the R2 target (DEC-09) |
| Private endpoints for PostgreSQL / Key Vault | Public endpoints with Entra-only auth and firewall rules limited to the Container Apps environment and the deployment workstation | Larger network surface | Any internal MCP server with real data |
| App Gateway WAF / Front Door | ACA ingress with IP restrictions | No WAF rules | Exposure beyond known agent hosts |

---

## 11. Recommended Python stack

| Area | Choice | Why |
|---|---|---|
| Runtime | Python 3.12+ (3.13 when dependencies allow), `uvloop` | Async I/O performance |
| MCP protocol | Official MCP Python SDK **v2** (`mcp`), which serves 2026-07-28 and 2025-era clients from one app [Spec: SDK v2 notes] | Spec-tracking types, client and server; avoid hand-rolling JSON-RPC |
| HTTP server | Starlette/FastAPI on Uvicorn (or Granian) | ASGI streaming, OpenAPI for admin API |
| HTTP client | `httpx` family (SDK v2 uses `httpx2`) with HTTP/2 pools | Same stack as SDK |
| Models and validation | Pydantic v2, `jsonschema` (2020-12) | Tool schemas are JSON Schema 2020-12 [Spec] |
| Auth | `PyJWT` + JWKS cache, `msal` (OBO), `azure-identity` | Entra integration |
| Secrets | `azure-keyvault-secrets` behind a `SecretStore` port | Cloud-portable |
| Policy | OPA REST client (thin), behind `PolicyDecisionPoint` port | Swappable PDP |
| Data | SQLAlchemy 2 (async) + `asyncpg`, Alembic | Registry and control plane |
| Cache / state | `redis` asyncio client | Sessions, rate limits, decision cache |
| Events | `azure-eventhub` behind `AuditSink` port | Kinesis adapter later |
| Observability | OpenTelemetry SDK + OTLP exporter (ADR 0013), `structlog` | Trace context via `_meta` [Spec] |
| Resilience | `tenacity` (retries), small in-house circuit breaker | |
| Quality | `uv`, `ruff`, `pyright`, `pytest` + `pytest-asyncio`, `hypothesis`, `schemathesis`, MCP conformance tests | |
| Packaging | Distroless/slim images, SBOM (`syft`), scan (`trivy`), signed (`cosign`/Notation) | Supply chain |

Suggested repo layout:

```
mcp-gateway/
  src/mcpgw/
    dataplane/      # ingress, pipeline stages, router, bridge, adapters (sse, stdio-host client)
    controlplane/   # admin api, registry, onboarding, drift monitor
    identity/       # token validation, broker, credential modes
    policy/         # PDP port, OPA client, decision cache
    audit/          # event schema, sinks
    ports/          # cloud-neutral interfaces (secrets, events, blob)
    adapters/azure/ # Key Vault, Event Hubs, Blob
    adapters/aws/   # later
  stdio-host/       # base image for stdio servers
  policies/         # Rego, tests, bundles
  infra/terraform/  # azure first
  docs/
```

---

## 12. Key trade-offs and decisions

| # | Decision | Recommendation | Main alternative and why not (yet) |
|---|---|---|---|
| D1 | Build gateway vs use APIM alone | Build a Python gateway; **no APIM in the flow for now (DEC-01)** | APIM alone: tools only, no per-tool policy, no protocol bridging, no stdio |
| D2 | Python data plane vs Envoy-based proxy (e.g. agentgateway) with Python control plane | Python data plane (requirement), with a load test gate | A Rust/Envoy data plane gives more throughput; revisit if p99 overhead exceeds target (for example 20 ms) |
| D3 | Container Apps vs AKS | Container Apps for lab and first production | AKS when we need custom networking, node pools, or many stdio hosts with fine scheduling |
| D4 | OPA vs Cedar | OPA sidecar | Cedar for AWS via Verified Permissions; keep PDP port |
| D5 | Session state | Redis-backed, no sticky sessions | ACA sticky sessions: simpler but breaks on scale-in and failover |
| D6 | Cross-version MRTR translation | Phase 2 | Phase 1 returns an explicit error and audits it |
| D7 | Registry store | PostgreSQL (relational, JSONB for `server.json`) | Cosmos DB: global distribution, but weaker relational integrity for approvals |
| D8 | Upstream credentials | Broker per server auth profile; never passthrough | Passthrough: forbidden by spec, confused-deputy risk |
| D9 | Tool definition drift | Pin hash at approval; quarantine on change | Trust upstream at runtime: exposes rug-pull attacks |
| D10 | Client registration | Pre-registered Entra apps now; CIMD/EMA when Entra supports them | DCR: deprecated in 2026-07-28 |
| D11 | First clients | Agents with client-credentials tokens, direct to gateway (DEC-02) | Interactive user OAuth first: not what the first clients need |
| D12 | First upstreams | Public, no-auth or token-auth MCP servers, one by one (DEC-03) | Internal minibank servers first: they come second, through the procedure |
| D13 | Delivery platform | GitHub + GitHub Actions with OIDC to Azure; Claude Code implements, human reviews (DEC-04) | Azure DevOps: not chosen |
| D14 | R1 lab footprint | Trimmed per 10.4 | Full target topology from day one: higher cost before value is shown |

---

## 13. Phased delivery for minibank (updated 2026-12-10)

The phases are now expressed as milestones in `implementation-brief.md`. Summary:

| Milestone | Scope |
|---|---|
| **M0 Repo and CI** | GitHub repo skeleton, `CLAUDE.md`, CI (ruff, pyright, pytest, OPA tests), container build |
| **M1 First slice** | Agent (client-credentials) → gateway → Microsoft Learn MCP server; Entra JWT validation; OPA allow/deny + filtered `tools/list`; structured audit events; runs locally and in ACA |
| **M2 Registry and onboarding** | PostgreSQL registry, manifest format, admin API + CLI, tool-definition pinning and drift block, kill switch, egress allow-list |
| **M3 Multi-server** | Aggregated virtual endpoint with namespaced tools, second and third public servers, rate limits, upstream credentials from Key Vault (GitHub MCP with PAT) |
| **M4 Azure lab IaC** | Terraform for the gateway's resources in `rg-minibank-lab`, GitHub Actions deploy with OIDC, stop/start scripts |
| **M5 Compatibility** | 2025-era session model on both sides, legacy SSE upstream adapter, stdio host, `server-everything` conformance matrix, Redis |
| **M6 Hardening** | Audit hash chain + WORM export, DLP (secrets, PAN), security regression suite, internal minibank servers onboarded |

Nothing in this document has been deployed.

---

## 14. Open questions

1. ~~Who are the first clients?~~ **Answered (DEC-02):** existing and new agents, connecting directly. Still open: which agent frameworks/SDKs (this decides which protocol revisions clients use on day one).
2. ~~Is APIM meant to stay in the flow?~~ **Answered (DEC-01):** APIM is not in the gateway flow for now.
3. Compliance regimes in scope for minibank (SOC 2, ISO 27001, GDPR, PCI DSS, DORA)? Drives retention and payload logging.
4. Latency budget for gateway overhead (proposed: p99 ≤ 20 ms excluding upstream).
5. Multi-tenant (several business units / tenants) from day one, or single tenant?
6. ~~Should external MCP servers be allowed in the lab?~~ **Answered (DEC-03):** yes, public MCP servers are the first wave; egress allow-list per section 10.4.
7. Container Apps vs AKS: is there an existing AKS cluster or platform team preference?

---

## Sources (checked 2026-12-09)

- MCP 2026-07-28 changelog: https://modelcontextprotocol.io/specification/2026-07-28/changelog.md
- MCP 2026-07-28 release post: https://blog.modelcontextprotocol.io/posts/2026-07-28/
- MCP blog index (release timeline): https://blog.modelcontextprotocol.io/
- MCP authorization (2025-11-25): https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization
- Enterprise-Managed Authorization extension: https://modelcontextprotocol.io/extensions/auth/enterprise-managed-authorization
- MCP Registry overview: https://modelcontextprotocol.io/registry/about
- MCP Python SDK v2 "What's new": https://py.sdk.modelcontextprotocol.io/whats-new/
- AAIF, MCP 2026 changes: https://aaif.io/blog/mcp-2026-changes-the-rules
- Azure API Management MCP overview: https://learn.microsoft.com/azure/api-management/mcp-server-overview
- Entra + App Service EMA sample: https://github.com/seligj95/app-service-ema-mcp
- Microsoft Tech Community, EMA with Entra and App Service (body not retrievable, title only): https://techcommunity.microsoft.com/blog/appsonazureblog/mcp-enterprise-authorization-is-here-%E2%80%94-what-entra-and-app-service-can-do-today/4537433
