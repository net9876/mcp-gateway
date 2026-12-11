# MCP Gateway: Decision and Status Report

| | |
|---|---|
| Date | 2026-12-10 |
| Owner | Andrey |
| Covers | Decisions taken on 2026-12-10 (DEC-01..08), doc changes, readiness to start implementation |
| Revision | 1.2 (2026-12-11: DEC-10 MIT license, DEC-11 budget after cost estimate) |
| Related | `requirements.md` v0.2, `architecture.md` v0.2, `onboarding-procedure.md` v0.2, `implementation-brief.md` v1.1 |

## 1. Summary

The design phase is ready to hand over to implementation. Andrey answered the questions that blocked the start (APIM, first clients, first servers, delivery platform). The three design documents are updated to v0.2 and a self-contained task brief for Claude Code is ready. Nothing has been deployed and no repository has been created.

## 2. Decisions

| ID | Decision | Main consequence |
|---|---|---|
| DEC-01 | APIM is **not** in the MCP Gateway flow, at least for now. | The gateway terminates TLS on its own Container Apps ingress. The APIM payments MCP API is no longer an R1 fixture. A WAF is an R2 option. |
| DEC-02 | The clients are **agents** (existing and new) that connect **directly** to the gateway. | Agent identity comes first: Entra client-credentials tokens, one registry record per agent with an owner, app roles plus per-tool OPA rules. The interactive user (IDE/chat) flow is built after the agent path. |
| DEC-03 | MCP servers are added **one by one**, starting with **publicly available** servers, then through the onboarding procedure. | Bulk onboarding and auto-discovery move to R2. Controls for third-party servers (egress allow-list, tool-definition pinning, no bank data in arguments) become R1-critical. |
| DEC-04 | Code lives on **GitHub**; **Claude Code** implements with GitHub and Azure access. | GitHub Actions with OIDC to Azure, a `CLAUDE.md` in the repo, requirement IDs traceable in tests, human review on every PR touching infra, identity or policy floors. |
| DEC-05 | The gateway is a **universal product** to be published and shared; client agents and their SDKs are unknown. | All supported MCP revisions/transports on the client side, nothing MiniBank-specific in code, configurable governance namespace, publish-safe repo (no IDs or personal data), license + quick start without Azure. MiniBank is one deployment. |
| DEC-06 | **Claude Code creates the Entra app registrations** and reports what it did and what Andrey must do. | Terraform `azuread` module; PR report lists created objects and any consent/permission steps left for Andrey. |
| DEC-07 | Repository **`net9876/mcp-gateway`**. | Created private in M0; Andrey decides when it goes public. |
| DEC-09 | Scale targets confirmed (2,000 servers, 50,000 tools, 20,000 users, 5,000 agents, 2,000 req/s per region). | Design target for R2; recorded in requirements A-03. |
| DEC-10 | License **MIT**, as in Andrey's other public repos (verified 2026-12-11: his licensed public repos, including `minibank`, use MIT). | `LICENSE` added in M0. |
| DEC-11 | **Budget decided after implementation**, from a cost calculation. | Claude Code writes `docs/cost-estimate.md` in M4; budget alert stays off until Andrey sets an amount. |
| DEC-08 | **Terraform only; destroy after testing, redeploy when needed.** Budget to be worked out later. | Registry rebuilt from Git manifests; lab Key Vault purge protection off, unlocked WORM retention in lab; destroy/redeploy wrapper scripts; budget alert amount left as a variable. |

## 3. What changed in the documents

| Document | Changes |
|---|---|
| `requirements.md` → v0.2 | New §3.3 with DEC-01..04. A-05 superseded, Q-01 answered, Q-03 partly answered. New REG-011 (external public servers), IDN-013 (agents with client-credentials tokens), DEP-006 (gateway Terraform must not own `rg-minibank-lab`), NFR-MAINT-003 (agent-implemented codebase). ONB-002 bulk onboarding moved to R2, INT-002 APIM moved to R3. Risk tiers aligned to the onboarding scale (T1 Critical .. T4 Low). R1 scope and acceptance criteria updated (new criterion 0: agent → gateway → Microsoft Learn MCP, no APIM). |
| `architecture.md` → v0.2 | APIM removed from both diagrams; agents shown as the first clients. §6.1 adds the agent-first auth path. §10.3 rewritten for DEC-01. New §10.4 lists the lab trade-offs for R1 (app-level egress allow-list instead of Azure Firewall, OTel + Postgres hash chain instead of Event Hubs, Redis deferred to M5, public endpoints with Entra-only auth). New decisions D11–D14. §13 phases replaced by milestones M0–M6. |
| `onboarding-procedure.md` → v0.2 | GitHub as Git/CI platform. New §9a: rules for external public servers and the first onboarding wave. This file is now also in this repository's `docs/` (it was previously only in the project files). |
| `implementation-brief.md` (new) | The task for Claude Code: repo layout, milestones M0–M6, first slice, acceptance criteria, first public servers, Azure resources, guardrails. |

## 4. First public MCP servers (proposed)

Checked on 2026-12-10 against the providers' own docs (sources in the brief, §6).

1. **Microsoft Learn MCP server**: `https://learn.microsoft.com/api/mcp`, Streamable HTTP, public endpoint, read-only docs search. The first-slice upstream.
2. **`@modelcontextprotocol/server-everything`**: the official MCP test server, run by us in Container Apps. Speaks stdio, Streamable HTTP and deprecated SSE, and both protocol eras. Our conformance fixture.
3. **DeepWiki MCP server**: `https://mcp.deepwiki.com/mcp` (also a legacy `/sse` endpoint), no auth for public repos. Second upstream for aggregation and a real legacy-SSE case.
4. **GitHub MCP server**: `https://api.githubcopilot.com/mcp/`, PAT in Key Vault, read-only header first. First credentialed upstream.
5. Then MiniBank's own `minibank-policy-mcp` and `minibank-mcp-l2` through the full procedure.

## 5. Readiness and risks

| Item | Status |
|---|---|
| Requirements, architecture, onboarding | Draft v0.2, good enough to start M0–M2. Not formally reviewed. |
| Repository | Not created yet. Claude Code creates private `net9876/mcp-gateway` in M0, seeded from the local working folder. |
| Azure | `rg-minibank-lab` exists in the MiniBank Terraform (region `eastus`) with Log Analytics and Application Insights to reuse. Live Azure state not checked from here. |
| Biggest technical risk | Cross-version bridging (2025-era sessions ↔ 2026-07-28 stateless, MRTR). Mitigation: build it in M5 against `server-everything`, after the single-version path works. |
| Biggest governance risk | Public servers are third-party and can change tools at any time. Mitigation: tool-definition pinning and drift blocking in M2, before the second server is added. |
| Lab shortcuts | Listed in architecture §10.4 with upgrade triggers. Acceptable only while the lab holds synthetic data. |
| Destroy/redeploy | Audit exports and runtime history are lost on destroy in the lab (registry config is not, it lives in Git). Acceptable for a test lab; production keeps audit storage outside the destroyable stack. |
| Publishing | Once public, the repo is visible to anyone, including its history. Mitigation: secret and GUID scanning in CI from the first commit; tenant-specific values only in git-ignored files or GitHub environment variables. |

## 6. Open items for Andrey

Answered on 2026-12-10: agent SDKs unknown, so the gateway must be universal (DEC-05); Claude Code creates app registrations (DEC-06); repo `net9876/mcp-gateway` (DEC-07); budget later, destroy/redeploy with Terraform (DEC-08).

These do not block M0–M1; Claude Code proceeds on the stated default.

License answered on 2026-12-11: MIT (DEC-10). Budget: after implementation, from the M4 cost estimate (DEC-11).

1. Still open from v0.1: Entra support for CIMD/RFC 8707 (Q-02), HIPAA scope (Q-04), residency (Q-05), audit retention (Q-06), LLM traffic (Q-07), OPA vs Cedar (Q-08, default OPA), admin portal in R1 (Q-09, default API + CLI + GitOps).

## 7. Next step

Give `implementation-brief.md` to Claude Code in the new repository and start with M0 + M1. Review the first PRs for repo conventions and the auth path before M2 starts.
