# ADR 0015: Tool definition scanning and security regression tests

- Status: accepted; implemented in M6g (part 1)
- Date: 2026-12-13
- Requirements: SEC-004, NFR-TEST-003; SEC-001, SEC-002, SEC-007, SEC-008, SEC-009
- Related: ADR 0014 (DLP, the same "precision over recall" rule), onboarding procedure §7.2, LIFE-002 (pinning and drift)

## Context

SEC-004 asks the gateway to scan tool names, descriptions and schemas for injection patterns, hidden Unicode and excessive length, at onboarding and on change, and to flag them for review. Until M6g the gateway pinned definitions (a changed definition is blocked as drift) but never looked at what a definition says, so a poisoned tool on a server without pins was served as is.

NFR-TEST-003 asks for a security regression test for every SEC requirement. Before M6g, SEC-001, SEC-004, SEC-007 and SEC-009 had no test marked against them, and SEC-008 had one.

## Decision

### Scanning (`mcpgw.dataplane.toolscan`)

1. **What is scanned.** Every string in the governed definition (name, description, input and output schema including property names, annotations), the same fields the pin hash covers.
2. **Rules.** `hidden_unicode`: format characters (zero-width, bidi embeddings and overrides, BOM), Unicode tag characters and the variation-selector supplement. `injection_phrase`: a short list of constructions that address the model, not describe the tool ("ignore previous instructions", `<IMPORTANT>`-style tags, "do not tell the user", "before using any other tool", requests to read or send credential files). `too_long`: description over 4,096 characters, any other string over 2,048, the whole definition over 65,536. Rules favour precision; the 64 tools in the lab (Learn, DeepWiki, GitHub, both test servers) produce no finding.
3. **Pinning is the review.** A flagged tool is served only while its exact definition is pinned in the manifest. On a server without enforced pins it is hidden from `tools/list` and refused on `tools/call` with `mcpgw.tool_flagged`. On a pinned server any change is already drift, so a new definition always goes back to a reviewer.
4. **Onboarding output.** `mcpgw probe` prints findings per tool, and `--pins` puts them as a `# REVIEW (SEC-004)` comment next to the pin, so they show in the pull request that approves the server. `probe` with a database (`--database-url` or `MCPGW_DATABASE_URL`) records a `tool.flagged` audit row per new flagged definition.
5. **No text in records.** Findings name the rule and the JSON pointer, never the matched text, like DLP findings.

### Regression tests

1. Behaviour tests for SEC-001 (each upstream receives only its own credential, never another server's), SEC-002 (a token in the URL neither authenticates nor reaches the audit log), SEC-004 and SEC-007 (session IDs are 256-bit random and never authenticate on their own).
2. Configuration tests for controls that live outside the Python code: non-root server images, the read-only and no-capability stdio smoke test, the stdio identity limited to AcrPull with internal ingress (SEC-008), a blocking CRITICAL scan and an SBOM for every image, and signature verification before rollout by digest (SEC-009). Changing those files so the control disappears fails CI.
3. `test_every_r1_sec_requirement_has_tests` reads `docs/requirements.md` and the generated traceability table: an R1 SEC requirement without a marked test fails the build. The R2-only set (SEC-005, SEC-011, SEC-012, SEC-013) is listed explicitly, so a release change has to be made on purpose.
4. CI now produces a CycloneDX SBOM for each image (Trivy) and keeps it as a build artifact.

## Consequences

- A third-party server that adds a poisoned tool while unpinned loses that tool until someone reviews and pins it; the other tools stay.
- False negatives remain: a rule list cannot catch paraphrased instructions. The LLM-assisted scan, name-shadowing checks against other servers, and broad-schema checks from onboarding §7.2 are R2.
- The configuration tests check text, not running infrastructure. They catch a control being removed from the repository, not drift in a deployed environment.
