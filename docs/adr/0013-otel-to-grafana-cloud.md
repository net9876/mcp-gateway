# ADR 0013: OpenTelemetry over OTLP, Grafana Cloud as the lab backend

- Status: accepted; implemented in M6h (see "Implementation notes")
- Date: 2026-12-12
- Requirements: OBS-001, OBS-002, OBS-006, PROTO-017; NFR-PORT-001
- Related: ADR 0011 (traffic-control metrics), ADR 0012 (audit stays in Log Analytics and the WORM export), ADR 0007 (upstream secrets in Key Vault)

## Context

OBS-001 asked for OpenTelemetry traces, metrics and logs exported to Azure Monitor / Application Insights. As of M6e the gateway has:

- metric instruments for admission and the breaker (ADR 0011), but only the OpenTelemetry API, so they record nothing;
- the incoming `traceparent` read into the audit `trace_id`, but no spans and nothing passed on to upstream servers (PROTO-017 open);
- per-call stage timings in the audit event (`detail.timing_ms`), which are JSON in Log Analytics, not metrics.

No milestone in M6a–M6g covered OBS-001, OBS-002 or PROTO-017. The owner already runs Grafana Cloud for other lab dashboards and wants tracing and a latency dashboard there. The lab Application Insights belongs to the MiniBank Terraform state.

## Decision

1. **Vendor-neutral export.** The gateway uses the OpenTelemetry SDK with the OTLP exporter (HTTP/protobuf). The backend is chosen only by the standard `OTEL_*` environment variables (`OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_SERVICE_NAME`, `OTEL_TRACES_SAMPLER`). With no endpoint set, export is off and the instruments stay no-ops, as today. No backend SDK (`azure-monitor-opentelemetry` or a Grafana library) is a dependency.
2. **Lab backend: Grafana Cloud.** The lab sends traces and metrics to the stack's OTLP gateway (`https://otlp-gateway-<zone>.grafana.net/otlp`), with Basic auth from the stack's OTLP instance ID and an access policy token scoped to write metrics and traces.
3. **Credential handling.** The owner creates the access policy token and stores the full header value in Key Vault (secret `grafana-otlp-headers`), the same way as `github-pat`. Container Apps reads it through a Key Vault reference with the gateway's managed identity and exposes it as `OTEL_EXPORTER_OTLP_HEADERS`. The value never enters Terraform state, the manifest, logs, CI or the repository.
4. **Traces.** One server span per MCP request (opened by the MCP SDK, see the implementation notes), with child spans for policy, admission, tool lookup and the upstream call. The trace context comes from the HTTP `traceparent` header or `_meta`, and is passed to the upstream in both the HTTP header and `_meta` (PROTO-017). The span's trace ID is the audit `trace_id`, so a trace and its audit events can be joined. Sampler: parent-based ratio; 1.0 in the lab.
5. **Metrics (OBS-002).** A `mcpgw.request.duration` histogram (seconds) labelled by server, tool, method and outcome, and a `mcpgw.request.stage.duration` histogram labelled by stage. The ADR 0011 instruments start exporting unchanged. Labels stay low-cardinality: tools come from pinned manifests, so the set is bounded.
6. **What does not leave Azure.** Span and metric attributes carry server, tool, method, outcome, refusal reason, `request_id` and `trace_id`. They never carry arguments, results, tokens, or user or agent identifiers. Those stay in the audit log in Log Analytics, which remains the system of record (ADR 0012). OpenTelemetry logs are not exported in M6h.
7. **Dashboard.** A latency dashboard is kept as JSON in the repository (`observability/grafana/`): p50/p95/p99 overall and per tool, gateway time against upstream time, admission time, refusals by reason, and breaker state. In M6h it is imported by hand or by a small script; there is no Grafana Terraform provider.

## Consequences

- OBS-001 is reworded: the export goes to any OTLP backend, and the lab uses Grafana Cloud. Azure Monitor stays possible through an OTLP-capable collector, and AWS through ADOT, with no code change.
- Telemetry leaves Azure for Grafana Labs. Item 6 limits it to operational data. The gateway's exporter is its own outbound connection and is not subject to the upstream egress allow-list.
- The Grafana Cloud free tier limits volume and retention. The lab samples everything; a production deployment would set a lower ratio.
- Until the owner stores the token, the lab runs with export off, as it does today.

## Implementation notes (M6h)

- **The MCP SDK already traces.** `mcp` 2.3 opens a SERVER span per inbound request, using `_meta` trace context as parent or else the ambient context. It also opens a CLIENT span (`MCP send …`) per outbound message and injects its context into `_meta`. The gateway therefore does not open its own request span. It adds:
  - `TraceContextMiddleware`, which makes the HTTP `traceparent` the ambient context, so header-only callers are continued and `_meta` still wins;
  - stage spans (`mcpgw.policy`, `mcpgw.admission`, `mcpgw.tool_lookup`);
  - one `mcpgw.upstream` span around the upstream session;
  - an httpx request hook that puts the context in the upstream's HTTP headers;
  - `mcpgw.server`, `mcpgw.tool`, `mcpgw.outcome` and `mcpgw.error` on the SDK's request span.
- **Bounded labels.** `server` is a registered alias or `(unknown)`. `tool` is a pinned tool name, a tool the upstream lists, `(unverified)` before that is known, or `(unknown)`. A caller cannot create label values by inventing names.
- **Histogram buckets.** Explicit buckets from 1 ms to 300 s apply to every histogram (seconds).
- **Terraform.** `otlp_endpoint` (null by default) turns export on for the data plane. It adds `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME=mcpgw` and `OTEL_RESOURCE_ATTRIBUTES`, plus a Container Apps secret that is a Key Vault reference to `grafana-otlp-headers`. With the endpoint unset, the plan has no changes. The control plane and the export job do not export.
- **Setup and dashboard:** `observability/README.md` and `observability/grafana/mcpgw-latency.json`.
