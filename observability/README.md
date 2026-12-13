# Observability: traces and metrics to Grafana Cloud (M6h, ADR 0013)

The gateway exports OpenTelemetry traces and metrics over OTLP/HTTP when
`OTEL_EXPORTER_OTLP_ENDPOINT` is set, and nothing otherwise. In the lab the backend is
Grafana Cloud; the audit log stays in Log Analytics (ADR 0012).

## What is exported

**Traces.** The MCP SDK opens one SERVER span per MCP request (`tools/call <name>`,
`tools/list`) and one CLIENT span per message the gateway sends upstream (`MCP send …`).
The gateway adds:

| Span | What it covers |
| --- | --- |
| `mcpgw.policy` | the OPA decision |
| `mcpgw.admission` | the limit store (rates, quotas, leases) |
| `mcpgw.tool_lookup` | finding the tool in the (cached) upstream listing |
| `mcpgw.upstream` | the whole upstream session: connect, negotiate, call |

The request span also gets `mcpgw.server`, `mcpgw.tool`, `mcpgw.outcome` and
`mcpgw.error`. The caller's trace context comes from `_meta` (the MCP convention) or the
`traceparent` header. The upstream receives the context in both `_meta` and the HTTP
headers. The audit event's `trace_id` is the trace's id.

Spans never carry arguments, results, tokens, or agent or user identities.

**Metrics** (Prometheus names after Grafana Cloud's default OTLP translation):

| Metric | Labels |
| --- | --- |
| `mcpgw_request_duration_seconds` (histogram) | `method`, `server`, `tool`, `outcome`, `error` |
| `mcpgw_request_stage_duration_seconds` (histogram) | `method`, `server`, `stage` (`policy`, `admission`, `tool_lookup`, `upstream`, `gateway`) |
| `mcpgw_admission_decisions_total` | `outcome`, `scope`, `reason`, `server` |
| `mcpgw_admission_store_duration_seconds` (histogram) | `operation`, `outcome` |
| `mcpgw_admission_leases`, `mcpgw_breaker_state` | `server` |

`stage="gateway"` is the gateway's own time: total minus the upstream wait and the tool
lookup (NFR-PERF-001). `server` and `tool` are registered names or placeholders
(`(unknown)`, `(unverified)`), never raw client input, so the label sets stay bounded.

## Turning it on in the lab

1. **Grafana Cloud.** In the Grafana Cloud portal, open the stack's **OpenTelemetry** card.
   Note the **OTLP endpoint** (`https://otlp-gateway-<zone>.grafana.net/otlp`) and the
   **instance ID**. Create an access policy token with the `metrics:write` and
   `traces:write` scopes only.
2. **Header value.** Build `Authorization=Basic%20<base64 of "<instance ID>:<token>">`.
   Make sure the base64 value has no trailing newline. In PowerShell, paste this as
   **one line** and type the two values at the prompts. If you paste several lines,
   PowerShell feeds them to the prompts, and the header ends up empty. It prints only the
   two lengths: both must be above zero, and the token usually starts with `glc_`.

   ```powershell
   $id = Read-Host 'OTLP instance ID'; $t = Read-Host 'Access policy token' -MaskInput; Set-Clipboard ('Authorization=Basic%20' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${id}:${t}"))); "ID length $($id.Length), token length $($t.Length)"; Remove-Variable t
   ```

3. **Key Vault.** In the Azure portal, open the lab Key Vault (`kv-mcpgw-<suffix>`) →
   **Secrets** → **Generate/Import**. Name it `grafana-otlp-headers`, paste the value, and
   create it. Then clear the clipboard. The gateway's identity already has
   *Key Vault Secrets User* on the vault.
4. **Endpoint.** In the git-ignored `infra/terraform/envs/minibank-lab/terraform.tfvars`:

   ```hcl
   otlp_endpoint = "https://otlp-gateway-<zone>.grafana.net/otlp"
   ```

5. **Deploy.** Run `scripts/lab-deploy.ps1`. The data plane gets the `OTEL_*` settings
   and a Key Vault reference for the header. The secret's value never enters Terraform
   state. Set the endpoint only after the secret exists; otherwise the new revision
   cannot start.
6. **Dashboard.** In Grafana: **Dashboards → New → Import**, upload
   `observability/grafana/mcpgw-latency.json`, and pick the stack's Prometheus and Tempo
   data sources.

To turn export off again, remove `otlp_endpoint` and deploy.

## Dashboard

`grafana/mcpgw-latency.json` (uid `mcpgw-latency`):

- **Overview:** calls per second, p95 total, the gateway's own p95 against the
  NFR-PERF-001 targets (75 ms R1, 30 ms R2), and the share of refused or failed calls.
  Also p50/p95/p99 over time, gateway time against upstream wait, and outcomes.
- **By tool and stage:** p95 per server/tool, and p95 per gateway stage.
- **Traffic control:** admission refusals, limit-store time, breaker state and leases.
- **Traces:** the slowest `tools/call` requests from Tempo, with a threshold variable.

The `server` variable filters every metric panel.
