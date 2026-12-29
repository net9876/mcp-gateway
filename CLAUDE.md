# CLAUDE.md

MCP Gateway: a governed entry point between AI agents (MCP clients) and many MCP servers. Python, built on the official `mcp` SDK. Design docs: `docs/requirements.md`, `docs/architecture.md`, `docs/onboarding-procedure.md`; the task list is `docs/implementation-brief.md`.

## Commands

```bash
uv sync                                   # install (Python 3.12+)
uv run pytest                             # all offline tests
uv run pytest tests/unit/test_authn.py::test_unknown_agent_rejected   # one test
uv run pytest -m live                     # live test against public Microsoft Learn MCP
uv run ruff check . && uv run ruff format --check . && uv run pyright
docker run --rm -v "$PWD/policies:/p" openpolicyagent/opa:1.23.2 test /p -v   # Rego tests
uv run python scripts/gen_traceability.py # after adding @pytest.mark.req markers
uv run mcpgw manifest validate            # registry manifests (schema, egress, cross-file)
uv run mcpgw probe mslearn --pins          # intake probe: protocol revision, tools, pinned_tools block
# With MCPGW_DATABASE_URL set (PostgreSQL, or sqlite+aiosqlite:///./dev.db locally):
uv run mcpgw db upgrade                     # migrations
uv run mcpgw manifest apply --all           # make the database match registry/ (idempotent, audited)
uv run mcpgw suspend server mslearn --reason "..."   # kill switch; also tool <alias.tool> | agent <name>
uv run mcpgw suspensions / reinstate <id>
# Azure lab (M4; PowerShell; needs az login and backend.local.hcl). Ask before running deploy/destroy.
./scripts/lab-deploy.ps1                     # registry + images, terraform apply, Key Vault secrets, rollout
./scripts/lab-stop.ps1 / ./scripts/lab-start.ps1
./scripts/lab-destroy.ps1                    # runtime only; -IncludeEntra for everything
# Quick start without Azure:
uv run python scripts/dev_token.py init && docker compose -f docker/compose.yaml up --build
```

## Layout

`src/mcpgw/` data plane (`dataplane/`), Entra token validation (`identity/`), OPA client (`policy/`), audit (`audit/`), file registry (`registry/`, PostgreSQL in M2). Policies in `policies/mcpgw`, registry manifests in `registry/`, decisions in `docs/adr/`.

## Rules (from the implementation brief; do not relax without the owner)

- Never pass the agent's token to an upstream (IDN-003). Servers with credential mode `obo` get a token exchanged for the user; if that fails the call fails, never app-only (ADR 0018). Agents with `requires_grant` need a task grant, and its issuer is asked before every call; no answer means no call (ADR 0019). Tokens never appear in logs, audit events or policy input.
- Default deny. If OPA cannot answer, deny (`gateway.pdp_unavailable`).
- Nothing deployment-specific in `src/` (DEC-05): tenant, audience, hostnames, namespace are configuration. Agent client IDs in manifests use `client_id_env`.
- The repo must be publish-safe at every commit: no secrets, tenant/subscription/object GUIDs, emails, internal hostnames. CI runs gitleaks with a GUID rule over full history.
- Small PRs, one milestone task each, requirement IDs in the PR body, tests marked `@pytest.mark.req("ID")`. Never push to `main` directly. Conventional commit prefixes (`feat:`, `fix:`, `docs:`, `ci:`, `test:`, `chore:`).
- When the SDK/Azure and the docs disagree, pick the simplest compliant option and write an ADR.

## Azure boundaries (brief §2.5)

- Create resources only in `rg-minibank-lab` for the MiniBank deployment. The resource group, Log Analytics and Application Insights belong to the MiniBank Terraform state: reference them with `data` sources, never import, modify or destroy them.
- Separate Terraform state key, same azurerm backend pattern as MiniBank (Entra auth); backend values come from a git-ignored `backend.local.hcl`.
- `terraform plan` in PRs; `terraform apply` only via the `deploy-lab` workflow (GitHub environment `lab`, owner approval). Ask before any apply run by hand.
- Tags: `project = "minibank"`, `environment = "lab"`, `component = "mcp-gateway"`. Names `<abbr>-mcpgw-<suffix>`, suffix = `substr(sha256(subscription_id), 0, 12)`.
- Everything must survive `terraform destroy` + `apply` (DEC-08).
