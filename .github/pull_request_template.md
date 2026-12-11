## What and why

<!-- One milestone task per PR (implementation brief §2.2). -->

## Requirement IDs

<!-- e.g. IDN-003, AUZ-008. Tests carry @pytest.mark.req("...") for each. -->

-

## Checklist (brief §8)

- [ ] Tests pass locally (`uv run pytest`), plus `ruff`, `pyright`, `opa test`
- [ ] `docs/traceability.md` regenerated (`uv run python scripts/gen_traceability.py`)
- [ ] No secrets, tokens, tenant/subscription IDs, emails or internal hostnames
- [ ] Nothing deployment-specific added to `src/` (DEC-05)
- [ ] Infra: `terraform plan` summary below; no change to resources owned by other stacks; destroy still works
- [ ] ADR added/updated if a decision changed

## Terraform plan summary (infra PRs only)
