# Contributing

1. Read `CLAUDE.md` (commands, conventions, rules) and the relevant ADRs.
2. One focused change per pull request. List the requirement IDs from `docs/requirements.md` in the PR body and mark tests with `@pytest.mark.req("ID")`.
3. Before opening the PR: `uv run ruff check . && uv run ruff format --check . && uv run pyright && uv run pytest`, run the OPA tests, and regenerate `docs/traceability.md`.
4. Never commit secrets, tokens, tenant/subscription IDs, emails or internal hostnames. CI scans the full history.
5. Changes to identity, policy floors or infrastructure need a maintainer review.
