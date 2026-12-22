# ADR 0017: An older image never rolls the registry back

- Status: accepted
- Date: 2026-12-22
- Requirements: REG-010, LIFE-001, DEC-08
- Amends: ADR 0004 (lifecycle), ADR 0005 (start-up rebuild). Same rule as A2A Gateway's ADR 0008.

## Context

The gateway image carries the registry and applies it at start-up (ADR 0005). During a rollout
the old revision keeps the traffic until the new one is ready, and it may be scaled to zero: a
request then starts it, and it applies its own, older registry over the new one. That would

- undo reviewed changes, for example give an agent back a grant that was just removed;
- retire a server added by the new image. `retired` was final, so the new image would then
  refuse to start.

A2A Gateway went down this way on 2026-12-19. MCP Gateway applies its registry the same way.

## Decision

1. **Registries are ordered.** The image carries `MCPGW_REGISTRY_RELEASE`, the commit time of
   the source it was built from. `registry_state.release` (migration 0012) keeps the highest
   one applied. Start-up and the admin API do not apply a registry with a lower release: they
   write nothing, log a warning and serve what the database holds. An image without a stamp
   counts as release 0.
2. **Retired by absence is not final.** A server retired only because its manifest was missing
   comes back when a reviewed manifest names it again (audited as `server.restore`). A server
   retired by `lifecycle: retired` in its manifest stays retired.
3. **The rollout waits for the switch.** `deploy-lab` checks the gateway only after the new
   revision of each gateway app is ready and is the only active one.

## Consequences

- To roll the registry back, revert the commit and deploy: a new release with the old content.
  Redeploying an old image keeps the newer registry.
- Images built before this change do not know the rule. The first rollout is protected only
  because such an image cannot start on a database migrated past its own schema.
- `mcpgw manifest apply` is an explicit operator action and is not ordered.
- An active suspension still holds for a restored server.
