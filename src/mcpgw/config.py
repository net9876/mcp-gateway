"""Gateway configuration (pydantic-settings).

Everything deployment-specific (tenant, issuer, audience, hostnames, namespace) is
configuration, never code (DEC-05). Environment variables use the ``MCPGW_`` prefix.
"""

from __future__ import annotations

from functools import cached_property
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="MCPGW_", env_file=".env", extra="ignore")

    # --- Identity (IDN-001, IDN-010) -------------------------------------------------
    tenant_id: str = Field(
        default="", description="Entra tenant ID (GUID). Empty = auth misconfigured."
    )
    authority_host: str = "https://login.microsoftonline.com"
    audience: list[str] = Field(
        default_factory=list,
        description="Accepted `aud` values: the gateway app's client ID and/or application ID URI.",
    )
    issuer: str | None = Field(
        default=None, description="Override; default is the tenant v2 issuer."
    )
    jwks_url: str | None = Field(
        default=None, description="Override; default is the tenant v2 JWKS."
    )
    jwks_file: Path | None = Field(
        default=None,
        description="Local JWKS file instead of Entra (offline dev / quick start only).",
    )
    jwks_cache_seconds: int = 3600
    clock_skew_seconds: int = 60
    # --- Users (R2: IDN-005, IDN-007; ADR 0016) ----------------------------------------
    user_scope: str = Field(
        default="Mcp.Access",
        description="Delegated scope a user token must carry (`scp`). Advertised in the "
        "protected resource metadata as <application ID URI>/<scope>.",
    )
    user_client_ids: list[str] = Field(
        default_factory=list,
        description="Pre-registered MCP host applications users sign in through (IDN-004). "
        "Delegated tokens from any other client are rejected unless the client is a "
        "registered agent allowed to act for users.",
    )
    # --- The user's identity at upstreams (ADR 0018) -----------------------------------
    obo_client_id: str | None = Field(
        default=None,
        description="The gateway's app registration for on-behalf-of exchanges; it trusts the "
        "managed identity `azure_client_id`. Empty = servers with credential mode obo refuse "
        "every call.",
    )
    obo_audiences: dict[str, str] = Field(
        default_factory=dict,
        description="API named in a manifest's `credential.scope` to its application ID URI in "
        "the tenant, as JSON. An API that is not listed is used as written.",
    )
    delegation_issuer: str | None = Field(
        default=None, description="`iss` of delegation assertions: the A2A gateway."
    )
    delegation_audience: str | None = Field(
        default=None, description="`aud` this gateway answers to in delegation assertions."
    )
    delegation_keys: dict[str, str] = Field(
        default_factory=dict,
        description="Trusted Ed25519 public keys of the A2A gateway: key ID to base64url raw "
        "key, as JSON. Two entries during a rotation.",
    )

    # --- Task grants (ADR 0019) --------------------------------------------------------
    grant_authority_url: str | None = Field(
        default=None,
        description="The A2A gateway's `/v1/grants/authorize`, asked before every call under a "
        "task grant. Empty = such calls are refused.",
    )
    grant_authority_scope: str | None = Field(
        default=None,
        description="Scope of this gateway's own token for it, `api://<A2A gateway>/.default`.",
    )

    # --- Public surface ---------------------------------------------------------------
    resource_url: str = Field(
        default="http://localhost:8080/mcp",
        description="Public URL of the MCP endpoint; used in protected resource metadata.",
    )
    allowed_hosts: list[str] = Field(default_factory=lambda: ["localhost:*", "127.0.0.1:*"])
    allowed_origins: list[str] = Field(
        default_factory=list, description="Empty = no browser origins."
    )
    bind_host: str = "0.0.0.0"  # noqa: S104 - container ingress; exposure is controlled by the platform
    port: int = 8080

    # --- Registry, policy, audit ----------------------------------------------------------
    registry_dir: Path = Path("registry")
    database_url: str | None = Field(
        default=None,
        description="Registry database, e.g. postgresql+asyncpg://user@host/db. "
        "Unset = file registry only (M1 mode).",
    )
    database_entra_auth: bool = Field(
        default=False,
        description="Sign in to PostgreSQL with an Entra token (managed identity), no password.",
    )
    role: Literal["all", "dataplane", "controlplane"] = Field(
        default="all",
        description="dataplane: /mcp only; controlplane: admin API and drift monitor; all: both.",
    )
    apply_on_start: bool = Field(
        default=True,
        description="With a database: migrate and apply registry/ at start-up (DEC-08 rebuild).",
    )
    registry_release: int = Field(
        default=0,
        ge=0,
        description="Order of the registry in this image: the commit time, set by the image "
        "build. A lower release than the database has seen is not applied (ADR 0017).",
    )
    registry_refresh_seconds: float = Field(
        default=10.0, description="How often replicas poll the registry generation (REG-010)."
    )
    opa_url: str = "http://localhost:8181"
    opa_timeout_seconds: float = 2.0
    shadow_policy: bool = Field(
        default=False,
        description="POL-004: also evaluate data.mcpgw.shadow and audit where it differs from "
        "the enforced policy; the shadow decision is never enforced.",
    )
    # --- DLP, R1 subset: secrets and card numbers (SEC-010, ADR 0014) --------------------
    dlp_request_action: Literal["block", "log", "off"] = Field(
        default="block", description="Tool arguments that match a rule. Manifests may override."
    )
    dlp_response_action: Literal["block", "redact", "log", "off"] = Field(
        default="redact", description="Tool results that match a rule. Manifests may override."
    )
    governance_namespace: str = "io.github.net9876.mcpgw/gateway"
    tool_separator: str = "."
    tools_cache_seconds: float = 60.0
    drift_check_seconds: float = Field(
        default=300.0, description="Re-list pinned servers this often to detect drift (0 = off)."
    )
    upstream_timeout_seconds: float = 30.0
    # --- Upstream credentials (IDN-003) ---------------------------------------------------
    key_vault_url: str | None = Field(
        default=None,
        description="Key Vault for upstream secrets. Unset = MCPGW_SECRET_<NAME> variables.",
    )
    azure_client_id: str | None = Field(
        default=None, description="Client ID of the gateway's user-assigned managed identity."
    )
    secret_cache_seconds: float = 300.0
    # --- 2025-era client sessions (PROTO-003, ADR 0009) -----------------------------------
    state_store: Literal["memory", "database", "redis"] = Field(
        default="memory",
        description="Where client sessions live. memory = this replica only; database or "
        "redis = shared, needed when more than one data-plane replica runs.",
    )
    redis_url: str | None = None
    session_idle_seconds: float = 3600.0
    max_sessions: int | None = Field(default=10_000, description="memory store only")
    # --- Limits (POL-005, POL-006); manifests can override per server and tool -----------
    rate_limit_per_agent: str | None = Field(
        default="300/min", description="All requests of one agent. None = off."
    )
    rate_limit_per_agent_server: str | None = Field(
        default="120/min", description="tools/call of one agent to one server."
    )
    # Hard caps per agent in fixed UTC windows; values are examples to set per deployment,
    # not approved defaults (POL-005). None = no cap.
    agent_calls_per_hour: int | None = None
    agent_calls_per_day: int | None = None
    destructive_calls_per_hour: int | None = None
    destructive_calls_per_day: int | None = None
    # Calls in flight at once (POL-012); examples, not approved defaults. None = no limit.
    agent_max_concurrency: int | None = Field(default=16, ge=1)
    server_max_concurrency: int | None = Field(default=64, ge=1)
    # Circuit breaker per upstream, per replica (NFR-AVAIL-006). Threshold 0 = off.
    breaker_failure_threshold: int = Field(default=5, ge=0)
    breaker_window_seconds: float = Field(default=60.0, gt=0)
    breaker_cooldown_seconds: float = Field(default=30.0, gt=0)
    breaker_half_open_probes: int = Field(default=1, ge=1)
    # Audit hash chain in the registry database (AUD-003, ADR 0012); off without a database.
    audit_chain: bool = True
    audit_chain_flush_seconds: float = Field(default=1.0, gt=0)
    audit_chain_batch: int = Field(default=500, ge=1, le=10000)
    audit_chain_max_pending: int = Field(default=100_000, ge=1)
    # Abuse limit on the HTTP endpoint before auth (POL-013), per client address and per
    # replica; HTTP 429 + Retry-After. None = off.
    ingress_rate_per_client: str | None = None
    trust_forwarded_for: bool = Field(
        default=False,
        description="Key the ingress limit on the address the trusted proxy appended to "
        "X-Forwarded-For (Container Apps ingress), not on the socket peer.",
    )
    # Where counters live (ADR 0011). "memory" is refused with more than one replica.
    admission_store: Literal["memory", "database"] = "memory"
    dataplane_replicas: int = Field(
        default=1, ge=1, description="Maximum data-plane replicas (Terraform sets it)."
    )
    max_request_bytes: int = 256 * 1024  # tool arguments, canonical JSON
    max_response_bytes: int = 4 * 1024 * 1024  # tool result, JSON
    max_json_depth: int = 32
    max_http_body_bytes: int = 1024 * 1024  # whole HTTP request to /mcp

    @cached_property
    def effective_issuer(self) -> str:
        return self.issuer or f"{self.authority_host}/{self.tenant_id}/v2.0"

    @cached_property
    def token_url(self) -> str:
        return f"{self.authority_host}/{self.tenant_id}/oauth2/v2.0/token"

    @cached_property
    def effective_jwks_url(self) -> str:
        return self.jwks_url or f"{self.authority_host}/{self.tenant_id}/discovery/v2.0/keys"

    @cached_property
    def scopes_supported(self) -> list[str]:
        """Scopes a host requests for a user (RFC 9728 `scopes_supported`)."""
        uris = [a for a in self.audience if "://" in a]
        return [f"{uris[0].rstrip('/')}/{self.user_scope}"] if uris and self.user_scope else []

    @cached_property
    def authorization_server(self) -> str:
        """Authorization server advertised in /.well-known/oauth-protected-resource."""
        return self.effective_issuer
