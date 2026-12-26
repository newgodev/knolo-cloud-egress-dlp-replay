# Edition A -- Workload Identity & Enforcing Egress Proxy (dlp-zero-trust-strict-2026)

Cloud data egress dlp exfiltration policy rule governing SPIFFE workload identity trust domains, short-lived credentials, enforcing egress proxy mediation, and ephemeral debug workload restrictions.

RULE_ID: identity-and-provenance
EDITION_ID: dlp-zero-trust-strict-2026
REQUIRE_SPIFFE_IDENTITY: true
ALLOWED_SPIFFE_TRUST_DOMAINS: prod.cloud.example
FORBID_STATIC_KEYS: true
ALLOWED_AUTH_MODES: OIDC_STS,SPIFFE_X509
REQUIRE_ENFORCING_EGRESS_PROXY: true
FORBID_EPHEMERAL_DEBUG_SENSITIVE: true

Static long-lived API keys, spoofed SPIFFE trust domains, proxy bypass or shadow-only modes, and ephemeral debug workloads exporting sensitive datasets are strictly non-exemptable under every edition.
