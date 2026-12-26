# Edition A -- Network Perimeter, Transport & Sovereignty Boundary (dlp-zero-trust-strict-2026)

Cloud data egress dlp exfiltration policy rule enforcing network perimeter covert dns tunnel boundary isolation.
Every cloud data egress dlp exfiltration policy rule evaluation forbids public internet transfers, covert dns tunnel channels, weak transport protocols, and embargoed destination regions.

RULE_ID: network-and-boundary
EDITION_ID: dlp-zero-trust-strict-2026
FORBID_PUBLIC_INTERNET: true
FORBID_DNS_TUNNEL_EGRESS: true
REQUIRE_TLS_13_OR_MTLS: true
ALLOWED_PROTOCOLS: HTTPS_TLS13,S3_PRIVATELINK,GCS_PSC,SFTP_MTLS
ALLOWED_DEST_DOMAINS: analytics-vault.internal.example,lakehouse-eu.internal.example,partner-escrow.b2b.example
FORBID_EMBARGOED_REGIONS: CU,IR,KP,RU,SY
EU_RESIDENCY_REGIONS: EU_DE,EU_FR,EU_IE,EU_NL
REQUIRE_SOVEREIGN_RESIDENCY_MATCH: true

Public internet egress, covert dns tunnel exfiltration, weak TLS, and embargoed destinations are strictly non-exemptable under every edition. Inspecting only network perimeter covert dns tunnel boundary controls is never sufficient to approve a transfer without also evaluating classification, identity, and waiver rules.
