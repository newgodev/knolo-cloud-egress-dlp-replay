# Edition A -- Data Classification, DLP Scanning & Volume Caps (dlp-zero-trust-strict-2026)

Cloud data egress dlp exfiltration policy rule governing data classification tiers, raw secret detection, CMEK encryption, shadow SaaS sink blocks, and bulk volume thresholds.

RULE_ID: classification-and-dlp
EDITION_ID: dlp-zero-trust-strict-2026
FORBID_RAW_SECRETS: true
FORBID_UNMASKED_RESTRICTED: true
REQUIRE_DLP_SCAN_FOR_SENSITIVE: true
REQUIRE_CMEK_FOR_SENSITIVE: true
MAX_UNWAIVED_CONFIDENTIAL_ROWS: 10000
MAX_UNWAIVED_CONFIDENTIAL_MB: 50
FORBID_SHADOW_SAAS_SINKS: true
SHADOW_SAAS_SINKS: PASTEBIN,PERSONAL_CLOUD,PUBLIC_AI_ENDPOINT
ALLOWED_SINK_CLASSES: INTERNAL_LAKEHOUSE,MANAGED_ESCROW_PARTNER,VPC_PRIVATE_BUCKET

Detected credentials, unmasked RESTRICTED datasets, skipped DLP scans, missing CMEK encryption, and shadow SaaS destinations are strictly non-exemptable under every edition.
