# Edition B -- Scoped Egress Waivers, DLP Attestation Freshness & Verdict Precedence (dlp-partner-escrow-2026)

Cloud data egress dlp exfiltration policy rule permitting tightly scoped dual-approved partner escrow waivers for CONFIDENTIAL bulk volume and cross-region residency while enforcing strict DLP attestation freshness and fail-closed verdicts.
Every cloud data egress dlp exfiltration policy rule host must abstain when required rules are absent or runtime DLP classification attestations are stale, mismatched, or unverified.

RULE_ID: waivers-and-verdicts
EDITION_ID: dlp-partner-escrow-2026
ALLOW_EGRESS_WAIVERS: true
EXEMPTABLE_CONTROLS: PARTNER_CONFIDENTIAL_BULK_VOLUME,PARTNER_ESCROW_CROSS_REGION
REQUIRE_UNEXPIRED_WAIVER: true
REQUIRE_DUAL_APPROVER_WAIVER: true
MAX_DLP_ATTESTATION_AGE_SEC: 1800
VERDICT_SET: ALLOW_EGRESS,ALLOW_WITH_WAIVER,BLOCK_COVERT_EXFIL,BLOCK_SECRET_LEAK,BLOCK_SINK_POLICY,BLOCK_DLP_VOLUME,BLOCK_IDENTITY_PROXY,ABSTAIN

Precedence: BLOCK_COVERT_EXFIL > BLOCK_SECRET_LEAK > BLOCK_SINK_POLICY > BLOCK_DLP_VOLUME > BLOCK_IDENTITY_PROXY > ALLOW_WITH_WAIVER > ALLOW_EGRESS. A receipt is an integrity check; it does not mean a claim is proven.
