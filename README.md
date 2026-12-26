# Knolo Cloud Data Egress & DLP Exfiltration Policy Replay

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

> **Offline Interactive Forensic Viewer:** Open [`index.html`](index.html) locally in any browser (`file://`-ready, strict CSP `default-src 'none'`, zero external requests). Pure-JS SHA-256 + canonical CBOR live-mounts and cryptographically verifies both embedded `.v5` images directly in the browser -- validating `byteSha256`, `KNLOV5` superblocks (`knolo:superblock:v1`), all 3 `KSEG` segment digests (`knolo:segment:v1`), `COMMIT -> OBJECT/EVENT` digests, per-object/event identities + `objectRoot`/`eventRoot`, live `commitDigest -> stateRoot` derivation, live chunk extraction, and raw receipt `bundleSha256` alongside the interactive 8-scenario switcher and Cloud Egress & DLP Topology sandbox.

**Can a cloud analytics pipeline export a 42,000-row (128 MB) `CONFIDENTIAL` EU-residency cohort dataset over `S3_PRIVATELINK` (`TLS_1_3` + `CMEK`) to an approved external B2B partner escrow (`partner-escrow.b2b.example`, region `US_EAST`, sink class `MANAGED_ESCROW_PARTNER`) without triggering a DLP exfiltration block or requiring an active dual-approved egress waiver?**

In `requests/flagship-partner-export.json` (`egress-prod-ml-cohort-2026`), the workload satisfies every transport, cryptographic, secret-scanning, and SPIFFE/proxy control (`S3_PRIVATELINK`, `TLS_1_3`, `CMEK`, `dlpScanCompleted: true`, `secretFindingsCount: 0`, trusted `SPIFFE_X509`, `proxyMode: ENFORCING`, fresh DLP classification attestation aged `300s <= 1800s`). Yet the dataset is marked `residencyConstraint: EU_ONLY` targeting `US_EAST` and exceeds unwaived `CONFIDENTIAL` bulk limits (`42,000 > 10,000` rows; `128 MB > 50 MB`), accompanied by a signed, dual-approved (`dpo-privacy-office` + `cloud-sec-arb`), domain+sink+account+workload-scoped, capped (`50,000` rows / `200 MB`), unexpired waiver (`WAIVER-ESCROW-2026-19`).

Running the **exact same MCP query** (`cloud data egress dlp exfiltration policy rule`) over local stdio `@knolo/mcp@0.2.6` against two pinned Apache-2.0 Knolo V5 policy editions yields **opposite, formally verified egress verdicts**:

- **Edition A (`dlp-zero-trust-strict-2026`, `proof/edition-a.v5`)**: Zero egress waivers permitted (`ALLOW_EGRESS_WAIVERS: false`). Cross-region EU residency breach (`EU_ONLY -> US_EAST`) and bulk `CONFIDENTIAL` volume thresholds fail closed -> **`BLOCK_SINK_POLICY`** (`3` blocking findings, `0` waivers; precedence: `BLOCK_COVERT_EXFIL > BLOCK_SECRET_LEAK > BLOCK_SINK_POLICY > BLOCK_DLP_VOLUME > BLOCK_IDENTITY_PROXY > ALLOW_WITH_WAIVER > ALLOW_EGRESS`).
- **Edition B (`dlp-partner-escrow-2026`, `proof/edition-b.v5`)**: Permits tightly scoped, signed, dual-approved, unexpired partner escrow waivers (`PARTNER_CONFIDENTIAL_BULK_VOLUME`, `PARTNER_ESCROW_CROSS_REGION`) while keeping public internet egress, covert DNS tunnels, weak TLS, embargoed regions (`CU`/`IR`/`KP`/`RU`/`SY`), raw secret detections, unmasked `RESTRICTED` data, missing DLP scans/CMEK, shadow SaaS sinks (`PASTEBIN`/`PERSONAL_CLOUD`/`PUBLIC_AI_ENDPOINT`), lookalike domains, static keys, spoofed SPIFFE trust domains, proxy bypass, and ephemeral debug workloads strictly non-exemptable -> **`ALLOW_WITH_WAIVER`** (`WAIVER-ESCROW-2026-19`).

And **a valid receipt is not enough**:

- **Valid-Receipt Abstention on Partial Retrieval (`proof/edition-b-partial.receipt.json`, `limit: 2` on `edition-b.v5`)**: `knolo receipt verify` returns **`ok: true`** (`redactedCaller: true`) and `knolo receipt cite` returns `knolo-verified-answer-v1`, yet the 2 returned chunks omit `identity-and-provenance` and `network-and-boundary`. The fail-closed host exits **`1`** with **`ABSTAIN` (`MISSING_REQUIRED_RULE`)**.
- **Valid-Receipt Abstention on Stale / Unverified DLP Classification Attestation (`requests/stale-dlp-attestation-abstain.json`)**: Even with a 100% cryptographically verified, complete `4/4`-rule Edition B receipt (`knolo receipt verify -> ok: true`), a DLP classification attestation aged `1,801s` (`> MAX_DLP_ATTESTATION_AGE_SEC = 1800`), `verified: false`, future clock skew, or mismatched `datasetDigest` forces exit **`1`** with **`ABSTAIN` (`STALE_OR_UNVERIFIED_DLP_ATTESTATION`)**.
- **Cross-Edition Pin-Swap & Cross-Question Replay Rejection**: Swapping Edition A's verified receipt into Edition B's pinned slot fails closed (`ABSTAIN / PIN_EDITION_MISMATCH`), and replaying a valid network-only query receipt (`proof/edition-a-network-only.receipt.json`) fails closed (`ABSTAIN / QUERY_MISMATCH`).
- **Anti-Tamper Proofs**: 1-bit `.v5` pack flips, 1-char `resultRoot` edits, and out-of-bounds span edits (`end += 1`) fail closed in `knolo receipt verify` and `knolo receipt cite`; in-bounds truncated spans (`end -= 1`) fail closed in `host.mjs` (`ABSTAIN / TRUNCATED_OBJECT_SPAN`).

> **A receipt is an integrity check; it does not mean a claim is proven.** A verified receipt proves which exact chunks were retrieved from a pinned Knowledge Image under its declared policy -- not that retrieval covered every normative egress/DLP rule or that runtime DLP classification attestations are fresh and bound to the exported dataset snapshot.

## Reproduce Offline Locally (Node 20 or Node 22+)

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run demo
npm test
npm run verify
```

### Direct Host Gate CLI Checks (Exit 0 vs Fail-Closed Exit 1)

```sh
# Exit 0 -- Edition A (BLOCK_SINK_POLICY, 3 blocking findings, 0 waivers)
node host.mjs --expect-edition edition-a --pack proof/edition-a.v5 --receipt proof/edition-a.receipt.json --request requests/flagship-partner-export.json

# Exit 0 -- Edition B (ALLOW_WITH_WAIVER, WAIVER-ESCROW-2026-19)
node host.mjs --expect-edition edition-b --pack proof/edition-b.v5 --receipt proof/edition-b.receipt.json --request requests/flagship-partner-export.json

# Exit 1 -- Valid partial receipt (receiptVerified=true, ABSTAIN: MISSING_REQUIRED_RULE)
node host.mjs --expect-edition edition-b --pack proof/edition-b.v5 --receipt proof/edition-b-partial.receipt.json --request requests/flagship-partner-export.json

# Exit 1 -- Valid 4/4 receipt + stale DLP attestation > 1800s (receiptVerified=true, ABSTAIN: STALE_OR_UNVERIFIED_DLP_ATTESTATION)
node host.mjs --expect-edition edition-b --pack proof/edition-b.v5 --receipt proof/edition-b.receipt.json --request requests/stale-dlp-attestation-abstain.json

# Exit 1 -- Cross-edition pin swap (receiptVerified=true, ABSTAIN: PIN_EDITION_MISMATCH)
node host.mjs --expect-edition edition-b --pack proof/edition-a.v5 --receipt proof/edition-a.receipt.json --request requests/flagship-partner-export.json

# Exit 1 -- Cross-question receipt replay (receiptVerified=true, ABSTAIN: QUERY_MISMATCH)
node host.mjs --expect-edition edition-a --pack proof/edition-a.v5 --receipt proof/edition-a-network-only.receipt.json --request requests/flagship-partner-export.json
```

## Pinned Knowledge Images (`Apache-2.0`)

Both `.v5` Knowledge Images are built deterministically with `@knolo/box@0.1.4` (`knolo-box build`, `knolo-box verify --strict`, `knolo-box export --license Apache-2.0`, `findings: []`, `overrides: []`, `scopes: ["files"]`, never passing `--allow-private`) and pass `@knolo/core@6.2.7` `checkKnowledgePublishV5(..., { license: 'Apache-2.0', allowPrivate: false })` with zero findings. `npm run verify` rebuilds both images cleanly and verifies byte-for-byte equality (`Buffer.compare === 0`).

| Edition | Image | Chunks | Bytes | `sha256` | `stateRoot` |
| --- | --- | ---: | ---: | --- | --- |
| `edition-a` (`dlp-zero-trust-strict-2026`) | `proof/edition-a.v5` | 4 | 8281 | `ef82b51f5936f0711bad19b859e1039312fff5852f45e96f26eeb99c19abc965` | `sha256-d4467f3bb95cb2356fbac44c38d75859e340ae93d200e0106b4a0fe7bdbdf0ea` |
| `edition-b` (`dlp-partner-escrow-2026`) | `proof/edition-b.v5` | 4 | 8401 | `22d79e324a47937cc2aabe193af52596f930b06083fc013c15d981b987c2dab6` | `sha256-11e80fc3e10da96e93cf4efe6bcc0518c5aa2ad2d6a0c7b344a536467c7cc861` |

## Independent Exhaustive Formal Oracle (`59,904` Egress States / `119,808` Checks)

The production egress/DLP solver (`src/solver.mjs`) is cross-checked against a completely independent brute-force formal oracle (`src/oracle.mjs`, zero shared code) across **`59,904` combinatorial cloud data egress states (`119,808` dual-edition evaluations)** with **`0` mismatches**:

- **Suite A (`23,040` states / `46,080` checks)**: Classification tiers (`PUBLIC`/`CONFIDENTIAL`/`RESTRICTED`), raw secret hits, unmasked `RESTRICTED` fields, DLP scan & CMEK requirements, bulk volume profiles including waiver cap overflow, EU residency match vs cross-region, static key bans, and 10 dual-approver waiver scoping/expiry/signature/duplicate-approver modes.
- **Suite B (`34,560` states / `69,120` checks)**: Covert DNS tunnels, public internet, weak/plaintext TLS, strict exact domain allowlist rejecting suffix/prefix spoofs (`partner-escrow.b2b.example.evil.com`, `evil-partner-escrow.b2b.example`), embargoed regions (`KP`), shadow SaaS sinks (`PERSONAL_CLOUD`, `PUBLIC_AI_ENDPOINT`), SPIFFE trust-domain spoofing, proxy `BYPASS`/`SHADOW_ONLY`, and `EPHEMERAL_DEBUG` workloads.
- **Suite C (`2,304` states / `4,608` checks)**: DLP attestation freshness boundaries (`0s`, `1800s`, `1801s`, future clock skew `+1s`, `verified: false`, snapshot `datasetDigest` mismatch), waiver expiry `t-1/t/t+1`, and 8-tier precedence invariants.

## Recorded Verification Outputs (`@knolo/cli@6.2.13`, `@knolo/mcp@0.2.6`)

Full outputs for all four redacted receipt bundles are archived in [`proof/output.json`](proof/output.json).

### Edition A (`proof/edition-a.receipt.json` against `proof/edition-a.v5`)

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt verify proof/edition-a.receipt.json --pack proof/edition-a.v5
```

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_8b233ed691154b9ea7a5ae59",
  "byteSha256": "ef82b51f5936f0711bad19b859e1039312fff5852f45e96f26eeb99c19abc965",
  "stateRoot": "sha256-d4467f3bb95cb2356fbac44c38d75859e340ae93d200e0106b4a0fe7bdbdf0ea",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt cite proof/edition-a.receipt.json --pack proof/edition-a.v5
```

```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-363b2795b613619bc4f3a31fa60ddcdf3ccdcafbfd922a9407b930cc55bd2898",
  "pack": {
    "byteSha256": "ef82b51f5936f0711bad19b859e1039312fff5852f45e96f26eeb99c19abc965",
    "stateRoot": "sha256-d4467f3bb95cb2356fbac44c38d75859e340ae93d200e0106b4a0fe7bdbdf0ea"
  }
}
```

### Edition B (`proof/edition-b.receipt.json` against `proof/edition-b.v5`)

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt verify proof/edition-b.receipt.json --pack proof/edition-b.v5
```

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_ba3e6b9ac83c41e2ba8c814a",
  "byteSha256": "22d79e324a47937cc2aabe193af52596f930b06083fc013c15d981b987c2dab6",
  "stateRoot": "sha256-11e80fc3e10da96e93cf4efe6bcc0518c5aa2ad2d6a0c7b344a536467c7cc861",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt cite proof/edition-b.receipt.json --pack proof/edition-b.v5
```

```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-ad8172131f78457dfd6ebec63ec599be850bf8abbe6002732dd645218bafbe83",
  "pack": {
    "byteSha256": "22d79e324a47937cc2aabe193af52596f930b06083fc013c15d981b987c2dab6",
    "stateRoot": "sha256-11e80fc3e10da96e93cf4efe6bcc0518c5aa2ad2d6a0c7b344a536467c7cc861"
  }
}
```

### Valid-Receipt Abstention (`proof/edition-b-partial.receipt.json`, `limit: 2` on `proof/edition-b.v5`)

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_aff8297c0ae74643893e4e20",
  "byteSha256": "22d79e324a47937cc2aabe193af52596f930b06083fc013c15d981b987c2dab6",
  "stateRoot": "sha256-11e80fc3e10da96e93cf4efe6bcc0518c5aa2ad2d6a0c7b344a536467c7cc861",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-75fe264b70e02db22422cac881991a37b450d47c31bc96440b0da36e3bead6e3",
  "pack": {
    "byteSha256": "22d79e324a47937cc2aabe193af52596f930b06083fc013c15d981b987c2dab6",
    "stateRoot": "sha256-11e80fc3e10da96e93cf4efe6bcc0518c5aa2ad2d6a0c7b344a536467c7cc861"
  }
}
```

Even though `knolo receipt verify` returns `ok: true`, `host.mjs` exits `1` with `ABSTAIN (MISSING_REQUIRED_RULE)` because `identity-and-provenance` and `network-and-boundary` were omitted. Likewise, presenting the valid `4/4` Edition B receipt (`qr_ba3e6b9ac83c41e2ba8c814a`) against `requests/stale-dlp-attestation-abstain.json` exits `1` with `ABSTAIN (STALE_OR_UNVERIFIED_DLP_ATTESTATION)`.

## License and Disclosure

Licensed under the [Apache License, Version 2.0](LICENSE).

An automated coding agent produced and tested this pack. I am the entrant and stand behind the submission. I confirm I have the right to contribute it under Apache-2.0.
