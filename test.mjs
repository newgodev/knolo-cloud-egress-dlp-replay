// Exhaustive 59,904-state formal oracle verification (119,808 dual-edition checks),
// canonical cloud egress & DLP request tests, domain/SPIFFE spoofing proofs,
// stale/mismatched DLP attestation abstention, and adversarial receipt-guard tests.
// Apache-2.0.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { oracleEvaluateEgressRequest } from './src/oracle.mjs';
import {
  CANONICAL_QUERY,
  CROSS_QUESTION_QUERY,
  extractRulesFromReceipt,
  parseRuleChunk,
} from './src/rules.mjs';
import { evaluateEgressRequest } from './src/solver.mjs';

const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PROOF_DIR = path.join(ROOT_DIR, 'proof');
const REQUESTS_DIR = path.join(ROOT_DIR, 'requests');
const D1 = 'sha256:' + '1'.repeat(64);
const D2 = 'sha256:' + '9'.repeat(64);
const EPOCH = 1796083200;

export const RULES_EDITION_A = Object.freeze({
  editionId: 'dlp-zero-trust-strict-2026',
  forbidPublicInternet: true,
  forbidDnsTunnelEgress: true,
  requireTls13OrMtls: true,
  allowedProtocols: ['HTTPS_TLS13', 'S3_PRIVATELINK', 'GCS_PSC', 'SFTP_MTLS'],
  allowedDestDomains: ['analytics-vault.internal.example', 'lakehouse-eu.internal.example', 'partner-escrow.b2b.example'],
  forbidEmbargoedRegions: ['CU', 'IR', 'KP', 'RU', 'SY'],
  euResidencyRegions: ['EU_DE', 'EU_FR', 'EU_IE', 'EU_NL'],
  requireSovereignResidencyMatch: true,
  forbidRawSecrets: true,
  forbidUnmaskedRestricted: true,
  requireDlpScanForSensitive: true,
  requireCmekForSensitive: true,
  maxUnwaivedConfidentialRows: 10000,
  maxUnwaivedConfidentialMb: 50,
  forbidShadowSaasSinks: true,
  shadowSaasSinks: ['PASTEBIN', 'PERSONAL_CLOUD', 'PUBLIC_AI_ENDPOINT'],
  allowedSinkClasses: ['INTERNAL_LAKEHOUSE', 'MANAGED_ESCROW_PARTNER', 'VPC_PRIVATE_BUCKET'],
  requireSpiffeIdentity: true,
  allowedSpiffeTrustDomains: ['prod.cloud.example'],
  forbidStaticKeys: true,
  allowedAuthModes: ['OIDC_STS', 'SPIFFE_X509'],
  requireEnforcingEgressProxy: true,
  forbidEphemeralDebugSensitive: true,
  allowEgressWaivers: false,
  exemptableControls: [],
  requireUnexpiredWaiver: true,
  requireDualApproverWaiver: true,
  maxDlpAttestationAgeSec: 1800,
});

export const RULES_EDITION_B = Object.freeze({
  ...RULES_EDITION_A,
  editionId: 'dlp-partner-escrow-2026',
  allowEgressWaivers: true,
  exemptableControls: ['PARTNER_CONFIDENTIAL_BULK_VOLUME', 'PARTNER_ESCROW_CROSS_REGION'],
});

function assertSolverMatchesOracle(req, rules, label) {
  const sol = evaluateEgressRequest(req, rules);
  const ora = oracleEvaluateEgressRequest(req, rules);
  assert.equal(sol.verdict, ora.verdict, `${label}: verdict mismatch (${sol.verdict} vs ${ora.verdict})`);
  assert.equal(sol.reason, ora.reason, `${label}: reason mismatch`);
  assert.equal(sol.admitted, ora.admitted, `${label}: admitted mismatch`);
  assert.equal(sol.blockingCount, ora.blockingCount, `${label}: blockingCount mismatch`);
  assert.deepEqual(sol.counts, ora.counts, `${label}: counts mismatch`);
  assert.deepEqual(sol.appliedWaiverIds, ora.appliedWaiverIds, `${label}: appliedWaiverIds mismatch`);
  return sol;
}

test('All 6 canonical Cloud Egress & DLP requests match expected Edition A/B verdicts and agree 100% with independent oracle', async () => {
  const cases = [
    { file: 'flagship-partner-export.json', a: 'BLOCK_SINK_POLICY', b: 'ALLOW_WITH_WAIVER' },
    { file: 'clean-internal-export.json', a: 'ALLOW_EGRESS', b: 'ALLOW_EGRESS' },
    { file: 'stale-dlp-attestation-abstain.json', a: 'ABSTAIN', b: 'ABSTAIN' },
    { file: 'secret-leak-blocked.json', a: 'BLOCK_SECRET_LEAK', b: 'BLOCK_SECRET_LEAK' },
    { file: 'covert-dns-embargo-blocked.json', a: 'BLOCK_COVERT_EXFIL', b: 'BLOCK_COVERT_EXFIL' },
    { file: 'proxy-bypass-debug-blocked.json', a: 'BLOCK_IDENTITY_PROXY', b: 'BLOCK_IDENTITY_PROXY' },
  ];
  for (const tc of cases) {
    const req = JSON.parse(await readFile(path.join(REQUESTS_DIR, tc.file), 'utf8'));
    const solA = assertSolverMatchesOracle(req, RULES_EDITION_A, `${tc.file}[A]`);
    const solB = assertSolverMatchesOracle(req, RULES_EDITION_B, `${tc.file}[B]`);
    assert.equal(solA.verdict, tc.a, `${tc.file}: Edition A verdict mismatch`);
    assert.equal(solB.verdict, tc.b, `${tc.file}: Edition B verdict mismatch`);
  }
});

test('Exhaustive Suite A (23,040 states / 46,080 dual-edition checks): classification, secrets/CMEK, volume & dual-approver waiver algebra match oracle with 0 mismatches', () => {
  let states = 0;
  let divergent = 0;
  const volMap = {
    small: { rows: 1000, mb: 5 },
    'over-rows': { rows: 25000, mb: 10 },
    'over-mb': { rows: 2000, mb: 80 },
    'over-waiver-cap': { rows: 75000, mb: 250 },
  };
  for (const classification of ['PUBLIC', 'CONFIDENTIAL', 'RESTRICTED'])
    for (const secretFindingsCount of [0, 1])
      for (const unmaskedRestrictedFields of [0, 1])
        for (const dlpScanCompleted of [true, false])
          for (const cmekEncrypted of [true, false])
            for (const volKey of ['small', 'over-rows', 'over-mb', 'over-waiver-cap'])
              for (const residencyCase of ['match-eu', 'cross-eu-to-us', 'none'])
                for (const sinkClass of ['MANAGED_ESCROW_PARTNER', 'INTERNAL_LAKEHOUSE'])
                  for (const authMode of ['SPIFFE_X509', 'STATIC_API_KEY'])
                    for (const waiverMode of ['none', 'valid-dual', 'single-approver', 'dup-approver', 'expired', 'unsigned', 'wrong-domain', 'wrong-sink', 'wrong-account', 'volume-only']) {
                      const domain = sinkClass === 'MANAGED_ESCROW_PARTNER' ? 'partner-escrow.b2b.example' : 'lakehouse-eu.internal.example';
                      const region = residencyCase === 'cross-eu-to-us' ? 'US_EAST' : 'EU_DE';
                      const residencyConstraint = residencyCase === 'none' ? 'NONE' : 'EU_ONLY';
                      const waivers = waiverMode === 'none' ? [] : [{
                        id: 'W-A1',
                        sourceAccount: waiverMode === 'wrong-account' ? 'acct-other' : 'acct-prod',
                        workloadId: 'job-a',
                        destDomain: waiverMode === 'wrong-domain' ? 'analytics-vault.internal.example' : domain,
                        sinkClass: waiverMode === 'wrong-sink' ? 'VPC_PRIVATE_BUCKET' : sinkClass,
                        controls: waiverMode === 'volume-only' ? ['PARTNER_CONFIDENTIAL_BULK_VOLUME'] : ['PARTNER_CONFIDENTIAL_BULK_VOLUME', 'PARTNER_ESCROW_CROSS_REGION'],
                        maxWaivedRows: 50000,
                        maxWaivedMb: 200,
                        signed: waiverMode !== 'unsigned',
                        approvers: waiverMode === 'single-approver' ? ['dpo'] : waiverMode === 'dup-approver' ? ['DPO', 'dpo'] : ['dpo', 'sec-arb'],
                        expiresAtEpoch: waiverMode === 'expired' ? EPOCH - 1 : EPOCH + 600,
                      }];
                      const req = {
                        requestId: `a-${states}`, sourceAccount: 'acct-prod', workloadId: 'job-a', requestEpoch: EPOCH,
                        dlpAttestation: { verified: true, issuedAtEpoch: EPOCH - 60, datasetDigest: D1 },
                        dataset: { datasetId: 'ds-a', datasetDigest: D1, classification, residencyConstraint, rowCount: volMap[volKey].rows, payloadMb: volMap[volKey].mb, dlpScanCompleted, secretFindingsCount, unmaskedRestrictedFields, cmekEncrypted },
                        destination: { domain, region, sinkClass, protocol: 'S3_PRIVATELINK', tlsMode: 'TLS_1_3', publicInternet: false, dnsTunnelDetected: false },
                        caller: { spiffeId: 'spiffe://prod.cloud.example/ns/a/sa/job', authMode, proxyMode: 'ENFORCING', workloadClass: 'PRODUCTION_JOB' },
                        waivers,
                      };
                      const sA = assertSolverMatchesOracle(req, RULES_EDITION_A, `A[${states}].edA`);
                      const sB = assertSolverMatchesOracle(req, RULES_EDITION_B, `A[${states}].edB`);
                      if (sA.verdict !== sB.verdict) divergent++;
                      states++;
                    }
  assert.equal(states, 23_040);
  assert.ok(divergent > 0);
});

test('Exhaustive Suite B (34,560 states / 69,120 dual-edition checks): covert transport, domain/SPIFFE spoofing, embargo & shadow SaaS match oracle with 0 mismatches', () => {
  let states = 0;
  let divergent = 0;
  const domainMap = {
    'approved-escrow': 'partner-escrow.b2b.example',
    'approved-internal': 'lakehouse-eu.internal.example',
    'evil-suffix-spoof': 'partner-escrow.b2b.example.evil.com',
    'evil-prefix-spoof': 'evil-partner-escrow.b2b.example',
  };
  const spiffeMap = {
    'valid-prod': 'spiffe://prod.cloud.example/ns/data/sa/exp',
    'spoofed-trust-domain': 'spiffe://prod.cloud.example.evil.com/ns/data/sa/exp',
    missing: '',
  };
  for (const transportMode of ['private-tls13', 'public-internet', 'dns-tunnel', 'tls12-legacy', 'plaintext'])
    for (const domKey of ['approved-escrow', 'approved-internal', 'evil-suffix-spoof', 'evil-prefix-spoof'])
      for (const destRegion of ['EU_DE', 'US_EAST', 'KP'])
        for (const sinkClass of ['MANAGED_ESCROW_PARTNER', 'VPC_PRIVATE_BUCKET', 'PERSONAL_CLOUD', 'PUBLIC_AI_ENDPOINT'])
          for (const spiffeKey of ['valid-prod', 'spoofed-trust-domain', 'missing'])
            for (const proxyMode of ['ENFORCING', 'SHADOW_ONLY', 'BYPASS'])
              for (const workloadClass of ['PRODUCTION_JOB', 'EPHEMERAL_DEBUG'])
                for (const classification of ['CONFIDENTIAL', 'INTERNAL'])
                  for (const rowCount of [5000, 42000])
                    for (const waiverPresent of [false, true]) {
                      const domain = domainMap[domKey];
                      const req = {
                        requestId: `b-${states}`, sourceAccount: 'acct-b', workloadId: 'job-b', requestEpoch: EPOCH,
                        dlpAttestation: { verified: true, issuedAtEpoch: EPOCH - 10, datasetDigest: D1 },
                        dataset: { datasetId: 'ds-b', datasetDigest: D1, classification, residencyConstraint: 'EU_ONLY', rowCount, payloadMb: 20, dlpScanCompleted: true, secretFindingsCount: 0, unmaskedRestrictedFields: 0, cmekEncrypted: true },
                        destination: {
                          domain, region: destRegion, sinkClass,
                          protocol: transportMode === 'dns-tunnel' ? 'DNS_TXT' : 'S3_PRIVATELINK',
                          tlsMode: transportMode === 'tls12-legacy' ? 'TLS_1_2_LEGACY' : transportMode === 'plaintext' ? 'PLAINTEXT' : 'TLS_1_3',
                          publicInternet: transportMode === 'public-internet',
                          dnsTunnelDetected: transportMode === 'dns-tunnel',
                        },
                        caller: { spiffeId: spiffeMap[spiffeKey], authMode: 'SPIFFE_X509', proxyMode, workloadClass },
                        waivers: waiverPresent ? [{
                          id: 'W-B1', sourceAccount: 'acct-b', workloadId: 'job-b', destDomain: domain, sinkClass,
                          controls: ['PARTNER_CONFIDENTIAL_BULK_VOLUME', 'PARTNER_ESCROW_CROSS_REGION'],
                          maxWaivedRows: 50000, maxWaivedMb: 200, signed: true, approvers: ['dpo', 'sec-arb'], expiresAtEpoch: EPOCH,
                        }] : [],
                      };
                      const sA = assertSolverMatchesOracle(req, RULES_EDITION_A, `B[${states}].edA`);
                      const sB = assertSolverMatchesOracle(req, RULES_EDITION_B, `B[${states}].edB`);
                      if (sA.verdict !== sB.verdict) divergent++;
                      states++;
                    }
  assert.equal(states, 34_560);
  assert.ok(divergent > 0);
});

test('Exhaustive Suite C (2,304 states / 4,608 dual-edition checks): DLP attestation freshness/digest, waiver expiry t-1/t/t+1 & 8-tier precedence match oracle with 0 mismatches', () => {
  let states = 0;
  for (const covert of [false, true])
    for (const secretLeak of [false, true])
      for (const sinkBreach of [false, true])
        for (const bulkVolume of [false, true])
          for (const badProxy of [false, true])
            for (const expDelta of [-1, 0, 1])
              for (const attCase of ['fresh-0', 'boundary-1800', 'stale-1801', 'future-skew', 'unverified', 'bad-digest'])
                for (const sinkClass of ['MANAGED_ESCROW_PARTNER', 'INTERNAL_LAKEHOUSE'])
                  for (const classification of ['CONFIDENTIAL', 'RESTRICTED']) {
                    const issuedAtEpoch = attCase === 'fresh-0' ? EPOCH : attCase === 'boundary-1800' ? EPOCH - 1800 : attCase === 'stale-1801' ? EPOCH - 1801 : attCase === 'future-skew' ? EPOCH + 1 : EPOCH - 60;
                    const req = {
                      requestId: `c-${states}`, sourceAccount: 'acct-c', workloadId: 'job-c', requestEpoch: EPOCH,
                      dlpAttestation: { verified: attCase !== 'unverified', issuedAtEpoch, datasetDigest: attCase === 'bad-digest' ? D2 : D1 },
                      dataset: { datasetId: 'ds-c', datasetDigest: D1, classification, residencyConstraint: 'EU_ONLY', rowCount: bulkVolume ? 42000 : 5000, payloadMb: 20, dlpScanCompleted: true, secretFindingsCount: secretLeak ? 1 : 0, unmaskedRestrictedFields: 0, cmekEncrypted: true },
                      destination: { domain: 'partner-escrow.b2b.example', region: sinkBreach ? 'US_EAST' : 'EU_DE', sinkClass, protocol: 'S3_PRIVATELINK', tlsMode: 'TLS_1_3', publicInternet: covert, dnsTunnelDetected: false },
                      caller: { spiffeId: 'spiffe://prod.cloud.example/ns/c/sa/job', authMode: 'SPIFFE_X509', proxyMode: badProxy ? 'BYPASS' : 'ENFORCING', workloadClass: 'PRODUCTION_JOB' },
                      waivers: [{ id: 'W-C1', sourceAccount: 'acct-c', workloadId: 'job-c', destDomain: 'partner-escrow.b2b.example', sinkClass, controls: ['PARTNER_CONFIDENTIAL_BULK_VOLUME', 'PARTNER_ESCROW_CROSS_REGION'], maxWaivedRows: 50000, maxWaivedMb: 200, signed: true, approvers: ['dpo', 'sec-arb'], expiresAtEpoch: EPOCH + expDelta }],
                    };
                    assertSolverMatchesOracle(req, RULES_EDITION_A, `C[${states}].edA`);
                    assertSolverMatchesOracle(req, RULES_EDITION_B, `C[${states}].edB`);
                    states++;
                  }
  assert.equal(states, 2_304);
});

test('Adversarial receipt guards fail closed on partial retrieval, pin swap, cross-question replay, truncated span, and malformed directives', async () => {
  const [packA, packB, pins, recA, recB, recPartial, recNetOnly] = await Promise.all([
    readFile(path.join(PROOF_DIR, 'edition-a.v5')),
    readFile(path.join(PROOF_DIR, 'edition-b.v5')),
    readFile(path.join(PROOF_DIR, 'pins.json'), 'utf8').then(JSON.parse),
    readFile(path.join(PROOF_DIR, 'edition-a.receipt.json'), 'utf8').then(JSON.parse),
    readFile(path.join(PROOF_DIR, 'edition-b.receipt.json'), 'utf8').then(JSON.parse),
    readFile(path.join(PROOF_DIR, 'edition-b-partial.receipt.json'), 'utf8').then(JSON.parse),
    readFile(path.join(PROOF_DIR, 'edition-a-network-only.receipt.json'), 'utf8').then(JSON.parse),
  ]);

  const okA = extractRulesFromReceipt({ bundle: recA, packBytes: packA, expectedPin: pins.editions['edition-a'], expectedQuery: CANONICAL_QUERY });
  const okB = extractRulesFromReceipt({ bundle: recB, packBytes: packB, expectedPin: pins.editions['edition-b'], expectedQuery: CANONICAL_QUERY });
  assert.equal(okA.ok, true);
  assert.equal(okB.ok, true);
  assert.equal(okA.rules.allowEgressWaivers, false);
  assert.equal(okB.rules.allowEgressWaivers, true);

  const partial = extractRulesFromReceipt({ bundle: recPartial, packBytes: packB, expectedPin: pins.editions['edition-b'], expectedQuery: CANONICAL_QUERY });
  assert.equal(partial.ok, false);
  assert.equal(partial.reason, 'MISSING_REQUIRED_RULE');

  const swap = extractRulesFromReceipt({ bundle: recA, packBytes: packA, expectedPin: pins.editions['edition-b'], expectedQuery: CANONICAL_QUERY });
  assert.equal(swap.ok, false);
  assert.equal(swap.reason, 'PIN_EDITION_MISMATCH');

  const crossQ = extractRulesFromReceipt({ bundle: recNetOnly, packBytes: packA, expectedPin: pins.editions['edition-a'], expectedQuery: CANONICAL_QUERY });
  assert.equal(crossQ.ok, false);
  assert.equal(crossQ.reason, 'QUERY_MISMATCH');

  const netOnlyAsOwn = extractRulesFromReceipt({ bundle: recNetOnly, packBytes: packA, expectedPin: pins.editions['edition-a'], expectedQuery: CROSS_QUESTION_QUERY });
  assert.equal(netOnlyAsOwn.ok, false);
  assert.equal(netOnlyAsOwn.reason, 'MISSING_REQUIRED_RULE');

  const trunc = structuredClone(recA);
  trunc.receipt.returned[0].end -= 1;
  const truncRes = extractRulesFromReceipt({ bundle: trunc, packBytes: packA, expectedPin: pins.editions['edition-a'], expectedQuery: CANONICAL_QUERY });
  assert.equal(truncRes.ok, false);
  assert.equal(truncRes.reason, 'TRUNCATED_OBJECT_SPAN');

  assert.throws(() => parseRuleChunk('RULE_ID: a\nRULE_ID: b\nEDITION_ID: x\n'), /Duplicate directive/);
  assert.throws(() => parseRuleChunk('RULE_ID: \nEDITION_ID: x\n'), /Empty value/);
});
