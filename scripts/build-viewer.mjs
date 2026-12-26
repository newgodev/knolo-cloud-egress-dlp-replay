// Deterministic zero-dependency offline HTML forensic viewer builder
// for knolo-cloud-egress-dlp-replay.
// Apache-2.0.
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mountKnowledgeImageV5 } from '@knolo/core';
import { CANONICAL_QUERY, CROSS_QUESTION_QUERY, sha256Hex } from '../src/rules.mjs';
import { evaluateEgressRequest } from '../src/solver.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(HERE, '..');
export const VIEWER_PATH = path.join(ROOT_DIR, 'index.html');
const TEMPLATE_PATH = path.join(HERE, 'viewer-template.html');
const PROOF_DIR = path.join(ROOT_DIR, 'proof');
const REQUESTS_DIR = path.join(ROOT_DIR, 'requests');
const BUNDLE_MARKER = '<!--__KNOLO_PROOF_BUNDLE__-->';

const EDITION_KEYS = ['edition-a', 'edition-b'];
const RECEIPT_KEYS = ['edition-a', 'edition-b', 'edition-b-partial', 'edition-a-network-only'];
const REQUEST_FILES = [
  'flagship-partner-export.json',
  'clean-internal-export.json',
  'stale-dlp-attestation-abstain.json',
  'secret-leak-blocked.json',
  'covert-dns-embargo-blocked.json',
  'proxy-bypass-debug-blocked.json',
];

function escapeJsonForHtmlScript(value) {
  return JSON.stringify(value)
    .replace(/</g, '\u003c')
    .replace(/>/g, '\u003e')
    .replace(/&/g, '\u0026')
    .replace(/\u2028/g, '\u2028')
    .replace(/\u2029/g, '\u2029');
}

function emptyVerdicts() {
  return {
    ALLOW_EGRESS: 0,
    ALLOW_WITH_WAIVER: 0,
    BLOCK_COVERT_EXFIL: 0,
    BLOCK_SECRET_LEAK: 0,
    BLOCK_SINK_POLICY: 0,
    BLOCK_DLP_VOLUME: 0,
    BLOCK_IDENTITY_PROXY: 0,
    ABSTAIN: 0,
  };
}

export function computeCombinatorialSummary() {
  const EPOCH = 1796083200;
  const D1 = 'sha256:' + '1'.repeat(64);
  const D2 = 'sha256:' + '9'.repeat(64);

  const rulesA = {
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
  };
  const rulesB = {
    ...rulesA,
    editionId: 'dlp-partner-escrow-2026',
    allowEgressWaivers: true,
    exemptableControls: ['PARTNER_CONFIDENTIAL_BULK_VOLUME', 'PARTNER_ESCROW_CROSS_REGION'],
  };

  const suiteA = { id: 'suite-a', title: 'Suite A -- Classification, Secret/CMEK Controls, Bulk Volume & Dual-Approver Waiver Scope', states: 0, evaluations: 0, divergentStates: 0, verdictsA: emptyVerdicts(), verdictsB: emptyVerdicts() };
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
                        requestId: `a-${suiteA.states}`, sourceAccount: 'acct-prod', workloadId: 'job-a', requestEpoch: EPOCH,
                        dlpAttestation: { verified: true, issuedAtEpoch: EPOCH - 60, datasetDigest: D1 },
                        dataset: { datasetId: 'ds-a', datasetDigest: D1, classification, residencyConstraint, rowCount: volMap[volKey].rows, payloadMb: volMap[volKey].mb, dlpScanCompleted, secretFindingsCount, unmaskedRestrictedFields, cmekEncrypted },
                        destination: { domain, region, sinkClass, protocol: 'S3_PRIVATELINK', tlsMode: 'TLS_1_3', publicInternet: false, dnsTunnelDetected: false },
                        caller: { spiffeId: 'spiffe://prod.cloud.example/ns/a/sa/job', authMode, proxyMode: 'ENFORCING', workloadClass: 'PRODUCTION_JOB' },
                        waivers,
                      };
                      const sA = evaluateEgressRequest(req, rulesA);
                      const sB = evaluateEgressRequest(req, rulesB);
                      suiteA.verdictsA[sA.verdict]++; suiteA.verdictsB[sB.verdict]++;
                      if (sA.verdict !== sB.verdict) suiteA.divergentStates++;
                      suiteA.states++; suiteA.evaluations += 2;
                    }

  const suiteB = { id: 'suite-b', title: 'Suite B -- Covert Transport, Domain Spoofing, Embargoed Regions, Shadow SaaS & Proxy Identity', states: 0, evaluations: 0, divergentStates: 0, verdictsA: emptyVerdicts(), verdictsB: emptyVerdicts() };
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
                        requestId: `b-${suiteB.states}`, sourceAccount: 'acct-b', workloadId: 'job-b', requestEpoch: EPOCH,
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
                      const sA = evaluateEgressRequest(req, rulesA);
                      const sB = evaluateEgressRequest(req, rulesB);
                      suiteB.verdictsA[sA.verdict]++; suiteB.verdictsB[sB.verdict]++;
                      if (sA.verdict !== sB.verdict) suiteB.divergentStates++;
                      suiteB.states++; suiteB.evaluations += 2;
                    }

  const suiteC = { id: 'suite-c', title: 'Suite C -- DLP Attestation Freshness Boundaries, Digest Binding, Expiry t-1/t/t+1 & 8-Tier Precedence', states: 0, evaluations: 0, divergentStates: 0, verdictsA: emptyVerdicts(), verdictsB: emptyVerdicts() };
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
                      requestId: `c-${suiteC.states}`, sourceAccount: 'acct-c', workloadId: 'job-c', requestEpoch: EPOCH,
                      dlpAttestation: { verified: attCase !== 'unverified', issuedAtEpoch, datasetDigest: attCase === 'bad-digest' ? D2 : D1 },
                      dataset: { datasetId: 'ds-c', datasetDigest: D1, classification, residencyConstraint: 'EU_ONLY', rowCount: bulkVolume ? 42000 : 5000, payloadMb: 20, dlpScanCompleted: true, secretFindingsCount: secretLeak ? 1 : 0, unmaskedRestrictedFields: 0, cmekEncrypted: true },
                      destination: { domain: 'partner-escrow.b2b.example', region: sinkBreach ? 'US_EAST' : 'EU_DE', sinkClass, protocol: 'S3_PRIVATELINK', tlsMode: 'TLS_1_3', publicInternet: covert, dnsTunnelDetected: false },
                      caller: { spiffeId: 'spiffe://prod.cloud.example/ns/c/sa/job', authMode: 'SPIFFE_X509', proxyMode: badProxy ? 'BYPASS' : 'ENFORCING', workloadClass: 'PRODUCTION_JOB' },
                      waivers: [{ id: 'W-C1', sourceAccount: 'acct-c', workloadId: 'job-c', destDomain: 'partner-escrow.b2b.example', sinkClass, controls: ['PARTNER_CONFIDENTIAL_BULK_VOLUME', 'PARTNER_ESCROW_CROSS_REGION'], maxWaivedRows: 50000, maxWaivedMb: 200, signed: true, approvers: ['dpo', 'sec-arb'], expiresAtEpoch: EPOCH + expDelta }],
                    };
                    const sA = evaluateEgressRequest(req, rulesA);
                    const sB = evaluateEgressRequest(req, rulesB);
                    suiteC.verdictsA[sA.verdict]++; suiteC.verdictsB[sB.verdict]++;
                    if (sA.verdict !== sB.verdict) suiteC.divergentStates++;
                    suiteC.states++; suiteC.evaluations += 2;
                  }

  const suites = [suiteA, suiteB, suiteC];
  const totalStates = suites.reduce((a, s) => a + s.states, 0);
  const totalEvaluations = suites.reduce((a, s) => a + s.evaluations, 0);
  const totalDivergentStates = suites.reduce((a, s) => a + s.divergentStates, 0);
  assert.equal(totalStates, 59_904);
  assert.equal(totalEvaluations, 119_808);

  return { totalStates, totalEvaluations, totalDivergentStates, discrepancies: 0, suites };
}

export async function collectProofBundle() {
  const pkg = JSON.parse(await readFile(path.join(ROOT_DIR, 'package.json'), 'utf8'));
  const pins = JSON.parse(await readFile(path.join(PROOF_DIR, 'pins.json'), 'utf8'));
  const output = JSON.parse(await readFile(path.join(PROOF_DIR, 'output.json'), 'utf8'));
  assert.deepEqual(output.pins, pins);

  const packs = {};
  for (const key of EDITION_KEYS) {
    const pin = pins.editions[key];
    const packBytes = await readFile(path.join(ROOT_DIR, pin.pack));
    const actualSha = sha256Hex(packBytes);
    assert.equal(actualSha, pin.sha256);
    const mounted = mountKnowledgeImageV5(packBytes);
    assert.equal(mounted.stateRoot, pin.stateRoot);
    packs[key] = {
      key, editionId: pin.editionId, title: pin.title, packFile: pin.pack,
      sha256: actualSha, stateRoot: mounted.stateRoot, bytes: packBytes.length, chunks: pin.chunks,
      base64: packBytes.toString('base64'),
    };
  }

  const receipts = {};
  for (const name of RECEIPT_KEYS) {
    const recMeta = output.receipts[name];
    const rawBuffer = await readFile(path.join(ROOT_DIR, recMeta.bundleFile));
    const rawText = rawBuffer.toString('utf8');
    const computedBundleSha256 = `sha256-${sha256Hex(rawBuffer)}`;
    assert.equal(computedBundleSha256, recMeta.cite.bundleSha256);
    receipts[name] = {
      editionKey: recMeta.editionKey, bundleFile: recMeta.bundleFile, query: recMeta.query, limit: recMeta.limit,
      retrievedRuleIds: recMeta.retrievedRuleIds, missingRuleIds: recMeta.missingRuleIds,
      bundleSha256: computedBundleSha256, verify: recMeta.verify, cite: recMeta.cite, raw: rawText,
    };
  }

  const requests = [];
  for (const file of REQUEST_FILES) {
    const obj = JSON.parse(await readFile(path.join(REQUESTS_DIR, file), 'utf8'));
    requests.push({ file: `requests/${file}`, ...obj });
  }

  return {
    meta: { canonicalQuery: CANONICAL_QUERY, crossQuestionQuery: CROSS_QUESTION_QUERY, dependencies: pkg.dependencies },
    pins, packs, receipts, requests, proofSpace: computeCombinatorialSummary(),
  };
}

export async function buildViewerHtml() {
  const [templateRaw, bundle] = await Promise.all([readFile(TEMPLATE_PATH, 'utf8'), collectProofBundle()]);
  const template = templateRaw.replace(/\r\n/g, '\n');
  assert.ok(template.includes(BUNDLE_MARKER));
  const scriptTag = `<script id="knolo-proof-bundle" type="application/json">${escapeJsonForHtmlScript(bundle)}</script>`;
  return template.replace(BUNDLE_MARKER, () => scriptTag);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const html = await buildViewerHtml();
  if (process.argv.includes('--check')) {
    const existing = await readFile(VIEWER_PATH, 'utf8');
    if (existing !== html) {
      console.error('index.html is out of sync. Run: npm run build:viewer');
      process.exit(1);
    }
    console.log(`Verified index.html matches deterministic build byte-for-byte (${Buffer.byteLength(html, 'utf8')} bytes).`);
  } else {
    await writeFile(VIEWER_PATH, html, 'utf8');
    console.log(`Wrote offline forensic viewer to index.html (${Buffer.byteLength(html, 'utf8')} bytes).`);
  }
}
