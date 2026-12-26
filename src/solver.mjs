// Deterministic Cloud Data Egress & DLP Exfiltration policy solver.
// Enforces network perimeter & covert-channel blocks, raw-secret & CMEK controls,
// sovereign data residency, bulk DLP thresholds, SPIFFE workload identity,
// enforcing egress proxy checks, DLP attestation freshness abstention,
// dual-approved scoped waivers, and strict 8-tier verdict precedence.
// Apache-2.0.

const SHA256_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const SPIFFE_RE = /^spiffe:\/\/([a-z0-9.-]+)\/([^\s]+)$/;
const VALID_CLASSIFICATIONS = new Set(['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED']);

export function normalizeDomain(raw) {
  if (typeof raw !== 'string') return '';
  return raw.trim().toLowerCase().replace(/\.+$/, '');
}

export function isValidSpiffeIdentity(spiffeId, allowedTrustDomains) {
  if (typeof spiffeId !== 'string') return false;
  const trimmed = spiffeId.trim();
  const match = SPIFFE_RE.exec(trimmed);
  if (!match) return false;
  const trustDomain = match[1].toLowerCase();
  const workloadPath = match[2];
  if (workloadPath.includes('..') || workloadPath.startsWith('/')) return false;
  for (const allowed of allowedTrustDomains) {
    if (trustDomain === String(allowed).trim().toLowerCase()) return true;
  }
  return false;
}

function distinctApproverCount(approvers) {
  if (!Array.isArray(approvers)) return 0;
  const set = new Set();
  for (const a of approvers) {
    if (typeof a === 'string' && a.trim().length > 0) {
      set.add(a.trim().toLowerCase());
    }
  }
  return set.size;
}

function assertBool(v, name) {
  if (typeof v !== 'boolean') throw new Error(`${name} must be boolean`);
}

function assertNonEmptyStr(v, name) {
  if (typeof v !== 'string' || v.trim().length === 0) throw new Error(`${name} must be non-empty string`);
}

function assertSafeNonNegInt(v, name) {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) {
    throw new Error(`${name} must be non-negative safe integer, got ${String(v)}`);
  }
}

export function validateRules(rules) {
  if (!rules || typeof rules !== 'object' || Array.isArray(rules)) throw new Error('Policy rules object required');
  for (const k of [
    'forbidPublicInternet', 'forbidDnsTunnelEgress', 'requireTls13OrMtls', 'requireSovereignResidencyMatch',
    'forbidRawSecrets', 'forbidUnmaskedRestricted', 'requireDlpScanForSensitive', 'requireCmekForSensitive',
    'forbidShadowSaasSinks', 'requireSpiffeIdentity', 'forbidStaticKeys', 'requireEnforcingEgressProxy',
    'forbidEphemeralDebugSensitive', 'allowEgressWaivers', 'requireUnexpiredWaiver', 'requireDualApproverWaiver',
  ]) {
    assertBool(rules[k], `rules.${k}`);
  }
  for (const k of [
    'allowedProtocols', 'allowedDestDomains', 'forbidEmbargoedRegions', 'euResidencyRegions',
    'shadowSaasSinks', 'allowedSinkClasses', 'allowedSpiffeTrustDomains', 'allowedAuthModes', 'exemptableControls',
  ]) {
    if (!Array.isArray(rules[k])) throw new Error(`rules.${k} must be array`);
  }
  assertSafeNonNegInt(rules.maxUnwaivedConfidentialRows, 'rules.maxUnwaivedConfidentialRows');
  assertSafeNonNegInt(rules.maxUnwaivedConfidentialMb, 'rules.maxUnwaivedConfidentialMb');
  assertSafeNonNegInt(rules.maxDlpAttestationAgeSec, 'rules.maxDlpAttestationAgeSec');
}

export function validateEgressRequest(req) {
  if (!req || typeof req !== 'object' || Array.isArray(req)) throw new Error('Egress request object required');
  assertNonEmptyStr(req.requestId, 'req.requestId');
  assertNonEmptyStr(req.sourceAccount, 'req.sourceAccount');
  assertNonEmptyStr(req.workloadId, 'req.workloadId');
  assertSafeNonNegInt(req.requestEpoch, 'req.requestEpoch');

  if (!req.dataset || typeof req.dataset !== 'object' || Array.isArray(req.dataset)) throw new Error('req.dataset required');
  assertNonEmptyStr(req.dataset.datasetId, 'req.dataset.datasetId');
  assertNonEmptyStr(req.dataset.datasetDigest, 'req.dataset.datasetDigest');
  if (!VALID_CLASSIFICATIONS.has(req.dataset.classification)) {
    throw new Error(`Invalid dataset classification "${String(req.dataset.classification)}"`);
  }
  assertSafeNonNegInt(req.dataset.rowCount, 'req.dataset.rowCount');
  assertSafeNonNegInt(req.dataset.payloadMb, 'req.dataset.payloadMb');
  assertBool(req.dataset.dlpScanCompleted, 'req.dataset.dlpScanCompleted');
  assertSafeNonNegInt(req.dataset.secretFindingsCount, 'req.dataset.secretFindingsCount');
  assertSafeNonNegInt(req.dataset.unmaskedRestrictedFields, 'req.dataset.unmaskedRestrictedFields');
  assertBool(req.dataset.cmekEncrypted, 'req.dataset.cmekEncrypted');

  if (!req.destination || typeof req.destination !== 'object' || Array.isArray(req.destination)) throw new Error('req.destination required');
  assertNonEmptyStr(req.destination.domain, 'req.destination.domain');
  assertNonEmptyStr(req.destination.region, 'req.destination.region');
  assertNonEmptyStr(req.destination.sinkClass, 'req.destination.sinkClass');
  assertNonEmptyStr(req.destination.protocol, 'req.destination.protocol');
  assertNonEmptyStr(req.destination.tlsMode, 'req.destination.tlsMode');
  assertBool(req.destination.publicInternet, 'req.destination.publicInternet');
  assertBool(req.destination.dnsTunnelDetected, 'req.destination.dnsTunnelDetected');

  if (!req.caller || typeof req.caller !== 'object' || Array.isArray(req.caller)) throw new Error('req.caller required');
  assertNonEmptyStr(req.caller.authMode, 'req.caller.authMode');
  assertNonEmptyStr(req.caller.proxyMode, 'req.caller.proxyMode');
  assertNonEmptyStr(req.caller.workloadClass, 'req.caller.workloadClass');

  if (!Array.isArray(req.waivers)) throw new Error('req.waivers must be array');
  const seenWaivers = Object.create(null);
  for (let i = 0; i < req.waivers.length; i++) {
    const w = req.waivers[i];
    if (!w || typeof w !== 'object' || Array.isArray(w)) throw new Error(`waivers[${i}] must be object`);
    assertNonEmptyStr(w.id, `waivers[${i}].id`);
    if (Object.prototype.hasOwnProperty.call(seenWaivers, w.id)) throw new Error(`Duplicate waiver id "${w.id}"`);
    seenWaivers[w.id] = true;
    assertNonEmptyStr(w.sourceAccount, `waivers[${i}].sourceAccount`);
    assertNonEmptyStr(w.workloadId, `waivers[${i}].workloadId`);
    assertNonEmptyStr(w.destDomain, `waivers[${i}].destDomain`);
    assertNonEmptyStr(w.sinkClass, `waivers[${i}].sinkClass`);
    assertBool(w.signed, `waivers[${i}].signed`);
    assertSafeNonNegInt(w.expiresAtEpoch, `waivers[${i}].expiresAtEpoch`);
    assertSafeNonNegInt(w.maxWaivedRows, `waivers[${i}].maxWaivedRows`);
    assertSafeNonNegInt(w.maxWaivedMb, `waivers[${i}].maxWaivedMb`);
    if (!Array.isArray(w.controls)) throw new Error(`waivers[${i}].controls must be array`);
    if (!Array.isArray(w.approvers)) throw new Error(`waivers[${i}].approvers must be array`);
  }
}

export function evaluateEgressRequest(req, rules) {
  validateRules(rules);
  validateEgressRequest(req);

  const ds = req.dataset;
  const dest = req.destination;
  const caller = req.caller;

  const att = req.dlpAttestation;
  const attOk =
    att &&
    typeof att === 'object' &&
    !Array.isArray(att) &&
    att.verified === true &&
    typeof att.issuedAtEpoch === 'number' &&
    Number.isSafeInteger(att.issuedAtEpoch) &&
    att.issuedAtEpoch >= 0 &&
    att.issuedAtEpoch <= req.requestEpoch &&
    req.requestEpoch - att.issuedAtEpoch <= rules.maxDlpAttestationAgeSec &&
    typeof att.datasetDigest === 'string' &&
    SHA256_DIGEST_RE.test(att.datasetDigest) &&
    att.datasetDigest === ds.datasetDigest;

  if (!attOk) {
    let detail = 'DLP classification attestation missing or unverified';
    if (att && typeof att === 'object' && att.verified === true) {
      if (typeof att.issuedAtEpoch !== 'number' || !Number.isSafeInteger(att.issuedAtEpoch) || att.issuedAtEpoch < 0) {
        detail = 'DLP classification attestation has invalid issuedAtEpoch';
      } else if (att.issuedAtEpoch > req.requestEpoch) {
        detail = `DLP classification attestation issuedAtEpoch (${att.issuedAtEpoch}) is in the future vs requestEpoch (${req.requestEpoch})`;
      } else if (req.requestEpoch - att.issuedAtEpoch > rules.maxDlpAttestationAgeSec) {
        detail = `DLP classification attestation stale (${req.requestEpoch - att.issuedAtEpoch}s > max ${rules.maxDlpAttestationAgeSec}s)`;
      } else {
        detail = 'DLP classification attestation datasetDigest missing or disagrees with export datasetDigest';
      }
    }
    return {
      requestId: req.requestId,
      editionId: rules.editionId ?? 'custom',
      verdict: 'ABSTAIN',
      reason: 'STALE_OR_UNVERIFIED_DLP_ATTESTATION',
      detail,
      admitted: false,
      blockingCount: 0,
      appliedWaiverIds: [],
      counts: { covertExfil: 0, secretLeak: 0, sinkPolicy: 0, dlpVolume: 0, identityProxy: 0, exempted: 0 },
      findings: { covertExfil: [], secretLeak: [], sinkPolicy: [], dlpVolume: [], identityProxy: [], exempted: [] },
    };
  }

  const allowedProtocols = new Set(rules.allowedProtocols);
  const allowedDomains = new Set(rules.allowedDestDomains.map(normalizeDomain));
  const embargoedRegions = new Set(rules.forbidEmbargoedRegions);
  const euRegions = new Set(rules.euResidencyRegions);
  const shadowSaas = new Set(rules.shadowSaasSinks);
  const allowedSinks = new Set(rules.allowedSinkClasses);
  const allowedAuth = new Set(rules.allowedAuthModes);
  const exemptableSet = new Set(rules.exemptableControls);
  const normDestDomain = normalizeDomain(dest.domain);
  const isSensitive = ds.classification === 'CONFIDENTIAL' || ds.classification === 'RESTRICTED';

  const sortedWaivers = [...req.waivers].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const appliedWaiverSet = new Set();

  function findWaiver(control) {
    if (!rules.allowEgressWaivers || !exemptableSet.has(control)) return null;
    if (control === 'PARTNER_CONFIDENTIAL_BULK_VOLUME') {
      if (ds.classification !== 'CONFIDENTIAL' || dest.sinkClass !== 'MANAGED_ESCROW_PARTNER') return null;
    } else if (control === 'PARTNER_ESCROW_CROSS_REGION') {
      if (dest.sinkClass !== 'MANAGED_ESCROW_PARTNER' || embargoedRegions.has(dest.region) || ds.classification === 'RESTRICTED') {
        return null;
      }
    } else {
      return null;
    }

    for (const w of sortedWaivers) {
      const unexpired = !rules.requireUnexpiredWaiver || w.expiresAtEpoch >= req.requestEpoch;
      const dualOk = !rules.requireDualApproverWaiver || distinctApproverCount(w.approvers) >= 2;
      const capsOk =
        control !== 'PARTNER_CONFIDENTIAL_BULK_VOLUME' ||
        (ds.rowCount <= w.maxWaivedRows && ds.payloadMb <= w.maxWaivedMb);
      if (
        w.signed === true &&
        unexpired &&
        dualOk &&
        capsOk &&
        w.sourceAccount === req.sourceAccount &&
        w.workloadId === req.workloadId &&
        normalizeDomain(w.destDomain) === normDestDomain &&
        w.sinkClass === dest.sinkClass &&
        w.controls.includes(control)
      ) {
        return w;
      }
    }
    return null;
  }

  const covertExfil = [];
  const secretLeak = [];
  const sinkPolicy = [];
  const dlpVolume = [];
  const identityProxy = [];
  const exempted = [];

  if (rules.forbidPublicInternet && dest.publicInternet) {
    covertExfil.push({ code: 'PUBLIC_INTERNET_EGRESS', detail: 'Egress traverses public internet outside private link perimeter' });
  }
  if (rules.forbidDnsTunnelEgress && dest.dnsTunnelDetected) {
    covertExfil.push({ code: 'COVERT_DNS_TUNNEL', detail: 'Covert DNS tunnel signature detected on egress stream' });
  }
  if (!allowedProtocols.has(dest.protocol)) {
    covertExfil.push({ code: 'DISALLOWED_PROTOCOL', protocol: dest.protocol, detail: `Transport protocol "${dest.protocol}" not in allowlist` });
  }
  if (rules.requireTls13OrMtls && dest.tlsMode !== 'TLS_1_3' && dest.tlsMode !== 'MTLS_1_3') {
    covertExfil.push({ code: 'WEAK_OR_PLAINTEXT_TLS', tlsMode: dest.tlsMode, detail: `TLS mode "${dest.tlsMode}" violates TLS_1_3/MTLS_1_3 requirement` });
  }
  if (embargoedRegions.has(dest.region)) {
    covertExfil.push({ code: 'EMBARGOED_DESTINATION_REGION', region: dest.region, detail: `Destination region "${dest.region}" is embargoed` });
  }

  if (rules.forbidRawSecrets && ds.secretFindingsCount > 0) {
    secretLeak.push({ code: 'RAW_SECRET_DETECTED', count: ds.secretFindingsCount, detail: `DLP scanner detected ${ds.secretFindingsCount} raw credential/secret hit(s)` });
  }
  if (rules.forbidUnmaskedRestricted && ds.classification === 'RESTRICTED' && ds.unmaskedRestrictedFields > 0) {
    secretLeak.push({ code: 'UNMASKED_RESTRICTED_DATA', count: ds.unmaskedRestrictedFields, detail: `RESTRICTED dataset contains ${ds.unmaskedRestrictedFields} unmasked field(s)` });
  }
  if (rules.requireDlpScanForSensitive && isSensitive && !ds.dlpScanCompleted) {
    secretLeak.push({ code: 'MISSING_DLP_SCAN', detail: `${ds.classification} dataset lacks completed DLP scan` });
  }
  if (rules.requireCmekForSensitive && isSensitive && !ds.cmekEncrypted) {
    secretLeak.push({ code: 'MISSING_CMEK_ENCRYPTION', detail: `${ds.classification} dataset lacks CMEK envelope encryption` });
  }

  if (rules.forbidShadowSaasSinks && shadowSaas.has(dest.sinkClass)) {
    sinkPolicy.push({ code: 'SHADOW_SAAS_SINK', sinkClass: dest.sinkClass, detail: `Destination sink "${dest.sinkClass}" is a forbidden shadow SaaS sink` });
  } else if (!allowedSinks.has(dest.sinkClass)) {
    sinkPolicy.push({ code: 'DISALLOWED_SINK_CLASS', sinkClass: dest.sinkClass, detail: `Destination sink class "${dest.sinkClass}" is not approved` });
  }
  if (!allowedDomains.has(normDestDomain)) {
    sinkPolicy.push({ code: 'UNTRUSTED_DEST_DOMAIN', domain: dest.domain, detail: `Destination domain "${dest.domain}" is outside strict allowlist` });
  }
  if (rules.requireSovereignResidencyMatch && ds.residencyConstraint === 'EU_ONLY' && !euRegions.has(dest.region)) {
    const w = findWaiver('PARTNER_ESCROW_CROSS_REGION');
    if (w) {
      appliedWaiverSet.add(w.id);
      exempted.push({ control: 'PARTNER_ESCROW_CROSS_REGION', waiverId: w.id, detail: `EU_ONLY -> ${dest.region} cross-region escrow transfer exempted by ${w.id}` });
    } else {
      sinkPolicy.push({ code: 'CROSS_REGION_RESIDENCY_BREACH', region: dest.region, detail: `EU_ONLY dataset targeting non-EU region "${dest.region}" without valid escrow waiver` });
    }
  }

  if (isSensitive) {
    if (ds.rowCount > rules.maxUnwaivedConfidentialRows) {
      const w = findWaiver('PARTNER_CONFIDENTIAL_BULK_VOLUME');
      if (w) {
        appliedWaiverSet.add(w.id);
        exempted.push({ control: 'PARTNER_CONFIDENTIAL_BULK_VOLUME', waiverId: w.id, detail: `Bulk row count (${ds.rowCount} > ${rules.maxUnwaivedConfidentialRows}) exempted within cap (${w.maxWaivedRows}) by ${w.id}` });
      } else {
        dlpVolume.push({ code: 'BULK_ROW_EXFIL_LIMIT', rowCount: ds.rowCount, limit: rules.maxUnwaivedConfidentialRows, detail: `${ds.classification} export rowCount ${ds.rowCount} exceeds unwaived limit ${rules.maxUnwaivedConfidentialRows}` });
      }
    }
    if (ds.payloadMb > rules.maxUnwaivedConfidentialMb) {
      const w = findWaiver('PARTNER_CONFIDENTIAL_BULK_VOLUME');
      if (w) {
        appliedWaiverSet.add(w.id);
        exempted.push({ control: 'PARTNER_CONFIDENTIAL_BULK_VOLUME', waiverId: w.id, detail: `Bulk payload size (${ds.payloadMb} MB > ${rules.maxUnwaivedConfidentialMb} MB) exempted within cap (${w.maxWaivedMb} MB) by ${w.id}` });
      } else {
        dlpVolume.push({ code: 'BULK_MB_EXFIL_LIMIT', payloadMb: ds.payloadMb, limit: rules.maxUnwaivedConfidentialMb, detail: `${ds.classification} export payload ${ds.payloadMb} MB exceeds unwaived limit ${rules.maxUnwaivedConfidentialMb} MB` });
      }
    }
  }

  if (rules.requireSpiffeIdentity && !isValidSpiffeIdentity(caller.spiffeId, rules.allowedSpiffeTrustDomains)) {
    identityProxy.push({ code: 'INVALID_SPIFFE_IDENTITY', spiffeId: caller.spiffeId, detail: `Caller SPIFFE ID "${String(caller.spiffeId)}" outside trusted SPIFFE domain` });
  }
  if (rules.forbidStaticKeys && caller.authMode === 'STATIC_API_KEY') {
    identityProxy.push({ code: 'STATIC_CREDENTIAL_FORBIDDEN', detail: 'Static long-lived API keys are forbidden for cloud egress' });
  } else if (!allowedAuth.has(caller.authMode)) {
    identityProxy.push({ code: 'DISALLOWED_AUTH_MODE', authMode: caller.authMode, detail: `Caller authMode "${caller.authMode}" is not approved` });
  }
  if (rules.requireEnforcingEgressProxy && caller.proxyMode !== 'ENFORCING') {
    identityProxy.push({ code: 'EGRESS_PROXY_NOT_ENFORCING', proxyMode: caller.proxyMode, detail: `Egress proxyMode "${caller.proxyMode}" is not ENFORCING` });
  }
  if (rules.forbidEphemeralDebugSensitive && isSensitive && caller.workloadClass === 'EPHEMERAL_DEBUG') {
    identityProxy.push({ code: 'EPHEMERAL_DEBUG_SENSITIVE_EGRESS', detail: `EPHEMERAL_DEBUG workload forbidden from exporting ${ds.classification} data` });
  }

  const appliedWaiverIds = Array.from(appliedWaiverSet).sort();
  let verdict;
  if (covertExfil.length > 0) verdict = 'BLOCK_COVERT_EXFIL';
  else if (secretLeak.length > 0) verdict = 'BLOCK_SECRET_LEAK';
  else if (sinkPolicy.length > 0) verdict = 'BLOCK_SINK_POLICY';
  else if (dlpVolume.length > 0) verdict = 'BLOCK_DLP_VOLUME';
  else if (identityProxy.length > 0) verdict = 'BLOCK_IDENTITY_PROXY';
  else if (appliedWaiverIds.length > 0) verdict = 'ALLOW_WITH_WAIVER';
  else verdict = 'ALLOW_EGRESS';

  const blockingCount = covertExfil.length + secretLeak.length + sinkPolicy.length + dlpVolume.length + identityProxy.length;

  return {
    requestId: req.requestId,
    editionId: rules.editionId ?? 'custom',
    verdict,
    reason: null,
    admitted: verdict === 'ALLOW_EGRESS' || verdict === 'ALLOW_WITH_WAIVER',
    blockingCount,
    appliedWaiverIds,
    counts: {
      covertExfil: covertExfil.length,
      secretLeak: secretLeak.length,
      sinkPolicy: sinkPolicy.length,
      dlpVolume: dlpVolume.length,
      identityProxy: identityProxy.length,
      exempted: exempted.length,
    },
    findings: { covertExfil, secretLeak, sinkPolicy, dlpVolume, identityProxy, exempted },
  };
}
