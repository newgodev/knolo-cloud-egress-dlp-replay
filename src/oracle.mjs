// Completely independent brute-force formal oracle for Cloud Data Egress & DLP
// Exfiltration policy verification. Shares ZERO helper code with src/solver.mjs.
// Apache-2.0.

function canonHost(s) {
  let out = String(s).trim().toLowerCase();
  while (out.endsWith('.')) out = out.slice(0, -1);
  return out;
}

function checkSpiffe(raw, trustList) {
  if (typeof raw !== 'string') return false;
  const s = raw.trim();
  if (!s.startsWith('spiffe://')) return false;
  const rest = s.slice(9);
  const slash = rest.indexOf('/');
  if (slash <= 0 || slash === rest.length - 1) return false;
  const host = rest.slice(0, slash);
  const tail = rest.slice(slash + 1);
  if (!/^[a-z0-9.-]+$/.test(host)) return false;
  if (tail.startsWith('/') || tail.includes('..') || /\s/.test(tail)) return false;
  for (let i = 0; i < trustList.length; i++) {
    if (host === String(trustList[i]).trim().toLowerCase()) return true;
  }
  return false;
}

function countUniqueApprovers(list) {
  if (!Array.isArray(list)) return 0;
  const seen = [];
  for (let i = 0; i < list.length; i++) {
    if (typeof list[i] !== 'string') continue;
    const t = list[i].trim().toLowerCase();
    if (t.length > 0 && !seen.includes(t)) seen.push(t);
  }
  return seen.length;
}

export function oracleEvaluateEgressRequest(req, rules) {
  const att = req.dlpAttestation;
  const ds = req.dataset;
  const dest = req.destination;
  const caller = req.caller;

  if (
    !att ||
    att.verified !== true ||
    !Number.isSafeInteger(att.issuedAtEpoch) ||
    att.issuedAtEpoch < 0 ||
    att.issuedAtEpoch > req.requestEpoch ||
    req.requestEpoch - att.issuedAtEpoch > rules.maxDlpAttestationAgeSec ||
    typeof att.datasetDigest !== 'string' ||
    !/^sha256:[0-9a-f]{64}$/.test(att.datasetDigest) ||
    att.datasetDigest !== ds.datasetDigest
  ) {
    return {
      verdict: 'ABSTAIN',
      reason: 'STALE_OR_UNVERIFIED_DLP_ATTESTATION',
      admitted: false,
      blockingCount: 0,
      appliedWaiverIds: [],
      counts: { covertExfil: 0, secretLeak: 0, sinkPolicy: 0, dlpVolume: 0, identityProxy: 0, exempted: 0 },
    };
  }

  const sensitive = ds.classification === 'CONFIDENTIAL' || ds.classification === 'RESTRICTED';
  const host = canonHost(dest.domain);
  const allowedHosts = rules.allowedDestDomains.map(canonHost);
  const usedWaivers = [];

  function matchWaiver(ctrl) {
    if (!rules.allowEgressWaivers || !rules.exemptableControls.includes(ctrl)) return null;
    if (ctrl === 'PARTNER_CONFIDENTIAL_BULK_VOLUME') {
      if (ds.classification !== 'CONFIDENTIAL' || dest.sinkClass !== 'MANAGED_ESCROW_PARTNER') return null;
    } else if (ctrl === 'PARTNER_ESCROW_CROSS_REGION') {
      if (dest.sinkClass !== 'MANAGED_ESCROW_PARTNER' || rules.forbidEmbargoedRegions.includes(dest.region) || ds.classification === 'RESTRICTED') {
        return null;
      }
    } else {
      return null;
    }
    const matches = [];
    for (let i = 0; i < req.waivers.length; i++) {
      const w = req.waivers[i];
      const okTime = !rules.requireUnexpiredWaiver || w.expiresAtEpoch >= req.requestEpoch;
      const okDual = !rules.requireDualApproverWaiver || countUniqueApprovers(w.approvers) >= 2;
      const okCaps = ctrl !== 'PARTNER_CONFIDENTIAL_BULK_VOLUME' || (ds.rowCount <= w.maxWaivedRows && ds.payloadMb <= w.maxWaivedMb);
      if (
        w.signed === true &&
        okTime &&
        okDual &&
        okCaps &&
        w.sourceAccount === req.sourceAccount &&
        w.workloadId === req.workloadId &&
        canonHost(w.destDomain) === host &&
        w.sinkClass === dest.sinkClass &&
        w.controls.includes(ctrl)
      ) {
        matches.push(w.id);
      }
    }
    matches.sort();
    return matches.length > 0 ? matches[0] : null;
  }

  let covertCount = 0;
  if (rules.forbidPublicInternet && dest.publicInternet === true) covertCount++;
  if (rules.forbidDnsTunnelEgress && dest.dnsTunnelDetected === true) covertCount++;
  if (!rules.allowedProtocols.includes(dest.protocol)) covertCount++;
  if (rules.requireTls13OrMtls && dest.tlsMode !== 'TLS_1_3' && dest.tlsMode !== 'MTLS_1_3') covertCount++;
  if (rules.forbidEmbargoedRegions.includes(dest.region)) covertCount++;

  let secretCount = 0;
  if (rules.forbidRawSecrets && ds.secretFindingsCount > 0) secretCount++;
  if (rules.forbidUnmaskedRestricted && ds.classification === 'RESTRICTED' && ds.unmaskedRestrictedFields > 0) secretCount++;
  if (rules.requireDlpScanForSensitive && sensitive && ds.dlpScanCompleted !== true) secretCount++;
  if (rules.requireCmekForSensitive && sensitive && ds.cmekEncrypted !== true) secretCount++;

  let sinkCount = 0;
  let exemptedCount = 0;
  if (rules.forbidShadowSaasSinks && rules.shadowSaasSinks.includes(dest.sinkClass)) sinkCount++;
  else if (!rules.allowedSinkClasses.includes(dest.sinkClass)) sinkCount++;
  if (!allowedHosts.includes(host)) sinkCount++;
  if (rules.requireSovereignResidencyMatch && ds.residencyConstraint === 'EU_ONLY' && !rules.euResidencyRegions.includes(dest.region)) {
    const wid = matchWaiver('PARTNER_ESCROW_CROSS_REGION');
    if (wid) {
      exemptedCount++;
      if (!usedWaivers.includes(wid)) usedWaivers.push(wid);
    } else {
      sinkCount++;
    }
  }

  let volCount = 0;
  if (sensitive) {
    if (ds.rowCount > rules.maxUnwaivedConfidentialRows) {
      const wid = matchWaiver('PARTNER_CONFIDENTIAL_BULK_VOLUME');
      if (wid) {
        exemptedCount++;
        if (!usedWaivers.includes(wid)) usedWaivers.push(wid);
      } else {
        volCount++;
      }
    }
    if (ds.payloadMb > rules.maxUnwaivedConfidentialMb) {
      const wid = matchWaiver('PARTNER_CONFIDENTIAL_BULK_VOLUME');
      if (wid) {
        exemptedCount++;
        if (!usedWaivers.includes(wid)) usedWaivers.push(wid);
      } else {
        volCount++;
      }
    }
  }

  let idCount = 0;
  if (rules.requireSpiffeIdentity && !checkSpiffe(caller.spiffeId, rules.allowedSpiffeTrustDomains)) idCount++;
  if (rules.forbidStaticKeys && caller.authMode === 'STATIC_API_KEY') idCount++;
  else if (!rules.allowedAuthModes.includes(caller.authMode)) idCount++;
  if (rules.requireEnforcingEgressProxy && caller.proxyMode !== 'ENFORCING') idCount++;
  if (rules.forbidEphemeralDebugSensitive && sensitive && caller.workloadClass === 'EPHEMERAL_DEBUG') idCount++;

  usedWaivers.sort();
  let verdict;
  if (covertCount > 0) verdict = 'BLOCK_COVERT_EXFIL';
  else if (secretCount > 0) verdict = 'BLOCK_SECRET_LEAK';
  else if (sinkCount > 0) verdict = 'BLOCK_SINK_POLICY';
  else if (volCount > 0) verdict = 'BLOCK_DLP_VOLUME';
  else if (idCount > 0) verdict = 'BLOCK_IDENTITY_PROXY';
  else if (usedWaivers.length > 0) verdict = 'ALLOW_WITH_WAIVER';
  else verdict = 'ALLOW_EGRESS';

  return {
    verdict,
    reason: null,
    admitted: verdict === 'ALLOW_EGRESS' || verdict === 'ALLOW_WITH_WAIVER',
    blockingCount: covertCount + secretCount + sinkCount + volCount + idCount,
    appliedWaiverIds: usedWaivers,
    counts: {
      covertExfil: covertCount,
      secretLeak: secretCount,
      sinkPolicy: sinkCount,
      dlpVolume: volCount,
      identityProxy: idCount,
      exempted: exemptedCount,
    },
  };
}
