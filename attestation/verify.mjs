// verify.mjs — compare REPORTED measurements against NVIDIA's GOLDEN values.
//
// This is the relying-party job, and it is fully exercisable today against the
// public RIM service. The verdict is a stated DEPTH, never a boolean: what was
// checked, what matched, and what we could not check.

export function verifyMeasurements(evidence, referenceSet) {
  const ref = new Map(referenceSet.measurements.map(m => [m.index, m]));
  const checked = [], mismatched = [], unknown = [], notInEvidence = [];

  for (const m of evidence.measurements) {
    const r = ref.get(m.index);
    if (!r) { unknown.push({ index: m.index, reason: 'no reference value for this index' }); continue; }
    const match = (m.value || '').toLowerCase() === (r.value || '').toLowerCase();
    (match ? checked : mismatched).push({
      index: m.index, name: r.name, alg: r.digestAlg,
      reported: m.value, expected: r.value, match,
    });
  }
  for (const r of referenceSet.measurements) {
    if (r.active && !evidence.measurements.some(m => m.index === r.index))
      notInEvidence.push({ index: r.index, name: r.name });
  }

  const activeRefs = referenceSet.measurements.filter(m => m.active).length;
  const pass = mismatched.length === 0 && checked.length > 0;

  return {
    pass,
    // Coverage is the honest number: a pass over 3 of 25 measurements is not the
    // same claim as a pass over 25 of 25, and the record must say which.
    coverage: { verified: checked.length, activeReferences: activeRefs,
                ratio: activeRefs ? +(checked.length / activeRefs).toFixed(3) : 0 },
    checked, mismatched, unknown, notInEvidence,
    referenceId: referenceSet.id,
    referenceSha256: referenceSet.sha256,
    referenceSigned: referenceSet.signed,
    referenceSignatureValidated: !!referenceSet.signatureValidated,
    referenceSignatureStatus: referenceSet.signatureStatus,
    evidenceSource: evidence.source,
    nonce: evidence.nonce,
    // The depth this evidence can honestly support.
    depth: depthOf(evidence, referenceSet, pass, checked.length, activeRefs),
    verifiedAt: new Date().toISOString(),
  };
}

function depthOf(evidence, ref, pass, verified, activeRefs) {
  // A reference whose signature was CHECKED and FAILED dominates every other result,
  // including a full measurement match. If the manifest is not authentic, its golden
  // values are not golden, so "everything matched" is a statement about a forgery.
  // This is measured-zero, not missing-measurement, and it is not a depth at all.
  if (ref.signatureStatus === 'chain-failed')
    return { level: 'FAIL', why: 'the manifest\u2019s own signing chain DID NOT validate to NVIDIA\u2019s root — the golden values cannot be trusted, so a match against them proves nothing' };
  if (!pass) return { level: 'FAIL', why: 'one or more reported measurements did not match the reference' };
  if (evidence.source === 'stub')
    return { level: 'L0', why: 'synthetic evidence — no device key signed this. Development only.' };
  if (!ref.signatureValidated)
    return { level: 'L1', why: ref.signatureStatus === 'chain-validated'
      ? 'signing chain verified to NVIDIA\u2019s pinned root, but the XML-DSig over the measurements is NOT yet checked — the certificates are NVIDIA\u2019s, these values are not yet proven to be the ones NVIDIA signed'
      : 'reference manifest is unsigned' };
  if (verified < activeRefs)
    return { level: 'L2-partial', why: `matched ${verified} of ${activeRefs} active references — partial coverage` };
  return { level: 'L2', why: 'all active reference measurements matched a signature-validated manifest' };
}

export function summarise(result) {
  const L = [];
  L.push(`verdict        : ${result.pass ? 'PASS' : 'FAIL'}`);
  L.push(`depth          : ${result.depth.level} — ${result.depth.why}`);
  L.push(`coverage       : ${result.coverage.verified}/${result.coverage.activeReferences} active references (${(result.coverage.ratio * 100).toFixed(1)}%)`);
  L.push(`reference      : ${result.referenceId}`);
  const sigState = {
    validated:         'VALIDATED — chain and content signature',
    'chain-validated': 'chain VERIFIED to NVIDIA root; content signature not yet checked',
    'chain-failed':    'chain DID NOT VALIDATE — reference is not authentic',
    absent:            'none (manifest is unsigned)',
  }[result.referenceSignatureStatus] ?? 'unknown';
  L.push(`ref signature  : ${sigState}   ref sha256: ${result.referenceSha256.slice(0, 24)}…`);
  L.push(`evidence source: ${result.evidenceSource}`);
  L.push(`bound nonce    : ${result.nonce.slice(0, 32)}…`);
  if (result.mismatched.length) {
    L.push(`\nMISMATCHES (${result.mismatched.length}):`);
    result.mismatched.slice(0, 5).forEach(m =>
      L.push(`  [${m.index}] ${m.name}\n      reported ${m.reported.slice(0, 40)}…\n      expected ${m.expected.slice(0, 40)}…`));
  }
  if (result.notInEvidence.length) L.push(`\nactive references absent from evidence: ${result.notInEvidence.length}`);
  return L.join('\n');
}
