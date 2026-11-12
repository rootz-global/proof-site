// test.mjs — adversarial tests for the verifier.
//
// PREMISE: demo.mjs is weak evidence. StubAttester derives evidence FROM the
// reference set, so CASE 1 is tautological — a verifier that ignored its inputs
// and always returned PASS would pass it. These tests are written to FAIL against
// such a verifier. Each asserts a property that a cheating implementation breaks.

import { getReferenceSet } from './rim.mjs';
import { verifyMeasurements, summarise } from './verify.mjs';
import { validateSigningChain, NVIDIA_CORIM_ROOT_SHA256 } from './rim.mjs';
import { createRequire } from 'node:module';
import { X509Certificate, generateKeyPairSync, createPrivateKey, createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
const require_crypto = () => ({ generateKeyPairSync });

const results = [];
const t = (name, fn) => { try { fn(); results.push(['PASS', name]); }
  catch (e) { results.push(['FAIL', name + ' → ' + e.message]); } };
const assert = (c, m) => { if (!c) throw new Error(m || 'assertion failed'); };

const ref = await getReferenceSet('NV_GPU_CC_DRIVER_GB100_580.178.04');
// Fixture ONLY: stands in for a manifest whose signature we validated against a
// published trust anchor. No live NVIDIA RIM can set this today — see rim.mjs.
const validatedRef = { ...ref, signatureValidated: true };

// the raw manifest XML, for chain tests
const rawXml = await (await fetch('https://rim.attestation.nvidia.com/v1/rim/NV_GPU_CC_DRIVER_GB100_580.178.04'))
  .json().then(d => Buffer.from(d.rim, 'base64').toString('utf8'));
// a self-signed root we minted: structurally fine, not NVIDIA's
const FOREIGN_ROOT_B64 = (() => {
  const { execFileSync } = createRequire(import.meta.url)('node:child_process');
  const pem = execFileSync('openssl', ['req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-384',
    '-keyout','/dev/null','-nodes','-days','1','-subj','/CN=Not NVIDIA'], { encoding: 'utf8' });
  return pem.replace(/-----(BEGIN|END) CERTIFICATE-----/g, '').replace(/\s+/g, '');
})();
const active = ref.measurements.filter(m => m.active);
const ev = (ms, over = {}) => ({ nonce: 'a'.repeat(64), source: 'stub',
  measurements: ms, collectedAt: new Date().toISOString(), ...over });

// --- Would catch "always returns PASS" ---
t('all-wrong evidence FAILS', () => {
  const r = verifyMeasurements(ev(active.map(m => ({ index: m.index, value: 'f'.repeat(96) }))), ref);
  assert(r.pass === false, 'accepted entirely wrong measurements');
  assert(r.mismatched.length === active.length, 'did not flag every mismatch');
});

t('EVERY single-measurement corruption is caught (not just the first)', () => {
  let missed = [];
  for (const target of active) {
    const ms = active.map(m => ({ index: m.index,
      value: m.index === target.index ? flip(m.value) : m.value }));
    const r = verifyMeasurements(ev(ms), ref);
    if (r.pass) missed.push(target.index);
  }
  assert(missed.length === 0, `corruption undetected at indices: ${missed.join(',')}`);
});

// --- Would catch "returns PASS when there is nothing to check" ---
t('empty evidence does NOT pass', () => {
  const r = verifyMeasurements(ev([]), ref);
  assert(r.pass === false, 'empty evidence passed — vacuous truth bug');
});

t('evidence with only unknown indices does NOT pass', () => {
  const r = verifyMeasurements(ev([{ index: 9999, value: 'a'.repeat(96) }]), ref);
  assert(r.pass === false, 'passed with zero verified measurements');
  assert(r.unknown.length === 1, 'did not record the unknown index');
});

// --- Would catch "coverage is decorative" ---
t('coverage reflects what was ACTUALLY checked, not what was supplied', () => {
  const one = [{ index: active[0].index, value: active[0].value }];
  const r = verifyMeasurements(ev(one), ref);
  assert(r.coverage.verified === 1, `verified=${r.coverage.verified}, expected 1`);
  assert(r.coverage.activeReferences === active.length, 'activeReferences wrong');
  assert(r.coverage.ratio < 1, 'ratio claimed full coverage on one measurement');
});

// Depth gating is ORDERED: stub caps at L0 before coverage is even considered, so
// partial coverage only surfaces as L2-partial for a real evidence source. (This
// assertion was wrong on first write — it asserted L2-partial on stub evidence.
// The code was right; the test was not.)
// KILLS 'coverage-counts-supplied'. The earlier coverage test supplied exactly one
// measurement that WAS checked, so supplied==checked and the mutation was invisible.
// Found by mutate.mjs, not by inspection.
t('coverage counts CHECKED, not SUPPLIED (supplied > checked)', () => {
  const ms = [
    { index: active[0].index, value: active[0].value },   // checkable
    { index: active[1].index, value: active[1].value },   // checkable
    { index: 90001, value: 'a'.repeat(96) },              // unknown — NOT checkable
    { index: 90002, value: 'b'.repeat(96) },              // unknown — NOT checkable
  ];
  const r = verifyMeasurements(ev(ms), ref);
  assert(r.coverage.verified === 2,
    `verified=${r.coverage.verified}, expected 2 (supplied 4, checkable 2)`);
  assert(r.unknown.length === 2, `unknown=${r.unknown.length}, expected 2`);
});

t('partial coverage reports L2-partial for a REAL source', () => {
  const one = [{ index: active[0].index, value: active[0].value }];
  const r = verifyMeasurements(ev(one, { source: 'nras' }), validatedRef);
  assert(r.depth.level === 'L2-partial', `depth=${r.depth.level}, expected L2-partial`);
  assert(r.coverage.ratio < 1, 'partial coverage not reflected');
});

t('stub caps at L0 even with partial coverage (ordering check)', () => {
  const one = [{ index: active[0].index, value: active[0].value }];
  const r = verifyMeasurements(ev(one), ref);
  assert(r.depth.level === 'L0', `stub reported ${r.depth.level}`);
});

// --- Would catch "depth is cosmetic" ---
t('stub evidence can NEVER exceed L0 even when fully correct', () => {
  const r = verifyMeasurements(ev(active.map(m => ({ index: m.index, value: m.value }))), ref);
  assert(r.pass === true, 'honest evidence should pass');
  assert(r.depth.level === 'L0', `stub reached ${r.depth.level} — depth is not gated on source`);
});

t('non-stub source with full match reaches L2', () => {
  const r = verifyMeasurements(
    ev(active.map(m => ({ index: m.index, value: m.value })), { source: 'nras' }), validatedRef);
  assert(r.depth.level === 'L2', `expected L2, got ${r.depth.level}`);
});

// --- Would catch the PIN being circular ---
// The chain ships inside the manifest, so pinning a fingerprint transcribed FROM a
// manifest proves nothing: a forger mints all four certificates including the root,
// and "matches the pin" collapses into "matches itself." The pin is only worth
// anything if it came from somewhere NVIDIA published that is NOT the artifact under
// test. anchors/nvidia-corim-signing-root.pem is that somewhere — NVIDIA's own
// verifier, from nvtrust. This test is what makes that an assertion instead of a
// comment: break the link and the suite fails.
t('the pinned root is the one NVIDIA ships in nvtrust, not one read out of a manifest', () => {
  const pem = readFileSync(new URL('./anchors/nvidia-corim-signing-root.pem', import.meta.url), 'utf8');
  const cert = new X509Certificate(pem);
  const fp = createHash('sha256').update(cert.raw).digest('hex').toUpperCase().match(/../g).join(':');
  assert(fp === NVIDIA_CORIM_ROOT_SHA256,
    `pin does not match the anchor NVIDIA publishes.\n       anchor: ${fp}\n       pin:    ${NVIDIA_CORIM_ROOT_SHA256}`);
  assert(cert.subject === cert.issuer, 'the published anchor is not self-signed');
  assert(/NVIDIA CoRIM signing Root CA/.test(cert.subject), `unexpected anchor subject: ${cert.subject}`);
  assert(cert.verify(cert.publicKey), 'the published anchor does not verify under its own key');
});

t('the root INSIDE the manifest is byte-identical to the published anchor', () => {
  // This is the claim we made to NVIDIA in writing. It should be a test, not a sentence.
  const pem = readFileSync(new URL('./anchors/nvidia-corim-signing-root.pem', import.meta.url), 'utf8');
  const published = new X509Certificate(pem);
  const b64 = [...rawXml.matchAll(/<(?:[\w]+:)?X509Certificate>([\s\S]*?)<\/(?:[\w]+:)?X509Certificate>/g)]
    .map(m => m[1].replace(/\s+/g, ''));
  const inManifest = b64.map(b => new X509Certificate(Buffer.from(b, 'base64')))
    .find(c => c.subject === c.issuer);
  assert(inManifest, 'no self-signed root found in the manifest');
  assert(inManifest.raw.equals(published.raw),
    'the manifest root and the published anchor are NOT byte-identical');
});

// --- Would catch the chain validator being decorative ---
// The chain ships INSIDE the manifest, so a forger controls all four certificates.
// Structural validation alone is therefore worthless: anyone can mint a self-signed
// root and a chain beneath it. Only pinning the root's fingerprint catches that.
t('the real manifest chain validates to the PINNED NVIDIA root', () => {
  const c = validateSigningChain(rawXml);
  assert(c.ok === true, `chain did not validate: ${c.reason}`);
  assert(c.links === 4, `expected 4 links, got ${c.links}`);
  assert(c.rootFingerprint === NVIDIA_CORIM_ROOT_SHA256, 'root fingerprint is not the pinned one');
  assert(c.contentSignatureVerified === false, 'content signature must NOT be claimed verified');
});

t('a structurally valid chain under a DIFFERENT root is refused', () => {
  // self-signed root, swapped in for NVIDIA's: every link still verifies, the pin fails
  const { generateKeyPairSync } = require_crypto();
  const forged = rawXml.replace(/(<ds:X509Certificate>)[\s\S]*?(<\/ds:X509Certificate>)(?![\s\S]*<ds:X509Certificate>)/,
    (_m, a, b) => a + FOREIGN_ROOT_B64 + b);
  const c = validateSigningChain(forged);
  assert(c.ok === false, 'a foreign root was accepted');
  assert(/pinned|chain breaks|does not verify|self-signed/i.test(c.reason), `weak reason: ${c.reason}`);
});

t('a manifest with its certificates removed does not validate', () => {
  const stripped = rawXml.replace(/<ds:X509Certificate>[\s\S]*?<\/ds:X509Certificate>/g, '');
  const c = validateSigningChain(stripped);
  assert(c.ok === false, 'validated with no certificates present');
  assert(/no certificates/i.test(c.reason), `weak reason: ${c.reason}`);
});

t('a corrupted certificate does not validate', () => {
  const broken = rawXml.replace(/(<ds:X509Certificate>)([A-Za-z0-9+/=\s]{40})/, (_m, a, b) => a + b.replace(/A/g, 'B'));
  const c = validateSigningChain(broken);
  assert(c.ok === false, 'validated with a corrupted certificate');
});

// --- Would catch collapsing "cannot check" into "checked and failed" ---
// signatureValidated===false is TWO different facts. A reader handed one boolean
// cannot tell "nobody can check this yet" from "this was checked and it failed",
// and only the measurer can distinguish them, at measurement time.
t('a live RIM reports not-measured, with a reason that says so', () => {
  assert(ref.signatureStatus === 'chain-validated',
    `expected chain-validated, got ${ref.signatureStatus}`);
  const r = verifyMeasurements(
    ev(active.map(m => ({ index: m.index, value: m.value })), { source: 'nras' }), ref);
  assert(/not yet checked|NOT yet/i.test(r.depth.why),
    `L1 reason does not say the content signature is unchecked: ${r.depth.why}`);
});

t('a FAILED signature is not a lower depth — it FAILS, even on a perfect match', () => {
  const forged = { ...ref, signatureStatus: 'chain-failed', signatureValidated: false };
  const r = verifyMeasurements(
    ev(active.map(m => ({ index: m.index, value: m.value })), { source: 'nras' }), forged);
  assert(r.depth.level === 'FAIL',
    `a manifest that failed validation reported ${r.depth.level} on a full match`);
  assert(/cannot be trusted|DID NOT validate/i.test(r.depth.why), `weak reason: ${r.depth.why}`);
});

t('unchecked and failed do NOT render the same to a reader', () => {
  const unchecked = verifyMeasurements(ev(active.map(m => ({ index: m.index, value: m.value })), { source: 'nras' }), ref);
  const failed = verifyMeasurements(ev(active.map(m => ({ index: m.index, value: m.value })), { source: 'nras' }),
    { ...ref, signatureStatus: 'chain-failed', signatureValidated: false });
  assert(unchecked.depth.level !== failed.depth.level, 'same level for not-measured and measured-zero');
  assert(summarise(unchecked) !== summarise(failed), 'the two render identically to a human');
});

// --- Would catch treating "a signature is present" as "a signature is valid" ---
// A live NVIDIA RIM carries XML signature elements we can parse but cannot validate,
// because NVIDIA publishes no trust anchor for RIM signing. Real evidence against a
// real manifest must therefore cap at L1, no matter how complete the match is.
t('unvalidated signature caps a REAL source at L1, never L2', () => {
  assert(ref.signed === true, 'precondition: live RIM should carry signature elements');
  assert(ref.signatureValidated === false, 'precondition: content signature not verified');
  const r = verifyMeasurements(
    ev(active.map(m => ({ index: m.index, value: m.value })), { source: 'nras' }), ref);
  assert(r.pass === true, 'honest evidence should still pass');
  assert(r.depth.level === 'L1',
    `presence of a signature was treated as validation — got ${r.depth.level}`);
});

// --- Would catch sloppy comparison ---
t('hex case difference still matches (case-insensitive compare)', () => {
  const r = verifyMeasurements(
    ev(active.map(m => ({ index: m.index, value: m.value.toUpperCase() }))), ref);
  assert(r.pass === true, 'case difference rejected — comparison is not normalised');
});

t('truncated hash does NOT match', () => {
  const ms = active.map(m => ({ index: m.index, value: m.value }));
  ms[0].value = ms[0].value.slice(0, -2);
  const r = verifyMeasurements(ev(ms), ref);
  assert(r.pass === false, 'truncated hash accepted — prefix comparison bug');
});

// --- Cross-reference: a DIFFERENT driver must not validate ---
const other = await getReferenceSet('NV_GPU_CC_DRIVER_GB100_580.159.03');
t('evidence for driver A fails against reference B', () => {
  const r = verifyMeasurements(ev(active.map(m => ({ index: m.index, value: m.value }))), other);
  assert(r.pass === false, 'cross-version evidence validated — versions are not distinguished');
});

t('the two reference sets genuinely differ (control)', () => {
  const a = new Map(ref.measurements.map(m => [m.index, m.value]));
  const diff = other.measurements.filter(m => a.get(m.index) !== m.value);
  assert(diff.length > 0, 'the two RIMs are identical — cross-version test proves nothing');
});

function flip(hex) {
  const c = hex[0] === 'a' ? 'b' : 'a';
  return c + hex.slice(1);
}

const fails = results.filter(r => r[0] === 'FAIL');
console.log(`\n${results.length} tests · ${results.length - fails.length} passed · ${fails.length} failed\n`);
results.forEach(([s, n]) => console.log(`  ${s === 'PASS' ? '✓' : '✗'} ${n}`));
process.exit(fails.length ? 1 : 0);
