// mutate.mjs — did the tests actually test anything?
//
// Deliberately inject plausible bugs into verify.mjs, run the suite against each,
// and report which mutations SURVIVE. A surviving mutation is a hole in the tests:
// the code could be broken that way and nothing would notice.
//
// This is the check on ME. I wrote the code and the tests; mutation testing is how
// you find out whether the tests are load-bearing or decorative.

import { readFileSync, writeFileSync, copyFileSync, unlinkSync } from 'fs';
import { execSync } from 'child_process';

const DEFAULT_FILE = './verify.mjs';
// Mutations may name their own target file; the chain validator lives in rim.mjs,
// and a rig that can only mutate one file silently leaves the other untested.
const backupOf = (f) => f + '.orig';

const MUTATIONS = [
  ['always-pass',            /const pass = [^;]+;/,            'const pass = true;'],
  ['comparison-always-true', /const match = \([^;]+;/,          'const match = true;'],
  ['drop-nonempty-guard',    /mismatched\.length === 0 && checked\.length > 0/, 'mismatched.length === 0'],
  ['case-sensitive',         /\(m\.value \|\| ''\)\.toLowerCase\(\) === \(r\.value \|\| ''\)\.toLowerCase\(\)/,
                             "(m.value || '') === (r.value || '')"],
  ['prefix-match',           /\(m\.value \|\| ''\)\.toLowerCase\(\) === \(r\.value \|\| ''\)\.toLowerCase\(\)/,
                             "(r.value||'').toLowerCase().startsWith((m.value||'').toLowerCase().slice(0,8))"],
  ['depth-ignores-source',   /if \(evidence\.source === 'stub'\)\n\s*return \{ level: 'L0'[^}]+\};/,
                             '/* stub gate removed */'],
  // The original bug this rig shipped with: trusting that a signature EXISTS
  // as though it had been VALIDATED. Reverting the gate must fail the suite.
  ['signature-presence-treated-as-valid', /if \(!ref\.signatureValidated\)/, 'if (!ref.signed)'],
  // Collapse measured-zero back into not-measured: a manifest that was CHECKED and
  // FAILED would silently re-enter the depth ladder as though it were merely
  // uncheckable, and a full match against a forgery would report L1-pass.
  ['failed-chain-treated-as-unchecked',
    /if \(ref\.signatureStatus === 'chain-failed'\)\n\s*return \{ level: 'FAIL',[^\n]*\n?[^\n]*\};/,
    "/* failed-chain gate removed */"],
  // The pin is the only thing standing between us and a forged chain: a forger
  // controls all four certificates in the manifest, so structural validation alone
  // accepts anything. Removing the pin must fail the suite.
  // The pin must match the anchor NVIDIA publishes in nvtrust, not merely SOME
  // self-consistent value. Changing the constant to a different fingerprint has to
  // fail the suite, or the anchor test is decorative and the pin is unmoored.
  ['pin-changed-to-a-different-root',
    /'12:97:7B:51:15:AC:B0:38:11:79:27:9F:FF:EB:5A:8C:4D:26:49:71:EB:B3:22:98:02:3A:46:5F:A4:1D:F5:D1'/,
    "'AA:97:7B:51:15:AC:B0:38:11:79:27:9F:FF:EB:5A:8C:4D:26:49:71:EB:B3:22:98:02:3A:46:5F:A4:1D:F5:D1'",
    './rim.mjs'],
  ['root-pin-removed', /if \(fp !== NVIDIA_CORIM_ROOT_SHA256\)\n\s*return \{ ok: false[^\n]*\n?[^\n]*;/, '/* pin removed */', './rim.mjs'],
  // Treating a validated CHAIN as a validated MANIFEST — the content signature is
  // not checked, so this would claim the measurements were signed when they are not.
  ['chain-validated-treated-as-validated', /const signatureValidated = signatureStatus === 'validated';/,
    "const signatureValidated = signatureStatus === 'validated' || signatureStatus === 'chain-validated';", './rim.mjs'],
  ['coverage-counts-supplied', /verified: checked\.length/, 'verified: evidence.measurements.length'],
  ['mismatch-never-recorded', /\(match \? checked : mismatched\)\.push/, 'checked.push'],
  ['unknown-index-counts-as-checked',
    /if \(!r\) \{ unknown\.push\(\{ index: m\.index, reason: '[^']*' \}\); continue; \}/,
    'if (!r) { checked.push({ index: m.index, match: true }); continue; }'],
];

const files = [...new Set(MUTATIONS.map(m => m[3] || DEFAULT_FILE))];
for (const f of files) copyFileSync(f, backupOf(f));
const originals = Object.fromEntries(files.map(f => [f, readFileSync(f, 'utf8')]));
const survived = [], killed = [], notApplied = [];

for (const [name, pattern, replacement, file] of MUTATIONS) {
  const f = file || DEFAULT_FILE;
  const original = originals[f];
  const mutated = original.replace(pattern, replacement);
  if (mutated === original) { notApplied.push(name); continue; }
  writeFileSync(f, mutated);
  let caught = false;
  try { execSync('node test.mjs', { stdio: 'pipe' }); }
  catch { caught = true; }                      // non-zero exit = tests failed = mutation killed
  (caught ? killed : survived).push(name);
  writeFileSync(f, original);
}

for (const f of files) { copyFileSync(backupOf(f), f); unlinkSync(backupOf(f)); }

console.log(`\nMUTATION TESTING — ${MUTATIONS.length} mutations\n`);
killed.forEach(n => console.log(`  ✓ KILLED    ${n}`));
survived.forEach(n => console.log(`  ✗ SURVIVED  ${n}   ← TEST SUITE HOLE`));
notApplied.forEach(n => console.log(`  ⚠ NOT APPLIED  ${n}   (pattern did not match — mutation is vacuous)`));
console.log(`\n${killed.length}/${killed.length + survived.length} applied mutations killed.`);
if (survived.length) console.log(`${survived.length} SURVIVED — the tests do not constrain that behaviour.`);
if (notApplied.length) console.log(`${notApplied.length} could not be applied — those prove nothing either way.`);
process.exit(0);
