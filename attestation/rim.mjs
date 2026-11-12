// rim.mjs — NVIDIA Reference Integrity Manifest client.
import { X509Certificate, createHash } from 'node:crypto';
//
// Fetches and parses NVIDIA's PUBLICLY AVAILABLE golden measurement values.
// No GPU, no credentials, no entitlement required — verified 2026-09-10.
//
// This is the reference side of attestation verification: what the measurements
// SHOULD be. The attester supplies what they ARE. Comparing the two is the job.
//
//   node rim.mjs list [filter]      list available RIM ids
//   node rim.mjs get <id>           fetch + parse one RIM to a reference set
//   node rim.mjs save <id> <file>   write the parsed reference set as JSON

const RIM_BASE = 'https://rim.attestation.nvidia.com/v1/rim';

async function getJson(url) {
  const r = await fetch(url, { signal: AbortSignal.timeout(30000) });
  if (!r.ok) throw new Error(`${r.status} ${r.statusText} for ${url}`);
  return r.json();
}

export async function listIds(filter) {
  const { ids } = await getJson(`${RIM_BASE}/ids`);
  return filter ? ids.filter(i => i.toUpperCase().includes(filter.toUpperCase())) : ids;
}

// Minimal attribute reader — the SWID is well-formed and machine-generated,
// so a targeted extractor beats pulling in an XML dependency.
function attrs(tag) {
  const out = {};
  for (const m of tag.matchAll(/([\w:.\-]+)\s*=\s*"([^"]*)"/g)) out[m[1]] = m[2];
  return out;
}

// The hash attribute is namespace-prefixed (e.g. ns2:Hash0) and the prefix is
// declared on the root as an xmlenc URI naming the digest. Resolve it properly —
// the digest algorithm is a load-bearing property, not decoration.
function resolveAlg(xml, hashKey) {
  const prefix = hashKey.includes(':') ? hashKey.split(':')[0] : null;
  if (!prefix) return 'unknown';
  const decl = xml.match(new RegExp(`xmlns:${prefix}\\s*=\\s*"([^"]*)"`));
  if (!decl) return prefix;
  const uri = decl[1];
  const m = uri.match(/#(sha\d+)/i) || uri.match(/(sha\d+)/i);
  return m ? m[1].toLowerCase() : uri;
}

export function parseRim(rimB64) {
  const xml = Buffer.from(rimB64, 'base64').toString('utf8');

  const idTag = xml.match(/<SoftwareIdentity\b[^>]*>/);
  const identity = idTag ? attrs(idTag[0]) : {};

  const entityTag = xml.match(/<[\w:]*Entity\b[^>]*\/?>/);
  const entity = entityTag ? attrs(entityTag[0]) : {};

  const metaTag = xml.match(/<[\w:]*Meta\b[^>]*\/?>/);
  const meta = metaTag ? attrs(metaTag[0]) : {};

  // Measurement resources: index -> hash. Hash attribute is namespaced by digest alg.
  const measurements = [];
  for (const m of xml.matchAll(/<[\w:]*Resource\b[^>]*\/>/g)) {
    const a = attrs(m[0]);
    if ((a.type || '').toLowerCase() !== 'measurement') continue;
    const hashKey = Object.keys(a).find(k => /Hash\d*$/i.test(k));
    measurements.push({
      index: Number(a.index),
      name: a.name,
      size: Number(a.size),
      active: a.active === 'True' || a.active === 'true',
      alternatives: Number(a.alternatives || 1),
      digestAlg: hashKey ? resolveAlg(xml, hashKey) : 'unknown',
      value: hashKey ? a[hashKey] : null,
    });
  }
  measurements.sort((a, b) => a.index - b.index);

  const signatures = [...xml.matchAll(/<[\w:]*Signature\b/g)].length;
  const signed = signatures > 0;

  // The signing chain is INSIDE the manifest. NVIDIA ships leaf -> L3 -> CA -> a
  // self-signed CoRIM signing Root CA in the XML-DSig KeyInfo. An earlier version of
  // this file said "NVIDIA publishes no RIM trust anchor" and hardcoded the
  // conclusion. That was false, and the anchor was in bytes this function had
  // already parsed.
  //
  // That root is byte-identical to the one NVIDIA ships in nvtrust - and because the
  // chain travels inside the artifact under test, that cross-check is the only thing
  // that makes the pin mean anything. See anchors/PROVENANCE.md; test.mjs asserts it.
  //
  //   validated        chain verifies to the pinned root AND the XML-DSig over the
  //                    manifest content verifies. NOT REACHABLE YET - see below.
  //   chain-validated  chain verifies to the pinned NVIDIA root, but the signature
  //                    over the content is NOT checked, so the measurements below
  //                    are not yet proven to be the ones NVIDIA signed.
  //   chain-failed     certificates present and the chain does NOT validate
  //                    (measured-zero: positive evidence against the manifest)
  //   absent           no signature elements at all
  //
  // Why 'validated' is unreachable: the Reference is URI="" with an
  // enveloped-signature transform and Canonical XML 1.1. Verifying it requires a
  // real C14N 1.1 implementation. Hand-rolling one was tried and the SignedInfo
  // signature did not verify, which is the correct outcome for a guess. Until a
  // C14N implementation is in place, a validated chain is NOT a validated manifest,
  // and this file must not say otherwise.
  const chain = validateSigningChain(xml);
  const signatureStatus = !signed ? 'absent' : chain.ok ? 'chain-validated' : 'chain-failed';
  const signatureValidated = signatureStatus === 'validated';
  const SIGNATURE_STATUS_REASONS = {
    validated:         'chain verified to the pinned NVIDIA root and the content signature verified',
    'chain-validated': `signing chain verified to the pinned NVIDIA CoRIM signing Root CA (${chain.links} links); the XML-DSig over the content is NOT yet verified`,
    'chain-failed':    `certificates present but the chain did NOT validate: ${chain.reason}`,
    absent:            'no signature elements found in manifest',
  };
  const signatureNote = SIGNATURE_STATUS_REASONS[signatureStatus];

  return { identity, entity, meta, measurements, signed, signatureStatus, signatureValidated,
           signatureNote, signatureElements: signatures, chain,
           rawBytes: xml.length };
}


/**
 * Validate the signing chain carried INSIDE the manifest.
 * Orders leaf -> root by issuer/subject, verifies each link cryptographically,
 * requires a self-signed root, and pins that root by SHA-256 fingerprint.
 * This proves the certificates are NVIDIA's. It does NOT prove the measurements
 * were signed - that needs the XML-DSig content check.
 */
// From NVIDIA's own verifier (nvtrust), NOT transcribed from a manifest: a pin taken
// from the artifact it validates is circular. anchors/nvidia-corim-signing-root.pem
// holds the published certificate and test.mjs proves this constant equals it.
export const NVIDIA_CORIM_ROOT_SHA256 =
  '12:97:7B:51:15:AC:B0:38:11:79:27:9F:FF:EB:5A:8C:4D:26:49:71:EB:B3:22:98:02:3A:46:5F:A4:1D:F5:D1';

export function validateSigningChain(xml) {
  const b64 = [...xml.matchAll(/<(?:[\w]+:)?X509Certificate>([\s\S]*?)<\/(?:[\w]+:)?X509Certificate>/g)]
    .map(m => m[1].replace(/\s+/g, ''));
  if (b64.length === 0) return { ok: false, links: 0, reason: 'no certificates in the manifest' };

  let certs;
  try { certs = b64.map(b => new X509Certificate(Buffer.from(b, 'base64'))); }
  catch (e) { return { ok: false, links: 0, reason: `certificate did not parse: ${e.message}` }; }

  const bySubject = new Map(certs.map(c => [c.subject, c]));
  const leaf = certs.find(c => !certs.some(o => o !== c && o.issuer === c.subject));
  if (!leaf) return { ok: false, links: 0, reason: 'no leaf certificate (every cert issues another)' };

  const ordered = [leaf];
  for (;;) {
    const cur = ordered[ordered.length - 1];
    if (cur.subject === cur.issuer) break;
    const parent = bySubject.get(cur.issuer);
    if (!parent) return { ok: false, links: ordered.length, reason: `chain breaks above ${cur.subject.split('\n').pop()}` };
    if (ordered.includes(parent)) return { ok: false, links: ordered.length, reason: 'certificate loop' };
    ordered.push(parent);
  }

  for (let i = 0; i < ordered.length - 1; i++) {
    if (!ordered[i].verify(ordered[i + 1].publicKey) || !ordered[i].checkIssued(ordered[i + 1]))
      return { ok: false, links: ordered.length, reason: `link ${i} does not verify against its issuer` };
  }

  const root = ordered[ordered.length - 1];
  if (root.subject !== root.issuer || !root.verify(root.publicKey))
    return { ok: false, links: ordered.length, reason: 'chain does not terminate in a self-signed root' };

  const fp = createHash('sha256').update(root.raw).digest('hex').toUpperCase().match(/../g).join(':');
  if (fp !== NVIDIA_CORIM_ROOT_SHA256)
    return { ok: false, links: ordered.length, reason: `root is not the pinned NVIDIA root (${fp})` };

  return { ok: true, links: ordered.length, rootFingerprint: fp,
           rootSubject: root.subject.split('\n').pop(),
           contentSignatureVerified: false };
}

export async function getReferenceSet(id) {
  const doc = await getJson(`${RIM_BASE}/${id}`);
  const parsed = parseRim(doc.rim);
  return {
    id: doc.id,
    sha256: doc.sha256,
    lastUpdated: doc.last_updated,
    format: doc.rim_format,
    fetchedAt: new Date().toISOString(),
    source: `${RIM_BASE}/${id}`,
    ...parsed,
  };
}

// --- CLI (only when run directly, not on import) ---
const isMain = process.argv[1] && process.argv[1].endsWith('rim.mjs');
const [cmd, arg1, arg2] = isMain ? process.argv.slice(2) : [];
if (isMain) {
if (cmd === 'list') {
  const ids = await listIds(arg1);
  console.log(`${ids.length} RIM id(s)${arg1 ? ` matching "${arg1}"` : ''}`);
  ids.slice(0, 40).forEach(i => console.log('  ' + i));
  if (ids.length > 40) console.log(`  … ${ids.length - 40} more`);
} else if (cmd === 'get' || cmd === 'save') {
  if (!arg1) { console.error('need a RIM id'); process.exit(1); }
  const set = await getReferenceSet(arg1);
  const active = set.measurements.filter(m => m.active);
  const nonZero = set.measurements.filter(m => m.value && !/^0+$/.test(m.value));
  if (cmd === 'save') {
    const { writeFileSync } = await import('fs');
    writeFileSync(arg2 || `${arg1}.json`, JSON.stringify(set, null, 2));
    console.log(`wrote ${arg2 || arg1 + '.json'}`);
  }
  console.log(`RIM            : ${set.id}`);
  console.log(`format         : ${set.format}   last updated: ${set.lastUpdated}`);
  console.log(`sha256         : ${set.sha256}`);
  console.log(`issuer         : ${set.entity.name || '?'}  (${set.entity.role || '?'})`);
  console.log(`product        : ${set.identity.name || '?'}  version ${set.identity.version || '?'}`);
  console.log(`tagId          : ${set.identity.tagId || '?'}`);
  console.log(`signed         : ${set.signed ? 'YES' : 'NO'}  (${set.signatureElements} signature elements)`);
  console.log(`measurements   : ${set.measurements.length} total · ${active.length} active · ${nonZero.length} non-zero`);
  console.log(`digest alg     : ${[...new Set(set.measurements.map(m => m.digestAlg))].join(', ')}`);
  if (nonZero.length) {
    console.log('\nfirst non-zero reference measurements:');
    nonZero.slice(0, 5).forEach(m =>
      console.log(`  [${String(m.index).padStart(2)}] ${m.name.padEnd(16)} ${m.value.slice(0, 48)}…`));
  }
} else {
  console.log('usage: node rim.mjs list [filter] | get <id> | save <id> [file]');
}
}
