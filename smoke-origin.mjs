// Smoke test for Pillar 1 (/origin): boot the server, sign a prompt the way the browser does, and check
// the receipt. Every tamper case must FAIL. Run: node smoke-origin.mjs
//   Default: mock model (no API call). With SMOKE_MODEL_FAIL=1 the model call is forced to fail
//   (bogus API key) and the test checks that no receipt is issued.
const FAIL_MODE = !!process.env.SMOKE_MODEL_FAIL;
process.env.PORT = process.env.PORT || (FAIL_MODE ? '3075' : '3072');
process.env.DEMO_MSG_LIMIT = '1000';
if (FAIL_MODE) { delete process.env.PROOF_MOCK; process.env.ANTHROPIC_API_KEY = 'sk-ant-smoke-test-invalid'; } else process.env.PROOF_MOCK = '1';
const { validate } = await import('./origin-binder.mjs');
await import('./server.mjs');
const base = 'http://127.0.0.1:' + process.env.PORT;
await new Promise((r) => setTimeout(r, 300));

const subtle = globalThis.crypto.subtle, enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const sortDeep = (v) => Array.isArray(v) ? v.map(sortDeep) : (v && typeof v === 'object' ? Object.keys(v).sort().reduce((o, k) => (o[k] = sortDeep(v[k]), o), {}) : v);
const canon = (o) => enc.encode(JSON.stringify(sortDeep(o)));
const sha = async (b) => hex(await subtle.digest('SHA-256', b));
const gen = () => subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
const pubOf = async (k) => hex(await subtle.exportKey('raw', k.publicKey));
const signEv = async (k, ev) => ({ ...ev, sig: hex(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k.privateKey, canon(ev))) });
const day = 864e5, iso = (t) => new Date(t).toISOString();

const id = await gen(), dev = await gen(), other = await gen();
const idPub = await pubOf(id), devPub = await pubOf(dev), otherPub = await pubOf(other);
const authFor = (key, opts = {}) => signEv(opts.signer || id, { type: 'key_authorization', signer_role: 'personal_id', signer_pub: opts.signerPub || idPub,
  body: { statement: 'This key may sign prompts for me.', authorized_key: key, scope: opts.scope || ['sign-prompts'],
    issued_at: iso(opts.issued ?? Date.now()), until: iso(opts.until ?? Date.now() + 30 * day), id_kind: 'personal ID (smoke)' } });
async function intent(authorization, prompt = 'smoke test: who owns this answer?') {
  const body = { prompt_hash: await sha(enc.encode(prompt)), controls: { machine_integrity: 'node(smoke)' }, nonce: hex(crypto.getRandomValues(new Uint8Array(16))),
    timestamp: Math.floor(Date.now() / 1000), encrypted: false, prompt };
  if (authorization) body.authorization = authorization;
  return signEv(dev, { type: 'genesis_intent', signer_role: 'customer', signer_pub: devPub, body });
}
const infer = async (ev) => (await fetch(base + '/api/infer', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ intent: ev }) })).json();
const results = [];
const expect = (name, pass, detail = '') => { results.push(pass); console.log(`${pass ? 'pass' : 'FAIL'}  ${name}${detail ? '  | ' + detail : ''}`); };

if (FAIL_MODE) {
  const r = await infer(await intent(await authFor(devPub)));
  expect('model call fails -> error, no receipt', r.error === 'model-unavailable' && !r.wallet, `${r.error} ${(r.detail || '').slice(0, 60)}`);
} else {
  const keys = await (await fetch(base + '/api/pubkeys')).json();
  const polRes = await fetch(base + '/origin/policy.json');
  const polBytes = new Uint8Array(await polRes.arrayBuffer());
  const polSha = await sha(polBytes);
  const policy = JSON.parse(new TextDecoder().decode(polBytes));
  expect('policy published', polRes.status === 200, `${policy.version} in_effect=${JSON.stringify(policy.in_effect)}`);

  const resp = await infer(await intent(await authFor(devPub)));
  const w = resp.wallet, evs = Object.fromEntries((w ? w.events : []).map((e) => [e.type, e.body]));
  const good = w ? await validate(w, keys.binder_sign_pub, polSha) : { ok: false, checks: [] };
  const failed = (r) => r.checks.filter(([, p]) => !p).map(([n]) => n).join(', ');
  expect('authorized key -> valid receipt', good.ok && evs.signer_authority?.authorized === true && evs.policy_in_force?.sha256 === polSha, failed(good) || `id ${evs.signer_authority?.id_fingerprint}, policy ${evs.policy_in_force?.version}`);
  expect('receipt lists materials (prompt only)', evs.materials?.prompt_sha256 === w.genesis.body.prompt_hash && evs.materials.context.length === 0 && evs.materials.system_prompt === null);

  // Step one, refused cases: each must be rejected with no receipt.
  const refused = async (name, ev) => { const r = await infer(ev); expect(name, r.error === 'unauthorized-key' && !r.wallet, `${r.error} ${r.reason || ''}`); };
  await refused('no authorization -> refused', await intent(null));
  await refused('authorization names another key -> refused', await intent(await authFor(otherPub)));
  await refused('authorization expired -> refused', await intent(await authFor(devPub, { issued: Date.now() - 40 * day, until: Date.now() - day })));
  await refused('authorization not yet valid -> refused', await intent(await authFor(devPub, { issued: Date.now() + 2 * day, until: Date.now() + 9 * day })));
  await refused('term over 366 days -> refused', await intent(await authFor(devPub, { until: Date.now() + 400 * day })));
  await refused('wrong scope -> refused', await intent(await authFor(devPub, { scope: ['read'] })));
  await refused('signing key authorizes itself -> refused', await intent(await authFor(devPub, { signer: dev, signerPub: devPub })));
  const forged = await authFor(devPub); forged.body.until = iso(Date.now() + 300 * day);
  await refused('authorization edited after signing -> refused', await intent(forged));

  // Receipt-side tampering: each must fail validation.
  const bad = async (name, mut, sha256 = polSha) => { const c = structuredClone(w); mut(c); const r = await validate(c, keys.binder_sign_pub, sha256); expect(name, !r.ok, failed(r)); };
  await bad('published policy changed -> fails', () => {}, await sha(enc.encode(JSON.stringify({ ...policy, version: 'edited' }))));
  await bad('policy event edited -> fails', (c) => { c.events.find((e) => e.type === 'policy_in_force').body.version = '1999-01-01'; });
  await bad('policy event removed -> fails', (c) => { c.events = c.events.filter((e) => e.type !== 'policy_in_force'); });
  await bad('authority event says another ID -> fails', (c) => { c.events.find((e) => e.type === 'signer_authority').body.authorized_by = otherPub; });
  await bad('authorization in genesis swapped -> fails', (c) => { c.genesis.body.authorization.body.until = iso(Date.now() + 9 * day); });
  await bad('materials removed -> fails', (c) => { c.events = c.events.filter((e) => e.type !== 'materials'); });
}
const ok = results.length > 0 && results.every(Boolean);
console.log(ok ? `\nSMOKE-ORIGIN OK (${results.length} checks${FAIL_MODE ? ', model-failure mode' : ''})` : '\nSMOKE-ORIGIN FAILED');
process.exit(ok ? 0 : 1);
