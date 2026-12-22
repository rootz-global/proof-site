// Smoke test for Pillar 1's policy in force: boot the server (mock model), sign a prompt the way
// the browser does, and check the receipt names the published policy. Tamper cases must FAIL.
// Run: node smoke-origin.mjs
process.env.PORT = process.env.PORT || '3072';
process.env.PROOF_MOCK = '1';
process.env.DEMO_MSG_LIMIT = '1000';
const { validate } = await import('./origin-binder.mjs');
await import('./server.mjs');
const base = 'http://127.0.0.1:' + process.env.PORT;
await new Promise((r) => setTimeout(r, 300));

const subtle = globalThis.crypto.subtle, enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const sortDeep = (v) => Array.isArray(v) ? v.map(sortDeep) : (v && typeof v === 'object' ? Object.keys(v).sort().reduce((o, k) => (o[k] = sortDeep(v[k]), o), {}) : v);
const canon = (o) => enc.encode(JSON.stringify(sortDeep(o)));
const sha = async (b) => hex(await subtle.digest('SHA-256', b));

const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const pub = hex(await subtle.exportKey('raw', kp.publicKey));
const prompt = 'smoke test: who owns this answer?';
const ev = { type: 'genesis_intent', signer_role: 'customer', signer_pub: pub,
  body: { prompt_hash: await sha(enc.encode(prompt)), controls: { machine_integrity: 'node(smoke)' }, nonce: hex(crypto.getRandomValues(new Uint8Array(16))), timestamp: Math.floor(Date.now() / 1000), encrypted: false, prompt } };
ev.sig = hex(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, canon(ev)));

const keys = await (await fetch(base + '/api/pubkeys')).json();
const polRes = await fetch(base + '/origin/policy.json');
const polBytes = new Uint8Array(await polRes.arrayBuffer());
const polSha = await sha(polBytes);
const policy = JSON.parse(new TextDecoder().decode(polBytes));
const resp = await (await fetch(base + '/api/infer', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ intent: ev }) })).json();
const w = resp.wallet;
const pe = w && w.events.find((e) => e.type === 'policy_in_force');

const good = await validate(w, keys.binder_sign_pub, polSha);
const changedPolicy = await validate(w, keys.binder_sign_pub, await sha(enc.encode(JSON.stringify({ ...policy, version: 'edited' }))));
const edited = structuredClone(w); edited.events.find((e) => e.type === 'policy_in_force').body.version = '1999-01-01';
const editedRes = await validate(edited, keys.binder_sign_pub, polSha);
const dropped = structuredClone(w); dropped.events = dropped.events.filter((e) => e.type !== 'policy_in_force');
const droppedRes = await validate(dropped, keys.binder_sign_pub, polSha);
const failed = (r) => r.checks.filter(([, p]) => !p).map(([n]) => n).join(', ');

console.log('GET  /origin/policy.json   status, version :', polRes.status, policy.version, '| in_effect:', JSON.stringify(policy.in_effect));
console.log('receipt policy event                       :', pe ? `${pe.body.version} ${pe.body.sha256.slice(0, 16)}… (${pe.body.depth.split(':')[0]})` : 'MISSING');
console.log('valid receipt               ok (want true) :', good.ok, good.ok ? '' : failed(good));
console.log('published policy changed    ok (want F)    :', changedPolicy.ok, '|', failed(changedPolicy));
console.log('policy event edited         ok (want F)    :', editedRes.ok, '|', failed(editedRes));
console.log('policy event removed        ok (want F)    :', droppedRes.ok, '|', failed(droppedRes));

const ok = polRes.status === 200 && !!pe && pe.body.sha256 === polSha && good.ok && !changedPolicy.ok && !editedRes.ok && !droppedRes.ok;
console.log(ok ? '\nSMOKE-ORIGIN OK' : '\nSMOKE-ORIGIN FAILED');
process.exit(ok ? 0 : 1);
