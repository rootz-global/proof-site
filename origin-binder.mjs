// origin-binder.mjs — Proof of Origin (Pillar 1) binder for proof.rootz.global
// Browser-compatible P-256 data wallet: the customer signs the prompt at the source,
// this binder calls the model and mints a signed, prompt-bound wallet the browser validates.
// Pure WebCrypto (Node 18+ global crypto) + global fetch. No external deps.

import { readFileSync, writeFileSync, existsSync } from 'node:fs';

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const randHex = (n) => hex(globalThis.crypto.getRandomValues(new Uint8Array(n)));

// Canonicalization MUST match the browser: JSON.stringify over recursively key-sorted object.
const sortDeep = (v) => Array.isArray(v) ? v.map(sortDeep)
  : (v && typeof v === 'object' ? Object.keys(v).sort().reduce((o, k) => (o[k] = sortDeep(v[k]), o), {}) : v);
const canon = (o) => enc.encode(JSON.stringify(sortDeep(o)));
const sha = async (b) => hex(await subtle.digest('SHA-256', b));

async function importPub(h) {
  return subtle.importKey('raw', unhex(h), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
}

// --- policy in force: the published rules, named by fingerprint in every receipt ---
// The served bytes are the canonical JSON, so anyone can check: curl /origin/policy.json | shasum -a 256
export async function loadPolicy(path, inEffect) {
  const doc = { ...JSON.parse(readFileSync(path, 'utf-8')), in_effect: inEffect };
  const bytes = canon(doc);
  return { doc, bytes, sha256: await sha(bytes), url: '/origin/policy.json' };
}

// --- binder identity (persisted P-256 keypair) ---
export class Binder {
  constructor(priv, pubHex) { this.priv = priv; this.pubHex = pubHex; }

  static async load(path) {
    if (path && existsSync(path)) {
      try {
        const j = JSON.parse(readFileSync(path, 'utf-8'));
        const priv = await subtle.importKey('pkcs8', unhex(j.priv_pkcs8), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
        return new Binder(priv, j.pub_raw);
      } catch (e) { /* fall through to fresh */ }
    }
    const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const pubHex = hex(await subtle.exportKey('raw', kp.publicKey));
    const privPkcs8 = hex(await subtle.exportKey('pkcs8', kp.privateKey));
    if (path) { try { writeFileSync(path, JSON.stringify({ priv_pkcs8: privPkcs8, pub_raw: pubHex }), { mode: 0o600 }); } catch (e) {} }
    return new Binder(kp.privateKey, pubHex);
  }

  async sign(bytes) { return hex(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, this.priv, bytes)); }

  async mint(type, body, role) {
    const ev = { type, body, signer_role: role || 'binder', signer_pub: this.pubHex };
    ev.sig = await this.sign(canon(ev));
    return ev;
  }
}

export async function verifyEvent(ev) {
  const sp = { type: ev.type, body: ev.body, signer_role: ev.signer_role, signer_pub: ev.signer_pub };
  try { return await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, await importPub(ev.signer_pub), unhex(ev.sig), canon(sp)); }
  catch (e) { return false; }
}

async function leaf(ev) { return sha(canon(ev)); }
async function merkle(leaves) {
  if (!leaves.length) return sha(new Uint8Array());
  let lvl = leaves.map(unhex);
  while (lvl.length > 1) {
    const nx = [];
    for (let i = 0; i < lvl.length; i += 2) {
      const a = lvl[i], b = i + 1 < lvl.length ? lvl[i + 1] : lvl[i];
      const c = new Uint8Array(a.length + b.length); c.set(a); c.set(b, a.length);
      nx.push(new Uint8Array(await subtle.digest('SHA-256', c)));
    }
    lvl = nx;
  }
  return hex(lvl[0]);
}

export const MAX_OUTPUT_TOKENS = 1024;

// --- the model call: real Claude if a key is present, else clearly-labeled mock ---
export async function callModel(prompt) {
  const key = process.env.ANTHROPIC_API_KEY;
  const model = process.env.PROOF_MODEL || 'claude-opus-4-8';
  if (!key || process.env.PROOF_MOCK) {
    return { text: `「mock」 You said: ${String(prompt).slice(0, 280)}\n\n(No API key bound to this binder — this is a labeled mock so the proof pipeline is fully exercised. weight_measured=false either way.)`, model: model + ' (MOCK)', real: false };
  }
  try {
    const r = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'x-api-key': key, 'anthropic-version': '2023-06-01', 'content-type': 'application/json' },
      body: JSON.stringify({ model, max_tokens: MAX_OUTPUT_TOKENS, messages: [{ role: 'user', content: String(prompt) }] }),
    });
    const j = await r.json();
    if (!r.ok) return { text: `[model call rejected: ${j?.error?.message || r.status}]`, model: `${model} (error)`, real: false, failed: true };
    const text = (j.content || []).map((b) => b.text || '').join('') || '[empty response]';
    return { text, model: j.model || model, real: true, request_id: j.id };
  } catch (e) {
    return { text: `[model call failed: ${e.message}]`, model: `${model} (error)`, real: false, failed: true };
  }
}

// --- step one: is the signing key authorized? ---
// The prompt carries a key_authorization statement: a personal ID key says "this key may sign prompts
// for me, until then". Same shape as the AWS binder's grants, with a self-created ID instead of a
// company CEO key. Nobody vouches for the ID itself; the receipt says so.
export const MAX_AUTH_DAYS = 366;
const SKEW_MS = 5 * 60 * 1000;
export async function checkAuthority(intent, now = Date.now()) {
  const a = intent && intent.body && intent.body.authorization;
  if (!a || a.type !== 'key_authorization' || !a.body) return { authorized: false, reason: 'no-authorization' };
  const b = a.body;
  const issued = Date.parse(b.issued_at), until = Date.parse(b.until);
  const checks = {
    statement_signature: await verifyEvent(a),
    names_the_signing_key: b.authorized_key === intent.signer_pub,
    scope_includes_sign_prompts: Array.isArray(b.scope) && b.scope.includes('sign-prompts'),
    in_date: Number.isFinite(issued) && Number.isFinite(until) && issued - SKEW_MS <= now && now <= until,
    term_within_limit: Number.isFinite(issued) && Number.isFinite(until) && until - issued <= MAX_AUTH_DAYS * 864e5,
    id_is_not_the_signing_key: a.signer_pub !== intent.signer_pub,
  };
  const failed = Object.keys(checks).filter((k) => !checks[k]);
  return { authorized: failed.length === 0, reason: failed.length ? 'authorization-' + failed.join('+') : null, checks,
    authorized_key: intent.signer_pub, authorized_by: a.signer_pub, id_fingerprint: (await sha(unhex(a.signer_pub))).slice(0, 16),
    scope: b.scope, issued_at: b.issued_at, until: b.until };
}

// --- the binder pipeline: verify intent -> check authority -> call model -> mint signed wallet ---
export async function infer(intent, binder, policy) {
  if (!intent || !intent.body) return { error: 'no-intent' };
  if (!(await verifyEvent(intent))) return { error: 'bad-customer-signature' };
  const prompt = intent.body.prompt;
  const ph = intent.body.prompt_hash;
  if (typeof prompt !== 'string') return { error: 'no-prompt' };
  if ((await sha(enc.encode(prompt))) !== ph) return { error: 'prompt-hash-mismatch' };
  const auth = await checkAuthority(intent);
  if (!auth.authorized) return { error: 'unauthorized-key', reason: auth.reason };

  const m = await callModel(prompt);
  // No answer, no receipt: a failed model call is reported as a failure, never signed as an answer.
  if (m.failed) return { error: 'model-unavailable', detail: m.text };
  const outHash = await sha(enc.encode(m.text));

  const events = [
    await binder.mint('signer_authority', {
      authorized: auth.authorized, checks: auth.checks, authorized_key: auth.authorized_key, authorized_by: auth.authorized_by,
      id_fingerprint: auth.id_fingerprint, scope: auth.scope, issued_at: auth.issued_at, until: auth.until,
      depth: 'self-created personal ID: the ID key signed a dated authorization for the signing key; nobody else vouches for the ID, and it is not anchored on-chain',
    }, 'binder'),
    await binder.mint('materials', {
      prompt_sha256: ph, system_prompt: null, context: [], tools: [],
      note: 'The model received your prompt and nothing else: no system prompt, no context documents, no tools.',
    }, 'binder'),
    await binder.mint('processor_attestation', { tee: 'mock', measurement: 'no-hardware-in-this-demo', note: 'swap for TDX/SEV + nvtrust on GCP A3' }, 'processor'),
    await binder.mint('model_identity', {
      model: m.model,
      measurement: {
        method: m.real ? 'api-assertion over authenticated TLS to api.anthropic.com' : 'none (mock — no key bound)',
        verified: m.real ? ['tls:api.anthropic.com', 'response.model', 'request_id'] : [],
        level: m.real ? 'L1 · attested transport' : 'L0 · none (mock)',
        measured_at: new Date().toISOString(),
      },
      weight_measured: false,
      request_id: m.request_id || null,
    }, 'model'),
    ...(policy ? [await binder.mint('policy_in_force', {
      id: policy.doc.id, version: policy.doc.version, sha256: policy.sha256, url: policy.url,
      depth: 'asserted: the binder states it ran under this policy; nothing outside the binder measures that',
    }, 'binder')] : []),
    await binder.mint('output', { prompt_hash: ph, output_hash: outHash }, 'binder'),
  ];

  const leaves = [await leaf(intent)];
  for (const e of events) leaves.push(await leaf(e));
  const root = await merkle(leaves);

  const wallet = {
    wallet_id: 'w_' + randHex(12),
    genesis: intent,
    events,
    merkle_root: root,
    anchor: { chain: 'mock', tx: '0x' + randHex(32), note: 'demo anchor — real chain anchor is the rollup step' },
    binder_pub: binder.pubHex,
  };
  wallet.sig = await binder.sign(canon(wallet));
  return { output: m.text, real: m.real, wallet };
}

// --- validator (same checks the browser runs) — used by the local test ---
export async function validate(w, binderPubHex, policySha) {
  const checks = [];
  const chk = (n, c) => { checks.push([n, !!c]); return !!c; };
  chk('genesis_customer_signature', await verifyEvent(w.genesis));
  const evs = {};
  for (const e of w.events) { evs[e.type] = e; chk('event_sig:' + e.type, await verifyEvent(e)); }
  const ws = { wallet_id: w.wallet_id, genesis: w.genesis, events: w.events, merkle_root: w.merkle_root, anchor: w.anchor, binder_pub: w.binder_pub };
  chk('binder_wallet_signature', await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, await importPub(w.binder_pub), unhex(w.sig), canon(ws)).catch(() => false));
  const leaves = [await leaf(w.genesis)]; for (const e of w.events) leaves.push(await leaf(e));
  chk('merkle_root_integrity', (await merkle(leaves)) === w.merkle_root);
  chk('binder_key_matches_pubkeys', w.binder_pub === binderPubHex);
  chk('model_identity_present', !!evs.model_identity);
  chk('output_bound_to_prompt', evs.output && evs.output.body.prompt_hash === w.genesis.body.prompt_hash);
  chk('policy_in_force_present', !!evs.policy_in_force);
  const au = w.genesis.body && w.genesis.body.authorization;
  chk('key_authorized_by_your_id', !!(evs.signer_authority && evs.signer_authority.body.authorized && au && await verifyEvent(au)
    && evs.signer_authority.body.authorized_key === w.genesis.signer_pub && evs.signer_authority.body.authorized_by === au.signer_pub
    && au.body.authorized_key === w.genesis.signer_pub));
  chk('materials_listed', !!(evs.materials && evs.materials.body.prompt_sha256 === w.genesis.body.prompt_hash));
  if (policySha) chk('policy_matches_published', evs.policy_in_force && evs.policy_in_force.body.sha256 === policySha);
  chk('anchored', !!(w.anchor && w.anchor.tx));
  return { ok: checks.every((c) => c[1]), checks };
}
