import { createServer } from 'node:http';
import { readFileSync, writeFileSync, appendFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { Binder, infer as binderInfer, callModel as binderCallModel, loadPolicy, MAX_OUTPUT_TOKENS } from './origin-binder.mjs';
import { buildManifest, assemble, historyRoot, sessionAppend, sessionGet, sessionEnd, DEMO_SYSTEM, DEMO_TOOLS } from './manifest-service.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PORT = process.env.PORT || 3070;
const HITS_LOG = join(__dirname, 'hits.jsonl');

// Load .env from the app dir (e.g. ANTHROPIC_API_KEY) if present — values are never logged.
try {
  const envPath = join(__dirname, '.env');
  if (existsSync(envPath)) {
    for (const line of readFileSync(envPath, 'utf-8').split('\n')) {
      const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*)\s*$/);
      if (m && !process.env[m[1]]) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
    }
  }
} catch (e) { /* ignore */ }

// --- Signed MCP: vendored capability (CJS) loaded into this ESM server ---
const require = createRequire(import.meta.url);
const S = require('./sign-mcp.cjs');
const KEYS_PATH = join(__dirname, 'proof-mcp-keys.json');
const PROOF_ISS = 'proof.rootz.global';
const PROOF_KID = 'proof-2026a';
const PROOF_CORPID = '0xD36AAf65a91bB7dc69942cF6B6d1dBa4Ef171664';

const pqOk = await S.initPqProvider().catch(() => false); // activates @rootz/pq-crypto ML-DSA-65 if present
let mcpKeyset;
if (existsSync(KEYS_PATH)) {
  mcpKeyset = JSON.parse(readFileSync(KEYS_PATH, 'utf-8'));
} else {
  const algs = ['ed25519', 'ecdsa-p256'];
  if (pqOk) algs.push('ml-dsa-65');
  mcpKeyset = S.generateKeyset({ iss: PROOF_ISS, kid: PROOF_KID, corpid: PROOF_CORPID, algs });
  try { writeFileSync(KEYS_PATH, JSON.stringify(mcpKeyset), { mode: 0o600 }); } catch (e) {}
}
const mcpResolver = S.resolverFromKeyset(mcpKeyset);
const signedMcpHtml = existsSync(join(__dirname, 'signed-mcp.html')) ? readFileSync(join(__dirname, 'signed-mcp.html'), 'utf-8') : null;

function readJsonBody(req, res, cb) {
  let body = '';
  req.on('data', (c) => { body += c; if (body.length > 1e6) req.destroy(); });
  req.on('end', () => { try { cb(JSON.parse(body || '{}')); } catch (e) { res.writeHead(400, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ error: 'bad-json' })); } });
}
const _jwksCache = new Map(); // iss -> { doc, exp }
async function fetchIssuerJwks(iss) {
  const c = _jwksCache.get(iss);
  if (c && c.exp > Date.now()) return c.doc;
  try {
    const ctl = AbortSignal.timeout ? AbortSignal.timeout(4000) : undefined;
    const r = await fetch(`https://${iss}/.well-known/mcp-jwks.json`, { signal: ctl });
    if (!r.ok) return null;
    const doc = await r.json();
    _jwksCache.set(iss, { doc, exp: Date.now() + 600000 });
    return doc;
  } catch (e) { return null; }
}
function sampleSignedResponse() {
  const result = { content: [{ type: 'text', text: 'This MCP response is signed by proof.rootz.global. Its origin, integrity, and freshness are provable independent of transport.' }] };
  const env = S.sign(result, { keyset: mcpKeyset, ctx: { method: 'tools/call', tool: 'demo', aud: PROOF_ISS } });
  return { object: result, envelope: env };
}

// Load static files
const loadFile = (name) => {
  const path = join(__dirname, name);
  return existsSync(path) ? readFileSync(path, 'utf-8') : null;
};

const indexHtml = loadFile('index.html');
const techHtml = loadFile('tech.html');
const tourHtml = loadFile('tour.html');
const routerTourHtml = loadFile('router-tour.html');
const complianceHtml = loadFile('compliance.html');
// Evidence maps: one status per requirement, same format as /compliance.
const MAP_PAGES = {
  '/nist-agent-identity': loadFile('nist-agent-identity.html'),
  '/eu-ai-act-and-iso-42001': loadFile('eu-ai-act-and-iso-42001.html'),
};
const wellKnownAi = loadFile('well-known-ai.json');
const sitemapXml = loadFile('sitemap.xml');
const llmsTxt = loadFile('llms.txt');
const knowledgeJson = loadFile('knowledge.json');
const feedJson = loadFile('feed.json');
const aiMd = loadFile('ai.md');
const originHtml = loadFile('origin.html');
const measuredAiHtml = loadFile('measured-ai.html');
const manifestHtml = loadFile('manifest.html');
const NOT_FOUND_HTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>Not found | proof.rootz.global</title><style>body{font:16px/1.6 system-ui,sans-serif;max-width:640px;margin:4rem auto;padding:0 1rem;color:#1e1b4b}a{color:#4f46e5}</style></head><body><h1>Not found</h1><p>There is no page at this address on proof.rootz.global.</p><ul><li><a href="/">Home: agentic message security</a></li><li><a href="/signed-mcp">Signed MCP</a></li><li><a href="/origin">Proof of Origin demo</a></li><li><a href="/compliance">Five Eyes and NSA mapping</a></li><li><a href="/nist-agent-identity">NIST agent identity tenets</a></li><li><a href="/eu-ai-act-and-iso-42001">EU AI Act and ISO 42001</a></li><li><a href="/measured-ai">Measured AI</a></li><li><a href="/ai.md">Brief for AI agents (ai.md)</a> &middot; <a href="/.well-known/ai">/.well-known/ai</a></li></ul></body></html>`;

// --- Proof of Origin (Pillar 1) binder: persisted P-256 identity + model call ---
const BINDER = await Binder.load(join(__dirname, '.binder_keys.json'));
const PROOF_MODEL = process.env.PROOF_MODEL || 'claude-opus-4-8';
const REAL_CLAUDE = !!process.env.ANTHROPIC_API_KEY && !process.env.PROOF_MOCK;

// --- Demo guardrail: per-IP daily cap + email/feedback gate (protects the open Claude link) ---
const DEMO_MSG_LIMIT = +(process.env.DEMO_MSG_LIMIT || 4);
const DEMO_GLOBAL_LIMIT = +(process.env.DEMO_GLOBAL_LIMIT || 300);
const USAGE_PATH = join(__dirname, 'demo-usage.json');
const LEADS_PATH = join(__dirname, 'demo-leads.jsonl');
const demoDay = () => new Date().toISOString().slice(0, 10);
let usage = { date: demoDay(), total: 0, ips: {} };
try { if (existsSync(USAGE_PATH)) { const u = JSON.parse(readFileSync(USAGE_PATH, 'utf-8')); if (u && u.date === demoDay()) usage = u; } } catch (e) {}
const saveUsage = () => { try { writeFileSync(USAGE_PATH, JSON.stringify(usage)); } catch (e) {} };
const rollDay = () => { if (usage.date !== demoDay()) { usage = { date: demoDay(), total: 0, ips: {} }; saveUsage(); } };
const clientIp = (req) => {
  // Trust ONLY the last hop: nginx appends the real client IP on the right ($proxy_add_x_forwarded_for).
  // The leftmost X-Forwarded-For values are client-supplied and must NOT be trusted for rate limiting.
  const xff = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
  return xff.length ? xff[xff.length - 1] : (req.socket.remoteAddress || 'unknown');
};
const POLICY = await loadPolicy(join(__dirname, 'origin-policy.json'), {
  model: PROOF_MODEL, model_mode: REAL_CLAUDE ? 'real' : 'mock', max_output_tokens: MAX_OUTPUT_TOKENS,
  per_ip_daily_limit: DEMO_MSG_LIMIT, global_daily_limit: DEMO_GLOBAL_LIMIT,
});
const emailOk = (e) => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e);

// --- Analytics: simple hit logging ---

function logHit(req, page, extra) {
  const entry = {
    ts: new Date().toISOString(),
    page: page || req.url,
    ip: req.headers['x-forwarded-for'] || req.socket.remoteAddress || '',
    ua: req.headers['user-agent'] || '',
    ref: req.headers['referer'] || '',
    ...(req.rawUrl ? { query: req.rawUrl.slice(req.rawUrl.indexOf('?')) } : {}),
    ...extra
  };
  try {
    appendFileSync(HITS_LOG, JSON.stringify(entry) + '\n');
  } catch (e) { /* ignore write errors */ }
}

function isBot(ua) {
  if (!ua) return false;
  const bots = /bot|crawl|spider|slurp|GPTBot|Claude|Anthropic|Google|Bing|Perplexity|ChatGPT|cohere|ai2|applebot/i;
  return bots.test(ua);
}

// --- Request handler ---

const server = createServer((req, res) => {
  const ua = req.headers['user-agent'] || '';
  const bot = isBot(ua);

  // Route on the path alone: /tour?src=linkedin is /tour. The query is kept for the hit log.
  // /stats reads its key from the query, so it is left as it was.
  {
    const qi = req.url.indexOf('?');
    const p = qi === -1 ? req.url : req.url.slice(0, qi);
    if (qi !== -1 && p !== '/stats' && p !== '/stats/') { req.rawUrl = req.url; req.url = p || '/'; }
  }

  // Analytics beacon endpoint
  if (req.method === 'POST' && req.url === '/hit') {
    let body = '';
    req.on('data', c => { body += c; if (body.length > 2048) req.destroy(); });
    req.on('end', () => {
      try {
        const data = JSON.parse(body);
        logHit(req, data.p, { referrer: data.r, width: data.w, beacon: true });
      } catch (e) { /* ignore bad payloads */ }
      res.writeHead(204);
      res.end();
    });
    return;
  }

  // Analytics stats (protected — only from localhost or with key)
  if (req.url === '/stats' || req.url === '/stats/') {
    const isLocal = req.socket.remoteAddress === '127.0.0.1' || req.socket.remoteAddress === '::1';
    const hasKey = req.url.includes('key=' + (process.env.STATS_KEY || 'rootz2026'));
    if (!isLocal && !hasKey) {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end('Forbidden');
      return;
    }
    try {
      const lines = existsSync(HITS_LOG) ? readFileSync(HITS_LOG, 'utf-8').trim().split('\n') : [];
      const hits = lines.map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
      const last24h = hits.filter(h => new Date(h.ts) > new Date(Date.now() - 86400000));
      const pages = {};
      const bots = {};
      last24h.forEach(h => {
        pages[h.page] = (pages[h.page] || 0) + 1;
        if (isBot(h.ua)) {
          const name = h.ua.match(/GPTBot|Claude|Anthropic|Google|Bing|Perplexity|ChatGPT|cohere|applebot|bot/i)?.[0] || 'other';
          bots[name] = (bots[name] || 0) + 1;
        }
      });
      const stats = {
        total: hits.length,
        last24h: last24h.length,
        pages,
        bots,
        lastHit: hits.length > 0 ? hits[hits.length - 1] : null
      };
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(stats, null, 2));
    } catch (e) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ total: 0, error: e.message }));
    }
    return;
  }

  // --- Signed MCP: verifier + key discovery (CORS-enabled, opt-in) ---

  // CORS preflight for the public verifier
  if (req.method === 'OPTIONS' && (req.url === '/verify' || req.url === '/sign-demo')) {
    res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'POST, GET, OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type' });
    res.end();
    return;
  }

  // JWKS — public verification keys (DKIM-style discovery, HTTPS path)
  if (req.url === '/.well-known/mcp-jwks.json') {
    logHit(req, req.url, { bot });
    res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'public, max-age=3600' });
    res.end(JSON.stringify(S.jwks(mcpKeyset), null, 2));
    return;
  }

  // Grab a freshly-signed sample response to paste into /verify
  if (req.url === '/sign-demo') {
    logHit(req, req.url, { bot });
    res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
    res.end(JSON.stringify(sampleSignedResponse(), null, 2));
    return;
  }

  // Public verifier — POST { object, envelope } -> { valid, reasons, algs }
  // Resolves keys for proof's own keyset, OR fetches the issuer's published JWKS
  // (restricted to *.rootz.global to prevent SSRF; cached 10 min).
  // GET /verify: tell an agent (or a person) how to use the verifier instead of serving the home page.
  if ((req.method === 'GET' || req.method === 'HEAD') && (req.url === '/verify' || req.url === '/verify/')) {
    logHit(req, '/verify', { bot });
    res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'public, max-age=3600' });
    res.end(JSON.stringify({
      endpoint: 'https://proof.rootz.global/verify',
      method: 'POST',
      contentType: 'application/json',
      body: { object: '<the signed MCP result>', envelope: '<its _meta["rootz.global/sig"] envelope>' },
      returns: '{ valid, reasons, algs, resolvedVia }',
      sample: 'https://proof.rootz.global/sign-demo (a freshly signed object + envelope to paste in)',
      keys: 'https://proof.rootz.global/.well-known/mcp-jwks.json',
      issuers: 'Resolves proof.rootz.global keys, or the published JWKS of any *.rootz.global issuer.',
      explainer: 'https://proof.rootz.global/signed-mcp'
    }, null, 2));
    return;
  }

  if (req.method === 'POST' && req.url === '/verify') {
    readJsonBody(req, res, async (data) => {
      logHit(req, '/verify', { bot });
      const { object, envelope } = data || {};
      const send = (obj) => { res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }); res.end(JSON.stringify(obj, null, 2)); };
      if (!object || !envelope) { res.writeHead(400, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }); res.end(JSON.stringify({ error: 'send { object, envelope }' })); return; }
      try {
        let resolver = mcpResolver;
        const iss = envelope.iss;
        if (iss && iss !== PROOF_ISS) {
          if (!/^[a-z0-9.-]+\.rootz\.global$/i.test(iss)) { send({ valid: false, reasons: ['issuer-not-allowed:' + iss], algs: {}, note: 'This verifier only resolves keys for *.rootz.global issuers.' }); return; }
          const jwksDoc = await fetchIssuerJwks(iss);
          if (!jwksDoc) { send({ valid: false, reasons: ['jwks-unreachable:' + iss], algs: {} }); return; }
          resolver = S.resolverFromJwks(jwksDoc, envelope.kid);
        }
        const out = S.verify(object, envelope, { keyResolver: resolver });
        out.resolvedVia = (iss && iss !== PROOF_ISS) ? `https://${iss}/.well-known/mcp-jwks.json` : `local (${PROOF_ISS})`;
        send(out);
      } catch (e) { send({ valid: false, reasons: ['verify-error:' + e.message], algs: {} }); }
    });
    return;
  }

  // --- Proof of Origin (Pillar 1): binder public key + infer ---
  if (req.url === '/api/pubkeys') {
    res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ binder_sign_pub: BINDER.pubHex, real_claude: REAL_CLAUDE, model: REAL_CLAUDE ? PROOF_MODEL : null }));
    return;
  }
  if (req.url === '/origin/policy.json') {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' });
    res.end(Buffer.from(POLICY.bytes));
    return;
  }
  if (req.method === 'POST' && req.url === '/api/infer') {
    readJsonBody(req, res, async (data) => {
      logHit(req, '/api/infer', { bot });
      const send = (obj) => { res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(obj)); };
      rollDay();
      const ip = clientIp(req);
      const used = usage.ips[ip] || 0;
      if (usage.total >= DEMO_GLOBAL_LIMIT) { send({ gate: 'global', message: "The public demo has reached today's global limit. Leave your email below and it reopens tomorrow — or reach us at discover@rootz.global for full access." }); return; }
      if (used >= DEMO_MSG_LIMIT) { send({ gate: 'email', used, limit: DEMO_MSG_LIMIT, message: `You've used your ${DEMO_MSG_LIMIT} demo messages for today. Leave your email + a quick note and you can pick it back up tomorrow.` }); return; }
      try {
        const out = await binderInfer(data && data.intent, BINDER, POLICY);
        if (!out.error) { usage.ips[ip] = used + 1; usage.total += 1; saveUsage(); out.remaining = Math.max(0, DEMO_MSG_LIMIT - usage.ips[ip]); }
        send(out);
      } catch (e) { send({ error: 'binder-error:' + e.message }); }
    });
    return;
  }

  // Demo lead capture (email + feedback at the gate)
  if (req.method === 'POST' && req.url === '/api/feedback') {
    readJsonBody(req, res, (data) => {
      const send = (obj) => { res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }); res.end(JSON.stringify(obj)); };
      const email = String((data && data.email) || '').trim().slice(0, 200);
      const feedback = String((data && data.feedback) || '').slice(0, 2000);
      if (!emailOk(email)) { send({ ok: false, error: 'invalid-email' }); return; }
      try { appendFileSync(LEADS_PATH, JSON.stringify({ ts: new Date().toISOString(), ip: clientIp(req), date: demoDay(), email, feedback }) + '\n'); } catch (e) {}
      send({ ok: true });
    });
    return;
  }

  // --- Signed Manifest of Hashes (DESIGN §3.9): build, recover, end/disposition ---
  if (req.method === 'POST' && req.url === '/api/manifest') {
    readJsonBody(req, res, async (data) => {
      logHit(req, '/api/manifest', { bot });
      const send = (obj) => { res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(obj)); };
      rollDay();
      const ip = clientIp(req);
      const used = usage.ips[ip] || 0;
      if (usage.total >= DEMO_GLOBAL_LIMIT) { send({ gate: 'global', message: "The public demo has reached today's global limit. Reach us at discover@rootz.global for full access." }); return; }
      if (used >= DEMO_MSG_LIMIT) { send({ gate: 'email', message: `You've used your ${DEMO_MSG_LIMIT} demo messages for today.` }); return; }
      try {
        const session_id = String((data && data.session_id) || ('s_' + Math.random().toString(16).slice(2, 12)));
        const prompt = String((data && data.prompt) || '');
        const context = Array.isArray(data && data.context) ? data.context.slice(0, 4).map((c) => ({ ref: String(c.ref || 'doc').slice(0, 60), text: String(c.text || '').slice(0, 4000) })) : [];
        if (!prompt) { send({ error: 'no-prompt' }); return; }
        const m = await binderCallModel(assemble(prompt, context));
        // No answer, no manifest: a failed model call is never signed as an answer.
        if (m.failed) { send({ error: 'The model is unavailable right now, so there is no answer and nothing was signed. Please try again later.' }); return; }
        const { object, manifest_root } = buildManifest({ session_id, prompt, context, model: m.model, output: m.text, history_root: historyRoot(session_id) });
        const envelope = S.sign(object, { keyset: mcpKeyset, ctx: { method: 'manifest', session: session_id, aud: PROOF_ISS } });
        const s = sessionAppend(session_id, { root: manifest_root, prompt_hash: object.prompt_hash, output_hash: object.output_hash, ts: object.ts }, data && data.disposition, data && data.email);
        usage.ips[ip] = used + 1; usage.total += 1; saveUsage();
        send({ object, envelope, manifest_root, output: m.text, real: m.real, remaining: Math.max(0, DEMO_MSG_LIMIT - usage.ips[ip]),
          preimages: { system: DEMO_SYSTEM, tools: DEMO_TOOLS, context, prompt, output: m.text },
          session: { id: session_id, count: s.entries.length, running_root: s.running_root, disposition: s.disposition } });
      } catch (e) { send({ error: 'manifest-error:' + e.message }); }
    });
    return;
  }
  if (req.method === 'GET' && req.url.startsWith('/api/manifest/session/')) {
    const id = decodeURIComponent(req.url.slice('/api/manifest/session/'.length));
    const s = sessionGet(id);
    res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(s ? { session_id: id, messages: s.entries.length, running_root: s.running_root, disposition: s.disposition, ended: s.ended || null, entries: s.entries } : { error: 'not-found-or-expired', session_id: id }));
    return;
  }
  if (req.method === 'POST' && req.url === '/api/manifest/end') {
    readJsonBody(req, res, (data) => {
      const send = (o) => { res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(o)); };
      const id = String((data && data.session_id) || '');
      const disp = String((data && data.disposition) || 'hold');
      if (disp === 'email' && !emailOk(String((data && data.email) || ''))) { send({ ok: false, error: 'invalid-email' }); return; }
      const r = sessionEnd(id, disp, data && data.email);
      if (r.ok && (disp === 'email' || disp === 'wallet')) { try { appendFileSync(join(__dirname, 'demo-manifests.jsonl'), JSON.stringify({ ts: new Date().toISOString(), ip: clientIp(req), session_id: id, disposition: disp, running_root: r.running_root, email: (data && data.email) || null }) + '\n'); } catch (e) {} }
      send(r);
    });
    return;
  }
  if (req.url === '/manifest' || req.url === '/manifest/' || req.url === '/manifest.html') {
    logHit(req, req.url, { bot });
    if (manifestHtml) { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=600' }); res.end(manifestHtml); }
    else { res.writeHead(404, { 'Content-Type': 'text/plain' }); res.end('manifest.html not built'); }
    return;
  }

  // Proof of Origin demo page
  if (req.url === '/origin' || req.url === '/origin/' || req.url === '/origin.html') {
    logHit(req, req.url, { bot });
    if (originHtml) { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=600' }); res.end(originHtml); }
    else { res.writeHead(404, { 'Content-Type': 'text/plain' }); res.end('origin.html not built'); }
    return;
  }

  if (req.url === '/measured-ai' || req.url === '/measured-ai/' || req.url === '/measured-ai.html') {
    logHit(req, req.url, { bot });
    if (measuredAiHtml) { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=3600' }); res.end(measuredAiHtml); }
    else { res.writeHead(404, { 'Content-Type': 'text/plain' }); res.end('measured-ai.html not built'); }
    return;
  }

  // Explainer page
  if (req.url === '/signed-mcp' || req.url === '/signed-mcp/' || req.url === '/signed-mcp.html') {
    logHit(req, req.url, { bot });
    if (signedMcpHtml) { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=3600' }); res.end(signedMcpHtml); }
    else { res.writeHead(404, { 'Content-Type': 'text/plain' }); res.end('signed-mcp.html not built'); }
    return;
  }

  // Log every page view
  logHit(req, req.url, { bot });

  // --- Static routes ---

  // AI Discovery Standard
  if (req.url === '/.well-known/ai' || req.url === '/.well-known/ai/') {
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'public, max-age=3600',
    });
    res.end(wellKnownAi);
    return;
  }

  // Knowledge base (Tier 2)
  if (req.url === '/.well-known/ai/knowledge' || req.url === '/.well-known/ai/knowledge/') {
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'public, max-age=3600',
    });
    res.end(knowledgeJson);
    return;
  }

  // AI Feed (Tier 3)
  if (req.url === '/.well-known/ai/feed' || req.url === '/.well-known/ai/feed/') {
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'public, max-age=3600',
    });
    res.end(feedJson);
    return;
  }

  // Sitemap
  if (req.url === '/sitemap.xml') {
    res.writeHead(200, { 'Content-Type': 'application/xml', 'Cache-Control': 'public, max-age=86400' });
    res.end(sitemapXml);
    return;
  }

  // LLMs.txt
  if (req.url === '/llms.txt') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'public, max-age=3600' });
    res.end(llmsTxt);
    return;
  }

  // AI brief (Markdown) — the human-readable-for-AI source of record, organized by pillar
  if (req.url === '/ai.md' || req.url === '/ai.md/') {
    res.writeHead(aiMd ? 200 : 404, { 'Content-Type': 'text/markdown; charset=utf-8', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'public, max-age=3600' });
    res.end(aiMd || '# ai.md not built\n');
    return;
  }

  // AI brief (JSON) — friendly alias for /.well-known/ai
  if (req.url === '/ai.json' || req.url === '/ai.json/') {
    res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*', 'Cache-Control': 'public, max-age=3600' });
    res.end(wellKnownAi);
    return;
  }

  // Robots.txt
  if (req.url === '/robots.txt') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('User-agent: *\nAllow: /\nSitemap: https://proof.rootz.global/sitemap.xml\n');
    return;
  }

  // Tech page
  if (req.url === '/tech' || req.url === '/tech/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=3600' });
    res.end(techHtml);
    return;
  }

  // Tour page
  if (req.url === '/tour' || req.url === '/tour/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=3600' });
    res.end(tourHtml);
    return;
  }

  // Router tour page
  if (req.url === '/router' || req.url === '/router/' || req.url === '/router-tour' || req.url === '/router-tour/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=3600' });
    res.end(routerTourHtml);
    return;
  }

  // Compliance demo page
  if (req.url === '/compliance' || req.url === '/compliance/') {
    if (complianceHtml) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=3600' });
      res.end(complianceHtml);
    } else {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(indexHtml); // fallback to index until compliance.html is built
    }
    return;
  }

  // NIST and EU AI Act / ISO 42001 evidence maps
  const mapPage = MAP_PAGES[req.url.replace(/\/$/, '')];
  if (mapPage && (req.method === 'GET' || req.method === 'HEAD')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=3600' });
    res.end(req.method === 'HEAD' ? undefined : mapPage);
    return;
  }

  // Health check
  if (req.url === '/health') {
    const hitCount = existsSync(HITS_LOG) ? readFileSync(HITS_LOG, 'utf-8').trim().split('\n').length : 0;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      status: 'ok',
      service: 'proof.rootz.global',
      version: '2.0.0',
      updated: '2026-05-26',
      pages: ['/', '/tour', '/tech', '/router', '/compliance'],
      hits: hitCount,
      features: ['five-eyes-alignment', 'patent-us-2025-0112783', 'post-quantum', 'compliance-demo', 'analytics']
    }));
    return;
  }

  // Home
  if (req.url === '/' || req.url === '/index.html') {
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'public, max-age=3600',
    });
    res.end(indexHtml);
    return;
  }

  // Anything else is a real 404. Serving the home page with a 200 told agents that guessed
  // URLs (/nist, /about, /evidence...) existed and all said the same thing.
  res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'public, max-age=600' });
  res.end(NOT_FOUND_HTML);
});

server.listen(PORT, () => {
  console.log(`proof.rootz.global v2.0.0 running on port ${PORT}`);
  console.log(`  Pages: / /tour /tech /router /compliance`);
  console.log(`  Analytics: /hit (beacon) /stats (dashboard)`);
  console.log(`  Discovery: /.well-known/ai`);
});
