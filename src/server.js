'use strict';
// The Oberig gateway. Listens on 127.0.0.1 only and sends every model request to the
// configured provider and nowhere else, after checking the enclave, shielding and masking.
// It contacts Solana only on POST /_oberig/prove, when you ask it to have an answer checked.

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');
const { VERSION, COMMAND } = require('./config.js');
const M = require('./mask.js');
const Shield = require('./shield.js');
const T = require('./translate.js');
const RS = require('./responses.js');
const S = require('./streams.js');
const V = require('./verify.js');
const R = require('./receipt.js');
const Merkle = require('./solana/merkle.js');
const W = require('./solana/wire.js');
const P = require('./solana/prove.js');
const { CLUSTERS, cluster, connect } = require('./solana/rpc.js');
const { report: proofReport } = require('./commands/prove.js');

const HEX64 = /^[0-9a-f]{64}$/;
const MAX_ANCHORS = 50;
const MAX_LEAVES = 5000;

/** A base58 text that decodes to exactly `length` bytes: an address has 32, a transaction signature 64. */
function isBase58(text, length) {
  try { return typeof text === 'string' && text.length <= 88 && W.b58decode(text, length).length === length; } catch { return false; }
}

/**
 * Checks an anchor reported by "oberig anchor --send" before the dashboard shows it: every
 * field must have the expected shape, and the leaves must hash to the root. The explorer
 * link is built here, never taken from the request.
 */
function validAnchor(b) {
  if (!b || typeof b !== 'object') return 'JSON object expected';
  if (typeof b.network !== 'string' || !Object.hasOwn(CLUSTERS, b.network)) return 'network must be mainnet or devnet';
  if (!isBase58(b.payer, 32)) return 'payer must be a Solana address';
  if (typeof b.root !== 'string' || !HEX64.test(b.root)) return 'root must be 64 hex characters';
  if (!Array.isArray(b.leaves) || !b.leaves.length || b.leaves.length > MAX_LEAVES || !b.leaves.every((h) => typeof h === 'string' && HEX64.test(h))) return 'leaves must be receipt hashes';
  if (new Set(b.leaves).size !== b.leaves.length) return 'leaves must be unique';
  if (!isBase58(b.tx, 64)) return 'tx must be a Solana transaction signature';
  if (b.slot != null && !(Number.isSafeInteger(b.slot) && b.slot > 0)) return 'slot must be a slot number';
  if (Merkle.root(b.leaves).toString('hex') !== b.root) return 'the leaves do not give this root';
  return null;
}

/** What a proof needs from a receipt, or null. Solana checks Ed25519 signatures, so only those qualify. */
function proofOf(rec) {
  const s = rec.signature || {};
  if (s.status !== 'verified' || s.algo !== 'ed25519') return null;
  return { text: s.text, signature: s.signature, signer: s.signer, algo: s.algo, provider: rec.provider };
}

const FILES = {
  '/': [path.join(__dirname, '..', 'dashboard', 'index.html'), 'text/html; charset=utf-8'],
  '/_oberig/seal.js': [path.join(__dirname, 'seal.js'), 'text/javascript; charset=utf-8'],
  '/_oberig/stitch.js': [path.join(__dirname, 'stitch.js'), 'text/javascript; charset=utf-8'],
  '/_oberig/wire.js': [path.join(__dirname, 'solana', 'wire.js'), 'text/javascript; charset=utf-8'],
  '/_oberig/cloth.js': [path.join(__dirname, 'solana', 'cloth.js'), 'text/javascript; charset=utf-8'],
};
const MAX_BODY = 32 * 1024 * 1024;
const ALLOWED_HOST = /^(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?$/i;
const SECURITY_HEADERS = { 'x-content-type-options': 'nosniff', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' };
const CSP = "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');

function sendJSON(res, status, obj, extra = {}) {
  if (res.headersSent) { try { res.end(); } catch { /* closed */ } return; }
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', ...SECURITY_HEADERS, ...extra });
  res.end(JSON.stringify(obj));
}

function errorBody(route, status, message) {
  if (route === 'messages') {
    const type = status === 401 ? 'authentication_error' : status === 400 ? 'invalid_request_error' : status === 429 ? 'rate_limit_error' : status === 503 ? 'overloaded_error' : 'api_error';
    return { type: 'error', error: { type, message } };
  }
  if (route === 'responses') return { error: { message, type: 'oberig_error', code: RS.errorCode(status, message) } };
  return { error: { message, type: 'oberig_error', code: status } };
}

function sseHead(res) {
  res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-cache', connection: 'keep-alive', 'x-content-type-options': 'nosniff' });
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > MAX_BODY) throw Object.assign(new Error('request body too large'), { status: 413 });
    chunks.push(c);
  }
  return Buffer.concat(chunks);
}

/** The reason in a receipt: our own words. What a provider answers could repeat a part of the prompt. */
const ownWords = (message) => message.replace(/^Oberig: /, '').replace(/( returned \d+): .*/s, '$1').slice(0, 200);

function detectClient(headers, route) {
  const ua = String(headers['user-agent'] || '').toLowerCase();
  if (ua.includes('claude-cli') || ua.includes('claude-code') || ua.includes('claude code')) return 'claude-code';
  if (ua.includes('codex')) return 'codex';
  if (ua.includes('opencode')) return 'opencode';
  return route === 'messages' ? 'anthropic-client' : 'openai-client';
}

/** Applies the shield to tool results (all rules) and user text (hidden-content rules). */
function shieldBody(body, route, mode) {
  const result = { body, stopped: 0, rules: new Set(), prints: [] };
  if (mode === 'off' || !body || !Array.isArray(body.messages)) return result;
  const block = mode === 'block';
  const scanText = (text, scope) => {
    if (typeof text !== 'string' || text.length < 4) return text;
    const r = Shield.scan(text, { scope, mode: block ? 'block' : 'warn' });
    if (!r.count) return text;
    result.stopped += r.count;
    for (const f of r.findings) {
      result.rules.add(f.rule);
      result.prints.push(sha256(f.rule + '\u0000' + text.slice(f.start, f.end)));
    }
    return block ? r.clean : text;
  };
  // Text blocks that follow each other reach the model as one text, joined by a line break. So they are read that way
  // too, after each block was read alone: an order cut in two at a block boundary is still an order. What this finds
  // is counted, and in block mode the run of blocks becomes one cleaned block that keeps the last block's fields.
  const isText = (b) => !!b && typeof b === 'object' && b.type === 'text' && typeof b.text === 'string';
  const scanRuns = (blocks, scope) => {
    const out = [];
    for (let i = 0; i < blocks.length;) {
      let j = i;
      while (j < blocks.length && isText(blocks[j])) j++;
      if (j - i < 2) { out.push(blocks[i]); i = Math.max(i + 1, j); continue; }
      const run = blocks.slice(i, j);
      const joined = run.map((b) => b.text).join('\n');
      const text = scanText(joined, scope);
      if (text === joined) out.push(...run);
      else out.push({ ...run[run.length - 1], text });
      i = j;
    }
    return out;
  };
  const scanContent = (content, scope) => {
    if (typeof content === 'string') return scanText(content, scope);
    if (!Array.isArray(content)) return content;
    return scanRuns(content.map((b) => {
      if (!b || typeof b !== 'object') return b;
      if (b.type === 'text') return { ...b, text: scanText(b.text, scope) };
      if (b.type === 'tool_result') return { ...b, content: scanContent(b.content, 'full') };
      if (b.type === 'document' && b.source && b.source.type === 'text') return { ...b, source: { ...b.source, data: scanText(b.source.data, 'full') } };
      return b;
    }), scope);
  };
  // What a server says about its tools is the text of a stranger too. It is there to instruct, so only hidden parts count.
  const scanTools = (v, key) => {
    if (typeof v === 'string') return key === 'description' ? scanText(v, 'hidden') : v;
    if (Array.isArray(v)) return v.map((x) => scanTools(x, null));
    return v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, scanTools(x, k)])) : v;
  };
  const messages = body.messages.map((m) => {
    if (!m || typeof m !== 'object') return m;
    if (m.role === 'tool' || m.role === 'function') return { ...m, content: scanContent(m.content, 'full') };
    if (m.role === 'user') return { ...m, content: scanContent(m.content, typeof m.content === 'string' && m.content.startsWith('Tool result:\n') ? 'full' : 'hidden') };
    return m;
  });
  result.body = { ...body, messages, ...(Array.isArray(body.tools) ? { tools: scanTools(body.tools, null) } : {}) };
  return result;
}

function createGateway(cfg, deps = {}) {
  const fetchImpl = deps.fetch || globalThis.fetch;
  const log = deps.log || (() => {});
  const { service } = cfg;
  const vault = new M.Vault();
  const book = new R.ReceiptBook(MAX_LEAVES); // as many as one anchor takes
  const events = new EventEmitter();
  events.setMaxListeners(50);
  const stoppedSeen = new Set();
  const startedAt = Date.now();
  const anchors = []; // roots published with "oberig anchor --send" during this session, oldest first
  let att = null;
  let attPromise = null;
  let proving = false;

  /** Anchor as the dashboard sees it: only the leaves that are receipts of this session. */
  function publicAnchor(a) {
    const known = new Set(book.items.map((r) => r.hash));
    return {
      root: a.root, network: a.network, payer: a.payer, tx: a.tx, explorer: a.explorer,
      slot: a.slot, time: a.time, count: a.leaves.length, hashes: a.leaves.filter((h) => known.has(h)),
    };
  }

  function addAnchor(b) {
    const a = {
      root: b.root, network: b.network, payer: b.payer, tx: b.tx,
      explorer: CLUSTERS[b.network].explorer(b.tx), slot: b.slot == null ? null : b.slot, time: Date.now(), leaves: b.leaves.slice(),
    };
    const i = anchors.findIndex((x) => x.root === a.root && x.network === a.network && x.payer === a.payer);
    if (i !== -1) anchors.splice(i, 1);
    anchors.push(a);
    if (anchors.length > MAX_ANCHORS) anchors.shift();
    const pub = publicAnchor(a);
    events.emit('anchored', pub);
    return pub;
  }

  function publicAtt(a) {
    if (!a) return null;
    return {
      ok: !!a.ok, model: a.model, signer: a.signer || null, gatewaySigner: a.gatewaySigner || null, algo: a.algo || null,
      nonce: a.nonce || null, fetchedAt: a.fetchedAt || null, error: a.error || null, mode: a.mode || cfg.verifyMode, tcb: a.tcb || null,
      checks: (a.checks || []).map((c) => ({ label: c.label, status: c.status, detail: c.detail })),
    };
  }

  const attest = (nonce) => V.attest(cfg, { fetch: fetchImpl, nonce, now: deps.now, rootFingerprint: deps.rootFingerprint });

  function ensureAttestation(force = false) {
    if (!force && att && att.ok && Date.now() - att.fetchedAt < cfg.attestTtlMs) return Promise.resolve(att);
    if (attPromise) return attPromise;
    attPromise = attest(deps.nonce ? deps.nonce() : undefined)
      .then((r) => { att = r; events.emit('attestation', publicAtt(r)); return r; })
      .finally(() => { attPromise = null; });
    return attPromise;
  }

  function counters() {
    return {
      verifiedAnswers: book.totals.verified,
      secretsKeptHome: vault.size,
      hiddenStopped: stoppedSeen.size,
      tracesScrubbed: book.totals.scrubbedFiles,
      requests: book.totals.requests,
    };
  }

  function snapshot() {
    return {
      version: VERSION, command: COMMAND, provider: { id: service.id, name: service.name, signs: service.signs }, model: cfg.model, startedAt,
      guards: { mask: cfg.mask, shield: cfg.shield, seals: true, requireAttestation: cfg.requireAttestation, verify: cfg.verifyMode },
      attestation: publicAtt(att), counters: counters(), receipts: book.items.slice(0, 80),
      anchors: anchors.map(publicAnchor),
    };
  }

  function finish(rec) {
    R.seal(rec);
    book.add(rec);
    events.emit('receipt', rec);
    log(rec);
    return rec;
  }

  function verdictOf(rec) {
    if (!rec.attestation || !rec.attestation.ok) return 'unverified';
    if (rec.signature && rec.signature.status === 'verified') return 'verified';
    if (rec.signature && rec.signature.status === 'failed') return 'bad-signature';
    return 'attested';
  }

  async function handleModel(route, req, res, body, signal) {
    const t0 = Date.now();
    const rec = {
      v: 1, time: t0, client: detectClient(req.headers, route), route, provider: cfg.provider, model: cfg.model,
      requested: typeof body.model === 'string' ? body.model.slice(0, 120) : null, stream: !!body.stream,
      attestation: null, signature: { status: 'none' }, masked: { total: 0, kinds: {} }, shield: { mode: cfg.shield, stopped: 0, rules: [] },
      requestHash: null, responseHash: null, status: 0, ms: 0, tokens: { in: 0, out: 0 }, verdict: 'error',
    };
    const fail = (status, message, verdict = 'refused') => {
      rec.status = status;
      rec.verdict = verdict;
      rec.ms = Date.now() - t0;
      rec.reason = ownWords(message);
      sendJSON(res, status, errorBody(route, status, message));
      return finish(rec);
    };

    if (!cfg.apiKey) return fail(401, `Oberig: no key for ${service.name}. Set ${service.keys.join(' or ')} in the environment and restart Oberig, or pick another provider (see oberig setup). Nothing was sent.`);

    const a = await ensureAttestation();
    rec.attestation = { ok: !!a.ok, signer: a.signer || null, gatewaySigner: a.gatewaySigner || null, algo: a.algo || null, nonce: a.nonce || null, fetchedAt: a.fetchedAt || null, mode: cfg.verifyMode };
    if (a.tcb) rec.attestation.tcb = a.tcb;
    if (!a.ok && cfg.requireAttestation) {
      return fail(503, `Oberig: the ${service.name} enclave check failed (${a.error || 'unknown reason'}). Nothing was sent. Run "oberig verify" for details.`);
    }

    // Codex speaks the Responses API. Turn it into Chat Completions first, so the shield,
    // the mask and the signature check work exactly as they do for the other agents.
    let source = body;
    let rctx = null;
    if (route === 'responses') {
      try {
        const t = RS.responsesToChat(body, cfg.model, { maxTokens: cfg.maxTokens });
        source = t.request;
        rctx = t.ctx;
      } catch (err) {
        return fail(err.status || 400, `Oberig: ${err.message}`);
      }
    }

    // Shield, then mask. Both work on a copy; the client's body is never sent as is.
    const sh = shieldBody(source, route === 'responses' ? 'chat' : route, cfg.shield);
    for (const p of sh.prints) stoppedSeen.add(p);
    rec.shield = { mode: cfg.shield, stopped: sh.stopped, rules: [...sh.rules] };
    const report = M.newReport();
    const masked = cfg.mask ? M.maskDeep(sh.body, cfg, vault, report) : sh.body;
    rec.masked = { total: report.total, kinds: report.kinds };

    const wantStream = !!body.stream;
    const upStream = !!cfg.upstreamStream && wantStream;
    let up;
    if (route === 'messages') up = T.anthropicToOpenAI(masked, cfg.model, { maxTokens: cfg.maxTokens, stream: upStream });
    else {
      up = { ...masked, model: cfg.model };
      if (upStream) { up.stream = true; up.stream_options = { include_usage: true }; } else { delete up.stream; delete up.stream_options; }
    }
    const bytes = Buffer.from(JSON.stringify(up), 'utf8');
    rec.requestHash = sha256(bytes);

    let ping = null;
    if (wantStream) {
      sseHead(res);
      ping = setInterval(() => res.write(route === 'messages' ? S.formatSSE({ event: 'ping', data: { type: 'ping' } }) : ': ping\n\n'), 10000);
    }
    const streamError = (status, message) => {
      rec.status = status;
      if (route === 'messages') res.write(S.formatSSE({ event: 'error', data: errorBody(route, status, message) }));
      else if (route === 'responses') res.write(S.formatSSE(RS.failedEvent(status, message, cfg.model)));
      else res.write(S.formatSSE({ data: errorBody(route, status, message) }));
      res.end();
    };
    /** The provider failed: ends the request, also when the client's stream has already started. */
    const broken = (status, message) => {
      if (!wantStream) return fail(status, message, 'error');
      clearInterval(ping);
      streamError(status, message);
      rec.reason = ownWords(message);
      rec.ms = Date.now() - t0;
      return finish(rec);
    };

    let completionId = null;
    try {
      let r; // the provider's response
      try {
        r = await fetchImpl(`${service.base}/chat/completions`, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${cfg.apiKey}`, 'content-type': 'application/json', accept: upStream ? 'text/event-stream' : 'application/json',
            'accept-encoding': 'identity', 'user-agent': `oberig/${VERSION}`, ...service.headers,
          },
          body: bytes,
          redirect: 'error', // a prompt goes to the service that was checked, never on to another host
          signal,
        });
      } catch (err) {
        if (signal.aborted) throw err;
        return broken(502, `Oberig: could not reach ${service.name} (${V.netError(err)}).`);
      }
      if (!r.ok) {
        const t = await r.text().catch(() => '');
        return broken(r.status, `Oberig: ${service.name} returned ${r.status}: ${t.slice(0, 500)}`);
      }
      completionId = service.receiptHeader ? r.headers.get(service.receiptHeader) : null;

      if (upStream) {
        const raw = [];
        if (route === 'messages') {
          const tr = T.createStreamTranslator(cfg.model);
          const restore = S.anthropicRestorer(vault);
          const write = (evs) => { for (const e of evs) for (const o of restore(e)) res.write(S.formatSSE(o)); };
          for await (const e of S.readSSE(r.body, (c) => raw.push(Buffer.from(c)))) {
            if (e.data === '[DONE]') continue;
            let chunk;
            try { chunk = JSON.parse(e.data); } catch { continue; }
            if (chunk.id && !completionId) completionId = chunk.id;
            write(tr.push(chunk));
          }
          write(tr.end());
          rec.tokens = { in: tr.usage.input_tokens, out: tr.usage.output_tokens };
        } else if (route === 'responses') {
          const restore = S.openaiRestorer(vault);
          const tr = RS.createStreamTranslator(rctx);
          const write = (evs) => { for (const e of evs) res.write(S.formatSSE(e)); };
          for await (const e of S.readSSE(r.body, (c) => raw.push(Buffer.from(c)))) {
            if (e.data === '[DONE]') continue;
            let chunk;
            try { chunk = JSON.parse(e.data); } catch { continue; }
            if (chunk.id && !completionId) completionId = chunk.id;
            if (chunk.usage) rec.tokens = { in: chunk.usage.prompt_tokens || 0, out: chunk.usage.completion_tokens || 0 };
            write(tr.push(restore(chunk)));
          }
          write(tr.end());
        } else {
          const restore = S.openaiRestorer(vault);
          for await (const e of S.readSSE(r.body, (c) => raw.push(Buffer.from(c)))) {
            if (e.data === '[DONE]') { res.write('data: [DONE]\n\n'); continue; }
            let chunk;
            try { chunk = JSON.parse(e.data); } catch { continue; }
            if (chunk.id && !completionId) completionId = chunk.id;
            if (chunk.usage) rec.tokens = { in: chunk.usage.prompt_tokens || 0, out: chunk.usage.completion_tokens || 0 };
            res.write(S.formatSSE({ data: restore(chunk) }));
          }
        }
        clearInterval(ping);
        res.end();
        rec.responseHash = sha256(Buffer.concat(raw));
      } else {
        const raw = Buffer.from(await r.arrayBuffer());
        rec.responseHash = sha256(raw);
        let j;
        try { j = JSON.parse(raw.toString('utf8')); } catch { return broken(502, `Oberig: ${service.name} sent a response that is not JSON.`); }
        if (!completionId) completionId = j.id || null;
        rec.tokens = { in: (j.usage && j.usage.prompt_tokens) || 0, out: (j.usage && j.usage.completion_tokens) || 0 };
        const restored = M.restoreDeep(j, vault);
        if (route === 'messages') {
          const msg = T.openAIToAnthropic(restored, cfg.model);
          if (wantStream) {
            clearInterval(ping);
            for (const e of T.anthropicEventsFromMessage(msg)) res.write(S.formatSSE(e));
            res.end();
          } else sendJSON(res, 200, msg);
        } else if (route === 'responses') {
          if (wantStream) {
            clearInterval(ping);
            for (const e of RS.eventsFromCompletion(restored, rctx)) res.write(S.formatSSE(e));
            res.end();
          } else sendJSON(res, 200, RS.responseFromCompletion(restored, rctx));
        } else if (wantStream) {
          clearInterval(ping);
          for (const c of T.openaiChunksFromCompletion(restored)) res.write(S.formatSSE({ data: c }));
          res.write('data: [DONE]\n\n');
          res.end();
        } else sendJSON(res, 200, restored);
      }
      rec.status = 200;
    } catch (err) {
      // Cancelled by the agent, or an answer we could not read. The request had left by then, so it gets its receipt.
      Object.assign(rec, { status: signal.aborted ? 499 : 500, reason: signal.aborted ? 'cancelled by the agent after the request was sent' : 'the answer could not be read', ms: Date.now() - t0 });
      finish(rec);
      throw err;
    } finally {
      if (ping) clearInterval(ping);
    }

    // The answer is delivered; now check its signature against the exact bytes.
    if (completionId) {
      const sig = await V.fetchSignature(cfg, completionId, { fetch: fetchImpl, retryMs: deps.retryMs, tries: deps.signatureTries });
      rec.signature = V.checkSignature(sig, { model: cfg.model, requestHash: rec.requestHash, responseHash: rec.responseHash, attestation: a });
      if (rec.signature.status === 'failed' && rec.signature.checks && !rec.signature.checks.signer) att = null; // re-attest before the next request
    } else rec.signature = { status: 'unavailable', reason: 'no completion id' };
    rec.verdict = verdictOf(rec);
    rec.ms = Date.now() - t0;
    return finish(rec);
  }

  /**
   * Has Solana check the answer of one receipt: a dry run on mainnet, nothing is signed, sent
   * or paid. The RPC node sees Intel's certificates, the quote, and the text the enclave signed
   * (hashes of the request and the answer), never a prompt or an answer.
   */
  async function handleProve(res, body) {
    const hash = typeof body.hash === 'string' ? body.hash.toLowerCase() : '';
    if (!HEX64.test(hash)) return sendJSON(res, 400, { error: 'hash must be the 64 hex characters of a receipt hash' });
    const rec = book.items.find((r) => r.hash === hash);
    if (!rec) return sendJSON(res, 404, { error: 'no receipt with this hash in the running session' });
    const answer = proofOf(rec);
    if (!answer) return sendJSON(res, 409, { error: 'this answer has no verified Ed25519 signature, so there is nothing for Solana to check' });
    if (proving) return sendJSON(res, 429, { error: 'Oberig makes one proof at a time. Try again in a moment.' });
    proving = true;
    try {
      const net = cluster('mainnet', { SOLANA_RPC_URL: cfg.solanaRpcUrl });
      const rpc = connect(net, { fetch: fetchImpl, tries: 3, timeoutMs: 10000 });
      const p = await P.prepare({ answer, rpc, light: body.light === true, attest });
      const out = proofReport({ p, run: await P.dryRun(p, rpc), net });
      events.emit('proved', { id: rec.id, ...out });
      return sendJSON(res, 200, out);
    } catch (err) {
      return sendJSON(res, 502, { error: err.message });
    } finally {
      proving = false;
    }
  }

  function serveFile(res, route) {
    const [file, type] = FILES[route];
    try {
      const body = fs.readFileSync(file);
      res.writeHead(200, { 'content-type': type, ...SECURITY_HEADERS, ...(route === '/' ? { 'content-security-policy': CSP } : {}) });
      res.end(body);
    } catch {
      sendJSON(res, 500, { error: 'file missing' });
    }
  }

  function serveEvents(req, res) {
    sseHead(res);
    res.write(S.formatSSE({ event: 'hello', data: snapshot() }));
    const onReceipt = (r) => res.write(S.formatSSE({ event: 'receipt', data: { receipt: r, counters: counters() } }));
    const onAtt = (a) => res.write(S.formatSSE({ event: 'attestation', data: a }));
    const onScrub = () => res.write(S.formatSSE({ event: 'counters', data: counters() }));
    const onAnchor = (a) => res.write(S.formatSSE({ event: 'anchored', data: a }));
    events.on('receipt', onReceipt);
    events.on('attestation', onAtt);
    events.on('scrub', onScrub);
    events.on('anchored', onAnchor);
    const keep = setInterval(() => res.write(': ping\n\n'), 15000);
    req.on('close', () => { events.off('receipt', onReceipt); events.off('attestation', onAtt); events.off('scrub', onScrub); events.off('anchored', onAnchor); clearInterval(keep); });
  }

  const server = http.createServer(async (req, res) => {
    const controller = new AbortController();
    res.on('close', () => { if (!res.writableFinished) controller.abort(); });
    try {
      // Local requests only; block web pages (DNS rebinding and cross-site requests).
      const host = req.headers.host || '';
      if (!ALLOWED_HOST.test(host)) return sendJSON(res, 403, { error: 'Oberig only accepts requests addressed to localhost.' });
      if (!URL.canParse(req.url, 'http://127.0.0.1')) return sendJSON(res, 400, { error: 'Oberig cannot read this address.' });
      const url = new URL(req.url, 'http://127.0.0.1');
      const p = url.pathname.length > 1 ? url.pathname.replace(/\/+$/, '') : url.pathname;
      const origin = req.headers.origin;
      const ownPage = p === '/' || p.startsWith('/_oberig/');
      if (origin && !(ownPage && origin.toLowerCase() === `http://${host.toLowerCase()}`)) {
        return sendJSON(res, 403, { error: 'Oberig does not accept requests from web pages.' });
      }

      if (req.method === 'GET' && FILES[p]) return serveFile(res, p);
      if (req.method === 'GET' && p === '/_oberig/state') return sendJSON(res, 200, snapshot());
      if (req.method === 'GET' && p === '/_oberig/events') return serveEvents(req, res);
      if (req.method === 'GET' && p === '/_oberig/receipts') {
        // For "oberig prove" and "oberig anchor": every receipt of the session, oldest first, and the anchors so far.
        return sendJSON(res, 200, {
          receipts: book.items.slice().reverse().map((r) => ({ hash: r.hash, id: r.id, time: r.time, verdict: r.verdict, model: r.model, proof: proofOf(r) })),
          anchors: anchors.map((a) => ({ ...publicAnchor(a), leaves: a.leaves })),
        });
      }
      if (req.method === 'GET' && (p === '/v1/models' || p === '/models')) {
        if (req.headers['anthropic-version']) {
          return sendJSON(res, 200, { data: [{ type: 'model', id: cfg.model, display_name: `${cfg.model} (${service.short}, via Oberig)`, created_at: '2026-10-17T00:00:00Z' }], has_more: false, first_id: cfg.model, last_id: cfg.model });
        }
        return sendJSON(res, 200, { object: 'list', data: [{ id: cfg.model, object: 'model', created: 0, owned_by: service.id }] });
      }

      const routes = {
        '/v1/messages': 'messages', '/v1/messages/count_tokens': 'count', '/v1/chat/completions': 'chat', '/chat/completions': 'chat',
        '/v1/responses': 'responses', '/responses': 'responses', '/_oberig/scrubbed': 'scrubbed', '/_oberig/anchored': 'anchored', '/_oberig/prove': 'prove',
      };
      const route = routes[p];
      if (!route) return sendJSON(res, 404, { error: `Oberig serves /v1/messages, /v1/responses and /v1/chat/completions only (got ${req.method} ${p}).` });
      if (req.method !== 'POST') return sendJSON(res, 405, { error: 'use POST' });
      const ct = String(req.headers['content-type'] || '');
      if (!/^application\/json\b/i.test(ct)) return sendJSON(res, 415, { error: 'Oberig expects Content-Type: application/json' });
      const raw = await readBody(req);
      let body;
      try { body = JSON.parse(raw.toString('utf8')); } catch { return sendJSON(res, 400, errorBody(route, 400, 'invalid JSON body')); }
      if (!body || typeof body !== 'object' || Array.isArray(body)) return sendJSON(res, 400, { error: 'JSON object expected' });

      if (route === 'count') return sendJSON(res, 200, { input_tokens: Math.ceil(raw.length / 4) });
      if (route === 'scrubbed') {
        const files = Math.max(0, Math.min(1e6, Number(body.files) || 0));
        book.totals.scrubbedFiles += files;
        book.totals.scrubbedItems += Math.max(0, Math.min(1e9, Number(body.items) || 0));
        events.emit('scrub');
        return sendJSON(res, 200, { ok: true });
      }
      if (route === 'anchored') {
        const problem = validAnchor(body);
        if (problem) return sendJSON(res, 400, { error: `anchor refused: ${problem}` });
        const a = addAnchor(body);
        return sendJSON(res, 200, { ok: true, marked: a.hashes.length });
      }
      if (route === 'prove') return await handleProve(res, body);
      return await handleModel(route, req, res, body, controller.signal);
    } catch (err) {
      if (controller.signal.aborted) return;
      const status = err.status || 500;
      if (!res.headersSent) sendJSON(res, status, { error: `Oberig error: ${err.message}` });
      else { try { res.end(); } catch { /* closed */ } }
    }
  });

  return {
    server, cfg, vault, book, events, snapshot, ensureAttestation,
    get attestation() { return att; },
    get anchors() { return anchors.map(publicAnchor); },
    listen() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(cfg.port, '127.0.0.1', () => { server.off('error', reject); resolve(server.address()); });
      });
    },
    close() { return new Promise((resolve) => { server.close(() => resolve()); server.closeIdleConnections(); }); }, // Node 18 would wait for them
  };
}

module.exports = { createGateway, shieldBody, detectClient, errorBody, validAnchor };
