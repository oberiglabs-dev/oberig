'use strict';
// Verify: attestation preflight and per-answer signature checks.
//
// Before a prompt is sent, Oberig asks the provider for a fresh attestation report (its
// own random nonce, the exact model id) and checks it locally. After each answer it
// fetches the answer's signature and checks it against the exact bytes it sent and
// received.
//
// Providers differ in who signs an answer (providers.js). Where the model's own enclave
// signs, every model report has to pass, and so does the gateway in front of it. Where
// the provider's gateway signs, that gateway's quote is the one that counts: its key is
// pinned, and what it says about the model's GPUs is shown as its word, not as ours.
//
// By default every check is local: nothing but the provider is contacted. With
// OBERIG_VERIFY=full Oberig also fetches Intel's PCS collateral for each quote (pcs.js)
// and asks NVIDIA NRAS for the GPU verdict (nras.js), and checks both answers itself.
//
// Every check reports 'ok', 'fail', 'warn' (shown, not refused: a TCB status other than
// UpToDate, no GPU evidence from a gateway) or 'skip' (not checked). Nothing is claimed
// that is not checked here.

const crypto = require('node:crypto');
const { parseQuote, verifyQuoteChain, hexBuf, b64url } = require('./quote.js');
const { recoverEip191 } = require('./ecdsa.js');
const { VERSION } = require('./config.js');
const PCS = require('./pcs.js');
const NRAS = require('./nras.js');

const sha = (alg, ...parts) => { const h = crypto.createHash(alg); for (const p of parts) h.update(p); return h.digest(); };
const parseMaybe = (v) => (typeof v === 'string' ? JSON.parse(v) : v);
const randomNonce = () => crypto.randomBytes(32).toString('hex');
const normAddr = (a) => String(a || '').trim().toLowerCase().replace(/^0x/, '');
/** A network error in words: fetch says "fetch failed" and keeps the reason in its cause. */
const netError = (err) => (err.cause && (err.cause.code || err.cause.message) ? `${err.message}: ${err.cause.code || err.cause.message}` : err.message);
const firstFail = (checks) => checks.find((c) => c.status === 'fail');
const passed = (checks) => checks.every((c) => c.status !== 'fail');

/** Short display form: 0x3f2a…9c1b */
function shortSigner(addr) {
  const a = normAddr(addr);
  return a ? `0x${a.slice(0, 4)}…${a.slice(-4)}` : 'none';
}

function replayRtmr3(eventLog) {
  let acc = Buffer.alloc(48);
  let n = 0;
  for (const e of parseMaybe(eventLog) || []) {
    if (e.imr !== 3) continue;
    const t = Buffer.alloc(4);
    t.writeUInt32LE(e.event_type >>> 0);
    const d = sha('sha384', t, ':', Buffer.from(String(e.event || ''), 'utf8'), ':', hexBuf(e.event_payload || ''));
    if (e.digest && !hexBuf(e.digest).equals(d)) throw new Error(`event digest mismatch (${e.event})`);
    acc = sha('sha384', acc, d);
    n++;
  }
  return { value: acc, events: n };
}

/**
 * Is this app config the one that was measured? dstack writes MRCONFIGID in two ways. Version 1
 * is the hash of the config. Version 3 is the hash of a short document in sorted JSON, which
 * holds the hash of the config next to the app, the instance and the key provider. A report
 * does not carry the document, so it is put together again here: the hash of the config from
 * the config, the rest from the event log. Three of its fields are not there on every machine.
 */
function isMeasured(mrConfigId, compose, eventLog) {
  const hash = sha('sha256', compose);
  const is = (version, digest) => mrConfigId.equals(Buffer.concat([Buffer.from([version]), digest, Buffer.alloc(15)]));
  if (mrConfigId[0] !== 3) return is(1, hash);
  const event = {};
  for (const e of parseMaybe(eventLog) || []) if (e.imr === 3) event[e.event] = String(e.event_payload || '').toLowerCase();
  const keys = JSON.parse(hexBuf(event['key-provider']).toString('utf8'));
  const fields = { app_id: event['app-id'], compose_hash: hash.toString('hex'), instance_id: event['instance-id'], key_provider: keys.name, key_provider_id: keys.id, version: 3 };
  const some = [
    ['app_epoch', event['app-epoch'] && hexBuf(event['app-epoch']).readUInt32BE(0)],
    ['gpu_policy_hash', event['gpu-policy-hash']],
    ['init_script_hashes', [].concat(JSON.parse(compose).init_script || []).map((s) => sha('sha256', s).toString('hex'))],
  ];
  for (let set = 0; set < 1 << some.length; set++) {
    const all = Object.entries(fields).concat(some.filter((f, i) => set >> i & 1)).filter(([, v]) => v !== undefined && v !== '');
    const document = JSON.stringify(Object.fromEntries(all.sort(([a], [b]) => (a < b ? -1 : 1))));
    if (is(3, sha('sha256', 'dstack-mr-config-v3:\0', document))) return true;
  }
  return false;
}

/**
 * NVIDIA's evidence in a report: it has to answer our nonce, and there has to be some. A
 * model enclave without GPU evidence is refused. A gateway can only pass on what the
 * machine behind it gave, so there it is a warning. It is never an ok.
 */
function gpuRow(rep, nonce, byGateway) {
  const row = (status, detail) => ({ id: 'gpu-nonce', label: `GPU evidence nonce matched${byGateway ? ' (reported by the gateway)' : ''}`, status, detail });
  try {
    const p = rep.nvidia_payload ? parseMaybe(rep.nvidia_payload) : null;
    const gpus = p && Array.isArray(p.evidence_list) ? p.evidence_list.length : 0;
    if (!gpus) return byGateway ? row('warn', 'no GPU evidence for this model · warning only (OBERIG_VERIFY=full refuses)') : row('fail', 'no GPU evidence');
    return row(normAddr(p.nonce) === normAddr(nonce) ? 'ok' : 'fail', `${gpus} GPU${gpus === 1 ? '' : 's'}`);
  } catch (err) {
    return row('fail', err.message);
  }
}

/**
 * Checks one attestation against our nonce. opts.role says what it is: 'model' (the
 * model's own enclave), 'gateway' (the gateway in front of it) or 'signer' (a gateway
 * that signs the answers itself, so its quote is the one that counts). Returns {ok, signer, algo, checks: [{id, label, status, detail}]}.
 */
function checkOne(rep, nonce, opts = {}) {
  const checks = [];
  const add = (id, label, status, detail = '') => checks.push({ id, label, status, detail });
  const role = opts.role || 'model';
  const algo = String(rep && rep.signing_algo || '').toLowerCase();
  const signer = rep && rep.signing_address;
  if (!rep || !rep.intel_quote || !signer) {
    add('report', 'attestation evidence present', 'fail', 'missing quote or signer');
    return { ok: false, signer, algo, checks };
  }
  if (opts.algo) add('algo', `signing algorithm is ${opts.algo}`, algo === opts.algo ? 'ok' : 'fail', algo);
  // The echo is a courtesy. The nonce that counts is the one inside the quote, below.
  if (rep.request_nonce == null && opts.echoesNonce === false) add('nonce-echo', 'fresh nonce echoed by the service', 'skip', 'this service does not echo it, the quote holds it');
  else add('nonce-echo', 'fresh nonce echoed by the service', normAddr(rep.request_nonce) === normAddr(nonce) ? 'ok' : 'fail');

  let q = null;
  try { q = parseQuote(rep.intel_quote); } catch (err) { add('quote', 'TDX quote parsed', 'fail', err.message); }
  if (q) {
    add('tdx', 'quote is an Intel TDX quote', q.teeType === 0x81 ? 'ok' : 'fail', '0x' + q.teeType.toString(16));
    const chain = verifyQuoteChain(q, opts);
    add('quote-chain', 'TDX quote signed by an Intel-rooted key', chain.ok ? 'ok' : 'fail', chain.ok ? 'chain to pinned Intel SGX Root CA' : chain.error);
    add('debug', 'TD debug mode off', q.debug ? 'fail' : 'ok');

    const id = hexBuf(signer);
    let bound;
    if (rep.tls_cert_fingerprint) bound = sha('sha256', id, hexBuf(rep.tls_cert_fingerprint));
    else if (id.length <= 32) bound = Buffer.concat([id, Buffer.alloc(32 - id.length)]);
    else bound = Buffer.alloc(32, 0xff);
    add('nonce-bound', 'nonce bound in quote report data', q.reportData.subarray(32, 64).equals(hexBuf(nonce)) ? 'ok' : 'fail');
    add('signer-bound', 'signer bound in quote report data', q.reportData.subarray(0, 32).equals(bound) ? 'ok' : 'fail');

    try {
      const tcb = parseMaybe(rep.info && rep.info.tcb_info);
      const compose = tcb && tcb.app_compose;
      if (typeof compose !== 'string') throw new Error('app_compose missing');
      add('config', 'app config measured (MRCONFIGID)', isMeasured(q.mrConfigId, compose, rep.event_log || tcb.event_log) ? 'ok' : 'fail');
    } catch (err) {
      add('config', 'app config measured (MRCONFIGID)', 'fail', err.message);
    }
    try {
      const log = rep.event_log || (parseMaybe(rep.info && rep.info.tcb_info) || {}).event_log;
      const r = replayRtmr3(log);
      add('rtmr3', 'RTMR3 event log replayed', r.events > 0 && r.value.equals(q.rtmr[3]) ? 'ok' : 'fail', `${r.events} events`);
    } catch (err) {
      add('rtmr3', 'RTMR3 event log replayed', 'fail', err.message);
    }
  }
  if (role !== 'gateway') checks.push(gpuRow(rep, nonce, role === 'signer'));
  return { ok: passed(checks), signer, algo, checks };
}

const signersOf = (results) => [...new Set(results.map((r) => normAddr(r.signer)))];
const evidenceOf = (reports) => reports.filter((r) => r && r.intel_quote).map((r) => ({ signer: normAddr(r.signing_address), quote: r.intel_quote }));

/**
 * Checks a full /attestation/report body for one model. Pure (no network).
 * opts: {service, model, algo, now, rootFingerprint}; service is an entry of providers.js.
 */
function checkAttestation(body, nonce, opts = {}) {
  const { model, service } = opts;
  const gatewaySigns = service.signs === 'gateway';
  const found = service.read(body, model);
  const main = gatewaySigns ? [found.gateway].filter(Boolean) : found.models;
  const out = { ok: false, model, nonce, signer: null, modelSigners: [], gatewaySigner: null, evidence: [], gateway: null, models: [], checks: [], error: null };
  const label = gatewaySigns ? "the gateway enclave's attestation report" : 'attestation report for this model';
  if (!main.length) {
    out.error = found.problem || `no attestation returned for ${model}`;
    out.checks.push({ id: 'report', label, status: 'fail', detail: out.error });
    return out;
  }
  out.checks.push({ id: 'report', label, status: 'ok', detail: gatewaySigns ? `${service.name}, for ${model}` : `${main.length} candidate(s), provider ${service.id}` });
  // Verify every returned candidate; all must pass.
  const results = main.map((m) => checkOne(m, nonce, { ...opts, role: gatewaySigns ? 'signer' : 'model', echoesNonce: service.echoesNonce }));
  out.checks.push(...mergeRows(results.map((r) => r.checks)).map((c) => ({ ...c })));
  out.algo = results[0].algo;
  // Every quote whose key may sign an answer, as it came, so a proof can carry it (solana/prove.js).
  out.evidence = evidenceOf(gatewaySigns ? main : [...main, found.gateway]);
  if (gatewaySigns) {
    out.gateway = results[0];
    out.gatewaySigner = normAddr(results[0].signer);
    out.signer = out.gatewaySigner || null;
    out.checks.push({ id: 'model-enclave', label: "the model's own enclave", status: 'skip', detail: `not in this report; ${service.name} says its gateway checks it` });
  } else {
    out.models = results;
    out.modelSigners = signersOf(results);
    out.signer = out.modelSigners[0] || null;
    if (found.gateway) out.gateway = checkOne(found.gateway, nonce, { ...opts, role: 'gateway', echoesNonce: service.echoesNonce });
    out.gatewaySigner = out.gateway ? normAddr(out.gateway.signer) : null;
    out.checks.push(gatewayRow(out.gateway));
    if (out.modelSigners.length !== 1) out.checks.push({ id: 'one-signer', label: 'one model signing key', status: 'fail', detail: `${out.modelSigners.length} keys` });
  }
  const noGpu = out.checks.some((c) => c.id === 'gpu-nonce' && c.status === 'warn');
  out.checks.push({ id: 'tcb', label: 'Intel TCB status, QE identity, CRLs', status: 'skip', detail: 'not checked locally (OBERIG_VERIFY=full checks them)' });
  out.checks.push({ id: 'gpu-verdict', label: 'GPU verdict (NVIDIA NRAS)', status: 'skip', detail: noGpu ? 'no GPU evidence to judge' : 'not checked locally (OBERIG_VERIFY=full checks it)' });
  return conclude(out);
}

function gatewayRow(g) {
  return {
    id: 'gateway', label: 'gateway enclave quote checked', status: g && g.ok ? 'ok' : 'fail',
    detail: !g ? 'no gateway evidence' : g.ok ? `${g.checks.length} checks` : (firstFail(g.checks) || {}).label,
  };
}

/** Sets ok and the first reason why not. */
function conclude(out) {
  out.ok = passed(out.checks);
  const f = firstFail(out.checks);
  if (f && !out.error) out.error = `${f.label}: ${f.detail || 'failed'}`;
  return out;
}

const RANK = ['fail', 'warn', 'ok', 'skip'];

/** One row per check id across candidates: the worst status wins and keeps its label and detail. */
function mergeRows(lists) {
  return lists[0].map((c) => {
    const all = lists.map((l) => l.find((x) => x.id === c.id) || { ...c, status: 'fail', detail: 'not checked for every candidate' });
    return all.reduce((a, b) => (RANK.indexOf(b.status) < RANK.indexOf(a.status) ? b : a));
  });
}

/** Intel collateral for one quote; a quote whose chain does not verify gets failed rows. */
function collateralFor(rep, opts, deps) {
  try {
    const q = parseQuote(rep.intel_quote);
    const chain = verifyQuoteChain(q, opts);
    if (!chain.ok) return Promise.resolve(PCS.failedCollateral(`quote chain did not verify (${chain.error})`));
    return PCS.checkCollateral(q, chain.pems, opts, deps);
  } catch (err) {
    return Promise.resolve(PCS.failedCollateral(err.message));
  }
}

/**
 * OBERIG_VERIFY=full: Intel PCS collateral for every quote, and the NRAS GPU verdict for
 * every candidate. Replaces the two 'not checked locally' rows of `out` with the results
 * and recomputes out.ok. deps: {fetch, now, rootFingerprint, cache}.
 */
async function fullChecks(out, body, nonce, cfg, deps = {}) {
  const opts = { now: deps.now, rootFingerprint: deps.rootFingerprint, requireTcb: cfg.requireTcb };
  const net = { fetch: deps.fetch, cache: deps.cache };
  const gatewaySigns = cfg.service.signs === 'gateway';
  const found = cfg.service.read(body, cfg.model);
  const reps = gatewaySigns ? [found.gateway] : found.models;
  const front = gatewaySigns ? null : found.gateway; // the gateway in front of the model's enclave
  const [intel, gateway, gpus] = await Promise.all([
    Promise.all(reps.map((rep) => collateralFor(rep, opts, net))),
    front ? collateralFor(front, opts, net) : null,
    Promise.all(reps.map((rep) => NRAS.nrasAttest(rep, nonce, opts, net))),
  ]);

  const intelRows = mergeRows(intel.map((m) => m.checks));
  const gwRows = [];
  if (gateway && out.gateway) {
    out.gateway.checks.push(...gateway.checks.filter((c) => c.id !== 'tcb'));
    out.gateway.ok = passed(out.gateway.checks);
    Object.assign(out.checks.find((c) => c.id === 'gateway'), gatewayRow(out.gateway));
    const t = gateway.checks.find((c) => c.id === 'tcb');
    gwRows.push({ ...t, id: 'gateway-tcb', label: `gateway ${t.label}` });
  }
  const gpuRows = mergeRows(gpus.map((g) => g.checks)).map((c) => ({ ...c }));
  const total = gpus.reduce((n, g) => n + g.gpus, 0);
  const good = gpus.reduce((n, g) => n + g.passed, 0);
  const tokens = gpuRows.find((c) => c.id === 'gpu-tokens');
  const verdict = gpuRows.find((c) => c.id === 'gpu-verdict');
  if (tokens.status === 'ok') tokens.detail = `${gpus.length} overall + ${total} GPU tokens`;
  if (verdict.status === 'ok') verdict.detail = `overall result true · ${good}/${total} GPUs pass${gpus.length > 1 ? ` (${gpus.length} candidates)` : ''}`;
  if (gatewaySigns) verdict.label += ', for evidence reported by the gateway';

  out.checks.splice(out.checks.findIndex((c) => c.id === 'tcb'), 1, ...intelRows, ...gwRows);
  out.checks.splice(out.checks.findIndex((c) => c.id === 'gpu-verdict'), 1, ...gpuRows);
  const tcbRow = intelRows.find((c) => c.id === 'tcb');
  const worst = intel.find((m) => m.checks.includes(tcbRow));
  const status = worst ? worst.tcbStatus : null;
  out.tcb = gatewaySigns ? { model: null, gateway: status } : { model: status, gateway: gateway ? gateway.tcbStatus : null };
  return conclude(out);
}

function reportUrl(cfg, nonce) {
  return `${cfg.service.base}/attestation/report?${new URLSearchParams(cfg.service.report({ model: cfg.model, nonce, algo: cfg.signingAlgo }))}`;
}

/**
 * Fetches a fresh report and checks it. deps.fetch and deps.nonce exist for tests and for
 * proofs. Never throws: failures come back as {ok: false, error}.
 */
async function attest(cfg, deps = {}) {
  const fetchImpl = deps.fetch || globalThis.fetch;
  const nonce = deps.nonce || randomNonce();
  const started = Date.now();
  const refused = (error) => ({ ok: false, error, model: cfg.model, nonce, fetchedAt: started, signer: null, modelSigners: [], gatewaySigner: null, evidence: [], checks: [] });
  const headers = { accept: 'application/json', 'accept-encoding': 'identity', 'user-agent': `oberig/${VERSION}`, ...cfg.service.headers };
  // A redirect would take the request, and later the prompt, to another host: never follow one.
  const get = (more = {}) => fetchImpl(reportUrl(cfg, nonce), { headers: { ...headers, ...more }, redirect: 'error', signal: AbortSignal.timeout(30000) });
  try {
    let res = await get();
    // Anonymous report requests share a small limit; retry once with the key.
    if (res.status === 429 && cfg.apiKey) res = await get({ authorization: `Bearer ${cfg.apiKey}` });
    if (!res.ok) {
      const t = await res.text().catch(() => '');
      return refused(`attestation report request returned ${res.status} ${t.slice(0, 160)}`);
    }
    const body = await res.json();
    const out = checkAttestation(body, nonce, { service: cfg.service, model: cfg.model, algo: cfg.signingAlgo, now: deps.now, rootFingerprint: deps.rootFingerprint });
    if (cfg.verifyMode === 'full' && (out.models.length || out.gateway)) {
      await fullChecks(out, body, nonce, cfg, { fetch: fetchImpl, now: deps.now, rootFingerprint: deps.rootFingerprint, cache: deps.cache });
    }
    out.fetchedAt = started;
    out.ms = Date.now() - started;
    out.mode = cfg.verifyMode;
    return out;
  } catch (err) {
    return refused(`could not fetch attestation report (${netError(err)})`);
  }
}

function sigBytes(s) {
  const v = String(s || '').trim();
  if (/^(0x)?[0-9a-fA-F]+$/.test(v) && v.replace(/^0x/i, '').length % 2 === 0) return Buffer.from(v.replace(/^0x/i, ''), 'hex');
  return Buffer.from(v, 'base64');
}

function verifyEd25519(text, signature, publicKeyHex) {
  try {
    const pub = hexBuf(publicKeyHex);
    if (pub.length !== 32) return false;
    const key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: b64url(pub) }, format: 'jwk' });
    const sig = sigBytes(signature);
    return sig.length === 64 && crypto.verify(null, Buffer.from(text, 'utf8'), key, sig);
  } catch {
    return false;
  }
}

function verifyEcdsa(text, signature, address) {
  try { return normAddr(recoverEip191(text, sigBytes(signature))) === normAddr(address); } catch { return false; }
}

/**
 * Checks one /signature response against what Oberig sent and received. The text an enclave
 * signs is <model>:<request hash>:<answer hash>, the text a gateway signs is the two hashes.
 * ctx: {model, requestHash, responseHash, attestation: {modelSigners, gatewaySigner, algo}}
 * Returns {status: 'verified'|'failed'|'unavailable', kind, signer, algo, text, signature, checks, reason}.
 */
function checkSignature(sig, ctx) {
  if (!sig || typeof sig !== 'object' || sig.error_code || !sig.signature || !sig.text) {
    return { status: 'unavailable', kind: null, reason: (sig && (sig.message || sig.error_code)) || 'no signature' };
  }
  const parts = String(sig.text).split(':');
  const kind = sig.signature_kind || (parts.length >= 3 ? 'provider_tee' : 'gateway');
  const expected = kind === 'provider_tee' ? `${ctx.model}:${ctx.requestHash}:${ctx.responseHash}` : `${ctx.requestHash}:${ctx.responseHash}`;
  const a = ctx.attestation || {};
  const pinned = kind === 'provider_tee' ? (a.modelSigners || []) : (a.gatewaySigner ? [a.gatewaySigner] : []);
  const algo = String(sig.signing_algo || '').toLowerCase();
  const checks = {
    requestHash: parts.length >= 2 && parts[parts.length - 2] === ctx.requestHash,
    responseHash: parts.length >= 2 && parts[parts.length - 1] === ctx.responseHash,
    text: sig.text === expected,
    signer: pinned.includes(normAddr(sig.signing_address)) && (!a.algo || algo === a.algo),
    signature: algo === 'ed25519' ? verifyEd25519(sig.text, sig.signature, sig.signing_address)
      : algo === 'ecdsa' ? verifyEcdsa(sig.text, sig.signature, sig.signing_address) : false,
  };
  const ok = Object.values(checks).every(Boolean);
  let reason = '';
  if (!checks.requestHash) reason = 'request hash does not match what Oberig sent';
  else if (!checks.responseHash) reason = 'response hash does not match what Oberig received';
  else if (!checks.text) reason = 'signed text does not match';
  else if (!checks.signer) reason = 'signer is not the attested key';
  else if (!checks.signature) reason = 'signature does not verify';
  return {
    status: ok ? 'verified' : 'failed', kind, signer: normAddr(sig.signing_address), algo, checks, reason,
    text: String(sig.text).slice(0, 400), signature: sigBytes(sig.signature).toString('hex'), // what a proof needs later
  };
}

/** Fetches /signature/{id}. Retries a 404 for a short, bounded time. */
async function fetchSignature(cfg, id, deps = {}) {
  const fetchImpl = deps.fetch || globalThis.fetch;
  const url = `${cfg.service.base}/signature/${encodeURIComponent(id)}?${new URLSearchParams(cfg.service.signature({ model: cfg.model, algo: cfg.signingAlgo }))}`;
  const tries = deps.tries || 4;
  for (let i = 0; i < tries; i++) {
    let res;
    try {
      res = await fetchImpl(url, { headers: { authorization: `Bearer ${cfg.apiKey}`, accept: 'application/json', 'user-agent': `oberig/${VERSION}` }, redirect: 'error', signal: AbortSignal.timeout(15000) });
    } catch (err) {
      return { error_code: 'network', message: netError(err) };
    }
    if (res.status === 404 && i < tries - 1) {
      res.body && res.body.cancel().catch(() => {});
      await new Promise((r) => setTimeout(r, deps.retryMs != null ? deps.retryMs : 500));
      continue;
    }
    if (!res.ok) return { error_code: String(res.status), message: `signature request returned ${res.status}` };
    try { return await res.json(); } catch { return { error_code: 'parse', message: 'signature response is not JSON' }; }
  }
  return { error_code: '404', message: 'signature not found' };
}

module.exports = {
  checkOne, checkAttestation, checkSignature, attest, fetchSignature, fullChecks,
  verifyEd25519, verifyEcdsa, replayRtmr3, shortSigner, normAddr, randomNonce, reportUrl, netError,
};
