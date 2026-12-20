'use strict';
// oberig verify: check the provider's enclave now and print a receipt. Needs no key.

const { VERSION } = require('../config.js');
const V = require('../verify.js');
const R = require('../receipt.js');
const ui = require('../ui.js');

/** --chat: one short prompt to the enclave that was just checked, and the signature on its answer. */
async function testChat(cfg, attestation, fetch) {
  const { service } = cfg;
  const sent = Buffer.from(JSON.stringify({ model: cfg.model, messages: [{ role: 'user', content: 'Reply with one word: sealed' }], max_tokens: 64 }), 'utf8');
  const res = await fetch(`${service.base}/chat/completions`, {
    method: 'POST',
    headers: { authorization: `Bearer ${cfg.apiKey}`, 'content-type': 'application/json', accept: 'application/json', 'accept-encoding': 'identity', 'user-agent': `oberig/${VERSION}`, ...service.headers },
    body: sent,
    redirect: 'error',
    signal: AbortSignal.timeout(120000),
  });
  const raw = Buffer.from(await res.arrayBuffer());
  if (!res.ok) return { status: 'failed', reason: `chat returned ${res.status}: ${raw.toString('utf8').slice(0, 200)}` };
  const id = (service.receiptHeader && res.headers.get(service.receiptHeader)) || JSON.parse(raw.toString('utf8')).id;
  const sig = await V.fetchSignature(cfg, id, { fetch });
  return V.checkSignature(sig, { model: cfg.model, requestHash: R.sha256(sent), responseHash: R.sha256(raw), attestation });
}

/** rootFingerprint is for tests only: it pins another root than Intel's. */
async function verify(args, { env = process.env, out = process.stdout, fetch = globalThis.fetch, loadConfig, rootFingerprint } = {}) {
  const cfg = loadConfig();
  const a = await ui.during(out, env, 'checking the enclave…', V.attest(cfg, { fetch, rootFingerprint }));
  let chat = null;
  if (args.chat) {
    if (!cfg.apiKey) chat = { status: 'unavailable', reason: `no key set (${cfg.service.keys.join(' or ')}), so no test prompt was sent` };
    else if (!a.ok) chat = { status: 'unavailable', reason: 'enclave not attested, so no test prompt was sent' };
    else chat = await testChat(cfg, a, fetch).catch((err) => ({ status: 'failed', reason: V.netError(err) }));
  }
  const rec = R.seal({
    kind: 'enclave-receipt', time: Date.now(), provider: cfg.provider,
    attestation: { model: a.model, ok: !!a.ok, nonce: a.nonce, signer: a.signer, gatewaySigner: a.gatewaySigner, algo: a.algo, mode: cfg.verifyMode, tcb: a.tcb, error: a.error || null, checks: a.checks.map((c) => ({ label: c.label, status: c.status, detail: c.detail })) },
    chat: chat ? { status: chat.status, kind: chat.kind || null, reason: chat.reason || null } : null,
  });
  if (args.json) out.write(JSON.stringify(rec, null, 2) + '\n');
  else out.write(ui.enclaveReceipt(rec, { service: cfg.service, color: ui.useColor(out, env), details: !!args.details }));
  return a.ok && !(chat && chat.status === 'failed') ? 0 : 1;
}

module.exports = { verify };
