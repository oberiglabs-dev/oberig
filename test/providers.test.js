'use strict';
// Providers: which one is chosen and whose key it gets, the exact requests, and how each
// report is read. Recorded: redpill-report-ed25519.json.gz, a report of the gateway that
// RedPill and Phala run.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const V = require('../src/verify.js');
const { PROVIDERS, signerOf } = require('../src/providers.js');
const { loadConfig } = require('../src/config.js');
const W = require('../src/solana/wire.js');
const P = require('../src/solana/prove.js');
const H = require('./helpers.js');

const RP = H.fixture('redpill-report-ed25519');
const clone = (o) => JSON.parse(JSON.stringify(o));
const row = (r, id) => r.checks.find((c) => c.id === id) || {};
const read = (report, nonce = RP.nonce, more = {}) => V.checkAttestation(report, nonce, { service: PROVIDERS.redpill, model: RP.model, algo: 'ed25519', ...more });
const ok = (r) => r.checks.filter((c) => c.status === 'ok').map((c) => c.id);

// ---- which provider, and whose key ----

test('provider choice: named, else the one whose key is set (redpill, phala), else redpill without a key', () => {
  const pick = (env, over) => { const c = loadConfig(over, env); return [c.provider, c.keyVar, c.model]; };
  const [R, P] = ['redpill', 'phala'].map((id) => PROVIDERS[id].model);
  assert.deepEqual(pick({}), ['redpill', null, R]);
  assert.deepEqual(pick({ PHALA_AI_API_KEY: 'p' }), ['phala', 'PHALA_AI_API_KEY', P]);
  assert.deepEqual(pick({ PHALA_AI_API_KEY: 'p', REDPILL_AI_API_KEY: 'r' }), ['redpill', 'REDPILL_AI_API_KEY', R]);
  assert.deepEqual(pick({ REDPILL_AI_API_KEY: '  ', PHALA_AI_API_KEY: 'p' }), ['phala', 'PHALA_AI_API_KEY', P], 'an empty variable is no key');
  assert.deepEqual(pick({ PHALA_AI_API_KEY: 'p', OBERIG_PROVIDER: 'RedPill' }), ['redpill', null, R]);
  assert.deepEqual(pick({ PHALA_AI_API_KEY: 'p', OBERIG_PROVIDER: 'redpill', OBERIG_MODEL: 'z-ai/glm-5.3' }), ['redpill', null, 'z-ai/glm-5.3']);
  assert.deepEqual(pick({ OBERIG_PROVIDER: 'redpill', OBERIG_MODEL: 'z-ai/glm-5.3' }, { provider: 'phala', model: 'm/one' }), ['phala', null, 'm/one'], 'the command line wins');
  assert.deepEqual(pick({ PHALA_AI_API_KEY: 'p' }, { provider: undefined, model: undefined }), ['phala', 'PHALA_AI_API_KEY', P], 'an option that was not given changes nothing');
  assert.throws(() => loadConfig({}, { OBERIG_PROVIDER: 'openai' }), /OBERIG_PROVIDER must be one of redpill, phala/);
  assert.throws(() => loadConfig({ provider: 'openai' }, {}), /provider must be one of redpill, phala/);
  assert.throws(() => loadConfig({ port: 'x' }, {}), /port/);
});

test('a service may have two names for its key: the first one that is set counts', () => {
  const { keys } = PROVIDERS.phala;
  PROVIDERS.phala.keys = ['PHALA_AI_API_KEY', 'PHALA_OTHER_KEY'];
  try {
    const pick = (env) => { const c = loadConfig({}, env); return [c.provider, c.keyVar, c.apiKey]; };
    assert.deepEqual(pick({ PHALA_OTHER_KEY: 'b' }), ['phala', 'PHALA_OTHER_KEY', 'b']);
    assert.deepEqual(pick({ PHALA_AI_API_KEY: ' ', PHALA_OTHER_KEY: 'b' }), ['phala', 'PHALA_OTHER_KEY', 'b']);
    assert.deepEqual(pick({ PHALA_AI_API_KEY: 'a', PHALA_OTHER_KEY: 'b' }), ['phala', 'PHALA_AI_API_KEY', 'a']);
  } finally { PROVIDERS.phala.keys = keys; }
});

test('a provider never gets the key of another one', () => {
  const env = { REDPILL_AI_API_KEY: 'redpill-key', PHALA_AI_API_KEY: 'phala-key' };
  for (const id of Object.keys(PROVIDERS)) assert.equal(loadConfig({ provider: id }, env).apiKey, `${id}-key`);
  for (const id of Object.keys(PROVIDERS)) {
    const others = Object.fromEntries(Object.entries(env).filter(([k]) => !PROVIDERS[id].keys.includes(k)));
    assert.equal(loadConfig({ provider: id }, others).apiKey, null, id);
  }
});

test('every provider says where it is, who signs, how far it is tested and where a key comes from', () => {
  for (const [id, p] of Object.entries(PROVIDERS)) {
    assert.equal(p.id, id);
    assert.match(p.base, /^https:\/\/[a-z.-]+\/v1$/);
    assert.ok(p.name && p.short && p.model.includes('/') && p.keyAt && p.keys.length);
    assert.ok(['model', 'gateway'].includes(p.signs));
  }
  assert.equal(signerOf(H.MODEL_SERVICE), "the model's own enclave");
  assert.equal(signerOf(PROVIDERS.redpill), "RedPill's gateway enclave");
  assert.equal(signerOf(PROVIDERS.phala), "Phala's gateway enclave");
  for (const id of ['redpill', 'phala']) assert.match(PROVIDERS[id].tested, /^attestation checked live, answer signatures written from the provider's documentation and not yet tested with a key$/);
});

test('the requests: address, query and headers of each provider, no redirects, the key only where it is needed', async () => {
  const nonce = 'ab'.repeat(32);
  const want = {
    model: [`https://models.example/v1/attestation/report?model=m%2Fone&nonce=${nonce}&signing_algo=ed25519`, 'https://models.example/v1/signature/chatcmpl-1?model=m%2Fone&signing_algo=ed25519'],
    redpill: [`https://api.redpill.ai/v1/attestation/report?model=deepseek%2Fdeepseek-v4.1-flash-1214&nonce=${nonce}&signing_algo=ed25519`, 'https://api.redpill.ai/v1/signature/chatcmpl-1?signing_algo=ed25519'],
    phala: [`https://inference.phala.com/v1/attestation/report?model=deepseek%2Fdeepseek-v4.1-flash-1214&nonce=${nonce}&signing_algo=ed25519`, 'https://inference.phala.com/v1/signature/chatcmpl-1?signing_algo=ed25519'],
  };
  for (const [id, [report, signature]] of Object.entries(want)) {
    const cfg = H.configFor(id, { apiKey: 'the-key' });
    const seen = [];
    const fetch = async (url, init) => { seen.push([url, init]); return new Response('{}', { status: seen.length === 1 ? 429 : 200 }); };
    await V.attest(cfg, { nonce, fetch });
    await V.fetchSignature(cfg, 'chatcmpl-1', { fetch });
    assert.deepEqual(seen.map(([url]) => url), [report, report, signature], id);
    assert.deepEqual(seen.map(([, i]) => i.headers.authorization), [undefined, 'Bearer the-key', 'Bearer the-key'], 'a report is asked for without the key, and with it only after a 429');
    assert.ok(seen.every(([, i]) => i.redirect === 'error'));
    assert.equal(seen[0][1].headers['x-from-the-table'], id === 'model' ? 'yes' : undefined, 'a header that a service asks for');
  }
});

// ---- the gateway kind: recorded report ----

test('recorded RedPill report: every local check passes and the gateway key is the pinned signer', () => {
  const r = read(RP.report);
  assert.equal(r.ok, true, r.error);
  assert.deepEqual(ok(r), ['report', 'algo', 'tdx', 'quote-chain', 'debug', 'nonce-bound', 'signer-bound', 'config', 'rtmr3', 'gpu-nonce']);
  const key = RP.report.signing_address;
  assert.equal(r.signer, key);
  assert.equal(r.gatewaySigner, key);
  assert.deepEqual(r.modelSigners, [], 'no model key is known, so a signature that claims one is refused');
  assert.deepEqual(r.evidence, [{ signer: key, quote: RP.report.intel_quote }], 'one quote, whose key may sign an answer');
  assert.equal(r.gateway.ok, true);
});

test('what a gateway report does not show is said, not ticked', () => {
  const r = read(RP.report);
  assert.equal(row(r, 'nonce-echo').status, 'skip', 'the service does not echo the nonce');
  assert.equal(row(r, 'nonce-bound').status, 'ok', 'it is checked inside the quote');
  assert.equal(row(r, 'model-enclave').status, 'skip');
  assert.match(row(r, 'model-enclave').detail, /RedPill says its gateway checks it/);
  assert.match(row(r, 'gpu-nonce').label, /reported by the gateway/);
  assert.equal(row(r, 'gpu-nonce').detail, '1 GPU');
  assert.equal(read({ ...RP.report, request_nonce: RP.nonce }).checks.find((c) => c.id === 'nonce-echo').status, 'ok', 'an echo that does come is compared');
  assert.equal(read({ ...RP.report, request_nonce: 'cd'.repeat(32) }).ok, false);
});

test('zero GPUs are never an ok: a warning where a gateway reports them, a refusal for a model enclave', () => {
  // As received for openai/gpt-oss-120b on 20 Dec 2026.
  const none = JSON.stringify({ nonce: RP.nonce, evidence_list: [], arch: 'HOPPER' });
  for (const nvidia_payload of [none, undefined, null, '', JSON.stringify({ nonce: RP.nonce })]) {
    const r = read({ ...RP.report, nvidia_payload });
    assert.equal(row(r, 'gpu-nonce').status, 'warn');
    assert.match(row(r, 'gpu-nonce').detail, /no GPU evidence/);
    assert.equal(row(r, 'gpu-verdict').detail, 'no GPU evidence to judge');
    assert.equal(r.ok, true);
  }
  assert.equal(row(read({ ...RP.report, nvidia_payload: '{' }), 'gpu-nonce').status, 'fail');
  assert.equal(row(read({ ...RP.report, nvidia_payload: JSON.stringify({ nonce: 'cd'.repeat(32), evidence_list: [{}] }) }), 'gpu-nonce').status, 'fail', 'evidence for another nonce');

  const nonce = crypto.randomBytes(32).toString('hex');
  const ofModel = (gpus) => V.checkAttestation(H.makeReport({ model: 'm/one', nonce, modelKey: H.ed25519Key(), gatewayKey: H.ed25519Key(), gpus }), nonce, { service: H.MODEL_SERVICE, model: 'm/one', algo: 'ed25519', rootFingerprint: H.testChain().fingerprint });
  assert.equal(ofModel(1).ok, true);
  assert.equal(row(ofModel(0), 'gpu-nonce').status, 'fail');
  assert.equal(ofModel(0).ok, false);
});

test('a gateway report is refused when anything in it was changed', () => {
  const broken = (edit) => { const rep = clone(RP.report); edit(rep); const r = read(rep); assert.equal(r.ok, false); return r; };
  const other = read(RP.report, crypto.randomBytes(32).toString('hex'));
  assert.equal(other.ok, false);
  assert.equal(row(other, 'nonce-bound').status, 'fail', 'a report for another nonce');
  assert.equal(row(broken((r) => { r.signing_address = 'ab'.repeat(32); }), 'signer-bound').status, 'fail');
  assert.equal(row(broken((r) => { r.signing_algo = 'ecdsa'; }), 'algo').status, 'fail');
  assert.equal(row(broken((r) => { const q = Buffer.from(r.intel_quote, 'hex'); q[300] ^= 1; r.intel_quote = q.toString('hex'); }), 'quote-chain').status, 'fail');
  assert.equal(row(broken((r) => { r.attestation.evidence.app_compose += ' '; }), 'config').status, 'fail');
  assert.equal(row(broken((r) => { delete r.attestation.evidence.app_compose; }), 'config').status, 'fail');
  assert.equal(row(broken((r) => { r.attestation.evidence.event_log = '[]'; }), 'rtmr3').status, 'fail');
  broken((r) => { delete r.intel_quote; });
  broken((r) => { delete r.signing_address; });
  assert.match(broken((r) => { delete r.attestation; }).error, /no attestation of the gateway/);
});

test('debug mode is refused, and so is a quote that does not lead to the pinned root', () => {
  const nonce = crypto.randomBytes(32).toString('hex');
  const gatewayKey = H.ed25519Key();
  const root = { rootFingerprint: H.testChain().fingerprint };
  assert.equal(read(H.makeGatewayReport({ nonce, gatewayKey }), nonce, root).ok, true);
  assert.equal(row(read(H.makeGatewayReport({ nonce, gatewayKey, debug: true }), nonce, root), 'debug').status, 'fail');
  assert.equal(row(read(H.makeGatewayReport({ nonce, gatewayKey }), nonce), 'quote-chain').status, 'fail');
});

test('a report from another service behind the gateway has no gateway quote, so it is refused', () => {
  // As received for moonshotai/kimi-k3 on 20 Dec 2026, with the long values cut.
  const nonce = '9cc67a9a1260e41aa4aa' + '0'.repeat(44);
  const r = read({ attestation_type: 'chutes', nonce, all_attestations: [{ instance_id: '276431a4-e901-4980-b000-000000000000', nonce, e2e_pubkey: 'IQtTPOFFLGVbrrIaNtIq', intel_quote: 'BAACAIEAAAAAAAAAk5py', gpu_evidence: [{ certificate: 'x', evidence: 'x', arch: 'HOPPER' }] }] });
  assert.equal(r.ok, false);
  assert.match(r.error, /comes from another service \(chutes\) and has no quote of the gateway\. Choose another model/);
  for (const body of [null, {}, [], 'text', { error: { message: 'x' } }]) for (const service of [...Object.values(PROVIDERS), H.MODEL_SERVICE]) {
    const bad = V.checkAttestation(body, RP.nonce, { service, model: 'm/one', algo: 'ed25519' });
    assert.equal(bad.ok, false);
    assert.ok(bad.error && bad.checks.some((c) => c.status === 'fail'));
  }
});

test('a report read with the wrong adapter is refused', () => {
  assert.equal(V.checkAttestation(RP.report, RP.nonce, { service: H.MODEL_SERVICE, model: RP.model, algo: 'ed25519' }).ok, false);
  const nonce = crypto.randomBytes(32).toString('hex');
  const ofModel = H.makeReport({ model: 'm/one', nonce, modelKey: H.ed25519Key(), gatewayKey: H.ed25519Key() });
  assert.equal(read(ofModel, nonce, { model: 'm/one', rootFingerprint: H.testChain().fingerprint }).ok, false);
});

test('the recorded gateway quote can carry a proof: Intel\'s four signatures hold and the transaction fits', () => {
  const text = `${'1'.repeat(64)}:${'2'.repeat(64)}`;
  const instructions = W.chainInstructions({ quote: W.unhex(RP.report.intel_quote), signature: new Uint8Array(64), text });
  const tx = W.build({ payer: W.b58encode(new Uint8Array(32).fill(7)), blockhash: W.b58encode(W.unhex(RP.nonce)), instructions });
  const proof = W.readProof(tx.bytes);
  assert.deepEqual(proof.steps.map(P.verifyStep), [true, true, true, true, false], 'all but the answer, which nobody signed here');
  assert.ok(proof.links.every((l) => l.ok));
  assert.equal(proof.fresh, true);
  assert.equal(proof.answer.signer, RP.report.signing_address, 'the key comes out of the quote');
  assert.equal(proof.answer.model, null, 'a gateway does not sign the model name');
  assert.ok(tx.bytes.length < W.LIMIT.v1);
});

// ---- answer signatures of the gateway kind (shape from the provider's documentation) ----

test('a gateway signs the two hashes; a model name in the text, another key or another answer is refused', () => {
  const key = H.ed25519Key();
  const [requestHash, responseHash] = ['request', 'answer'].map((s) => H.sha('sha256', s).toString('hex'));
  const ctx = { model: 'm/one', requestHash, responseHash, attestation: { modelSigners: [], gatewaySigner: key.hex, algo: 'ed25519' } };
  const signed = (text, k = key) => ({ api_version: 'aci/1', text, signature: k.sign(text), signing_address: k.hex, signing_algo: 'ed25519', receipt: {} });
  const good = V.checkSignature(signed(`${requestHash}:${responseHash}`), ctx);
  assert.equal(good.status, 'verified', good.reason);
  assert.deepEqual([good.kind, good.algo, good.signer, good.text], ['gateway', 'ed25519', key.hex, `${requestHash}:${responseHash}`]);
  assert.equal(good.signature.length, 128);
  assert.match(V.checkSignature(signed(`m/one:${requestHash}:${responseHash}`), ctx).reason, /signer is not the attested key/);
  assert.match(V.checkSignature({ ...signed(`${requestHash}:${responseHash}`), signature_kind: 'provider_tee' }, ctx).reason, /signed text does not match/);
  assert.match(V.checkSignature(signed(`${requestHash}:${responseHash}`, H.ed25519Key()), ctx).reason, /signer is not the attested key/);
  assert.match(V.checkSignature(signed(`${requestHash}:${requestHash}`), ctx).reason, /response hash/);
  assert.equal(V.checkSignature({ error: { message: 'receipt id not found', type: 'not_found' } }, ctx).status, 'unavailable');
});
