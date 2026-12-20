'use strict';
// Verify: attestation checks on recorded reports of RedPill's gateway enclave and on
// synthetic reports of model enclaves, plus response signature checks.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const V = require('../src/verify.js');
const Q = require('../src/quote.js');
const { PROVIDERS } = require('../src/providers.js');
const H = require('./helpers.js');

const ED = H.fixture('redpill-full-capture');
const EC = H.fixture('redpill-report-ecdsa');
const clone = (o) => JSON.parse(JSON.stringify(o));
const status = (r, id) => (r.checks.find((c) => c.id === id) || {}).status;
const real = (rec, algo, report = rec.report) => V.checkAttestation(report, rec.nonce, { service: PROVIDERS.redpill, model: rec.model, algo });

// Two machines that run the model, each with its own quote for the same key, and the gateway in front of them.
const nonce = crypto.randomBytes(32).toString('hex');
const modelKey = H.ed25519Key();
const gatewayKey = H.ed25519Key();
const MODELS = H.makeReport({ model: 'm/one', nonce, modelKey, gatewayKey, machines: 2 });
const read = (report, more = {}) => V.checkAttestation(report, more.nonce || nonce, { service: H.MODEL_SERVICE, model: 'm/one', algo: 'ed25519', rootFingerprint: H.testChain().fingerprint, ...more });

test('recorded report (ed25519): every local check passes, incl. Intel quote chain', () => {
  const r = real(ED, 'ed25519');
  assert.equal(r.ok, true, r.error);
  for (const id of ['report', 'algo', 'tdx', 'quote-chain', 'debug', 'nonce-bound', 'signer-bound', 'config', 'rtmr3', 'gpu-nonce']) assert.equal(status(r, id), 'ok', id);
  assert.equal(status(r, 'tcb'), 'skip');
  assert.equal(status(r, 'gpu-verdict'), 'skip');
  assert.equal(r.signer, ED.report.signing_address.toLowerCase());
});

test('recorded report (ecdsa): 20-byte signer binding passes', () => {
  assert.match(EC.report.signing_address, /^0x[0-9a-f]{40}$/i);
  const r = real(EC, 'ecdsa');
  assert.equal(r.ok, true, r.error);
  assert.equal(status(r, 'signer-bound'), 'ok');
  assert.equal(status(real(EC, 'ecdsa', { ...EC.report, signing_address: '0x' + 'ab'.repeat(20) }), 'signer-bound'), 'fail');
});

test('model enclaves: every local check passes, and every quote whose key may sign an answer is kept', () => {
  const r = read(MODELS);
  assert.equal(r.ok, true, r.error);
  for (const id of ['report', 'algo', 'nonce-echo', 'tdx', 'quote-chain', 'debug', 'nonce-bound', 'signer-bound', 'config', 'rtmr3', 'gpu-nonce', 'gateway']) {
    assert.equal(status(r, id), 'ok', id);
  }
  assert.equal(status(r, 'tcb'), 'skip');
  assert.equal(status(r, 'gpu-verdict'), 'skip');
  assert.equal(r.signer, modelKey.hex);
  assert.equal(r.gatewaySigner, gatewayKey.hex);
  const quotes = [...MODELS.model_attestations, MODELS.gateway_attestation].map((m) => ({ signer: m.signing_address, quote: m.intel_quote }));
  assert.deepEqual(r.evidence, quotes, 'the models and the gateway');
});

test('nonce mismatch: a report for another nonce fails', () => {
  const r = read(MODELS, { nonce: crypto.randomBytes(32).toString('hex') });
  assert.equal(r.ok, false);
  assert.equal(status(r, 'nonce-echo'), 'fail');
  assert.equal(status(r, 'nonce-bound'), 'fail');
});

test('a changed byte in the quote breaks the signature chain', () => {
  const rep = clone(MODELS);
  const q = Buffer.from(rep.model_attestations[0].intel_quote, 'hex');
  q[300] ^= 1; // inside the signed TD report (mr_owner)
  rep.model_attestations[0].intel_quote = q.toString('hex');
  const r = read(rep);
  assert.equal(status(r, 'quote-chain'), 'fail');
  assert.equal(r.ok, false);
});

test('a swapped signer is not bound by the quote', () => {
  const rep = clone(MODELS);
  rep.model_attestations[0].signing_address = 'ab'.repeat(32);
  assert.equal(status(read(rep), 'signer-bound'), 'fail');
});

test('a changed event log no longer replays to RTMR3', () => {
  const rep = clone(MODELS);
  const ev = rep.model_attestations[0].event_log.find((e) => e.imr === 3);
  ev.event_payload = '00' + ev.event_payload.slice(2);
  ev.digest = '';
  assert.equal(status(read(rep), 'rtmr3'), 'fail');
});

test('empty model_attestations is refused', () => {
  const r = read({ gateway_attestation: MODELS.gateway_attestation, model_attestations: [] });
  assert.equal(r.ok, false);
  assert.equal(status(r, 'report'), 'fail');
});

test('one bad candidate among good ones is enough to refuse, and so is a missing or broken gateway', () => {
  const good = MODELS.model_attestations[0];
  const gateway = MODELS.gateway_attestation;
  const check = (model_attestations, gateway_attestation = gateway) => read({ model_attestations, gateway_attestation });
  assert.equal(check([good, good]).ok, true);
  for (const bad of [null, {}, { ...good, intel_quote: '00' }, { ...good, request_nonce: undefined }, { ...good, nvidia_payload: null }]) {
    assert.equal(check([good, bad]).ok, false);
    assert.equal(check([bad, good]).ok, false);
  }
  assert.equal(check([good], null).ok, false);
  assert.equal(status(check([good], null), 'gateway'), 'fail');
  assert.equal(status(check([good], { ...gateway, request_nonce: undefined }), 'gateway'), 'fail', 'a service that echoes the nonce has to do it');
});

test('two machines that sign with different keys are refused: an answer must have one signer', () => {
  const other = H.makeReport({ model: 'm/one', nonce, modelKey: H.ed25519Key(), gatewayKey }).model_attestations[0];
  const r = read({ ...MODELS, model_attestations: [MODELS.model_attestations[0], other] });
  assert.equal(r.ok, false);
  assert.equal(status(r, 'one-signer'), 'fail');
});

test('the Intel root is pinned by fingerprint', () => {
  const q = Q.parseQuote(ED.report.intel_quote);
  assert.equal(Q.verifyQuoteChain(q).ok, true);
  const other = Q.verifyQuoteChain(q, { rootFingerprint: 'AA:'.repeat(31) + 'AA' });
  assert.equal(other.ok, false);
});

test('synthetic report: passes with its own pinned test root, fails against the Intel pin', () => {
  const make = (more) => H.makeReport({ model: 'm/one', nonce, modelKey, gatewayKey, ...more });
  assert.equal(read(make()).ok, true);
  assert.equal(read(make(), { rootFingerprint: undefined }).ok, false);
  assert.equal(status(read(make({ debug: true })), 'debug'), 'fail');
  assert.equal(status(read(make({ gpuNonce: 'ef'.repeat(32) })), 'gpu-nonce'), 'fail');
});

// ---- the app config in MRCONFIGID, in the two forms dstack writes ----

test('app config, version 1 and version 3: both recorded forms are read, and any change is refused', () => {
  const old = H.fixture('redpill-report-ed25519');
  const version = (rec) => Q.parseQuote(rec.report.intel_quote).mrConfigId[0];
  assert.deepEqual([version(old), version(ED)], [1, 3]);
  for (const rec of [old, ED]) {
    assert.equal(status(real(rec, 'ed25519'), 'config'), 'ok');
    const rep = clone(rec.report);
    rep.attestation.evidence.app_compose += ' ';
    assert.equal(status(real(rec, 'ed25519', rep), 'config'), 'fail', 'one space more in the config');
  }
  // Version 3 names more than the config. Everything it names is compared, and the log has to be there.
  const withLog = (edit) => {
    const rep = clone(ED.report);
    const log = JSON.parse(rep.attestation.evidence.event_log);
    rep.attestation.evidence.event_log = JSON.stringify(edit(log) || log);
    return status(real(ED, 'ed25519', rep), 'config');
  };
  assert.equal(withLog(() => {}), 'ok');
  for (const event of ['app-id', 'instance-id', 'key-provider']) {
    assert.equal(withLog((log) => log.filter((e) => e.event !== event)), 'fail', `${event} left out`);
    assert.equal(withLog((log) => { const e = log.find((x) => x.event === event); e.event_payload = e.event_payload.replace(/\d(?=[^\d]*$)/, (d) => (Number(d) + 1) % 10); }), 'fail', `${event} changed`);
  }
  assert.equal(withLog(() => []), 'fail');
});

test('app config, version 3: the fields that only some machines write', () => {
  const compose = JSON.stringify({ name: 'oberig-test', manifest_version: 3, init_script: ['echo one', 'echo two'] });
  const events = { 'app-id': '11'.repeat(20), 'instance-id': '44'.repeat(20), 'key-provider': Buffer.from('{"name":"kms","id":"3333"}').toString('hex'), 'gpu-policy-hash': '55'.repeat(32), 'app-epoch': '00000102' };
  const hash = (s) => H.sha('sha256', s).toString('hex');
  // Written out by hand after MrConfigV3 in dstack 0.6.7: sorted keys, no spaces.
  const document = (o) => `{${o.epoch ? '"app_epoch":258,' : ''}"app_id":"${'11'.repeat(20)}","compose_hash":"${hash(compose)}",${o.gpu ? `"gpu_policy_hash":"${'55'.repeat(32)}",` : ''}${o.scripts ? `"init_script_hashes":["${hash('echo one')}","${hash('echo two')}"],` : ''}"instance_id":"${'44'.repeat(20)}","key_provider":"kms","key_provider_id":"3333","version":3}`;
  const check = (text, app = compose, more = {}) => {
    const configId = Buffer.concat([Buffer.from([3]), H.sha('sha256', 'dstack-mr-config-v3:', Buffer.from([0]), text), Buffer.alloc(15)]);
    const q = H.makeQuote({ signer: modelKey.raw, nonce, compose, events: { ...events, ...more }, configId });
    const rep = { signing_address: modelKey.hex, signing_algo: 'ed25519', request_nonce: nonce, intel_quote: q.quote, event_log: q.events, info: { tcb_info: { app_compose: app } } };
    return status(V.checkOne(rep, nonce, { rootFingerprint: H.testChain().fingerprint }), 'config');
  };
  for (const epoch of [false, true]) for (const gpu of [false, true]) for (const scripts of [false, true]) assert.equal(check(document({ epoch, gpu, scripts })), 'ok', JSON.stringify({ epoch, gpu, scripts }));
  const all = document({ epoch: true, gpu: true, scripts: true });
  assert.equal(check(all, compose.replace('echo one', 'echo 0ne')), 'fail', 'another config');
  assert.equal(check(all, compose, { 'app-epoch': '00000103' }), 'fail');
  assert.equal(check(all, compose, { 'gpu-policy-hash': '56'.repeat(32) }), 'fail');
  assert.equal(check(all.replace(':3}', ':3,"x":1}')), 'fail', 'a field that is not known');
  assert.equal(check(document({}).replace('"instance_id"', '"instance_iD"')), 'fail');
});

function sigCase() {
  const key = H.ed25519Key();
  const req = H.sha('sha256', 'request bytes').toString('hex');
  const resp = H.sha('sha256', 'response bytes').toString('hex');
  const text = `m/one:${req}:${resp}`;
  const sig = { text, signature: key.sign(text), signing_address: key.hex, signing_algo: 'ed25519', signature_kind: 'provider_tee' };
  const ctx = { model: 'm/one', requestHash: req, responseHash: resp, attestation: { modelSigners: [key.hex], gatewaySigner: null, algo: 'ed25519' } };
  return { key, sig, ctx };
}

test('response signature ok: model TEE key over model:request:response', () => {
  const { sig, ctx } = sigCase();
  const r = V.checkSignature(sig, ctx);
  assert.equal(r.status, 'verified', r.reason);
  assert.equal(r.kind, 'provider_tee');
});

test('bad signature is caught', () => {
  const { sig, ctx } = sigCase();
  const bad = { ...sig, signature: (sig.signature[0] === 'a' ? 'b' : 'a') + sig.signature.slice(1) };
  const r = V.checkSignature(bad, ctx);
  assert.equal(r.status, 'failed');
  assert.match(r.reason, /does not verify/);
});

test('signature over other bytes is caught (hash mismatch)', () => {
  const { sig, ctx } = sigCase();
  const r = V.checkSignature(sig, { ...ctx, responseHash: H.sha('sha256', 'something else').toString('hex') });
  assert.equal(r.status, 'failed');
  assert.match(r.reason, /response hash/);
});

test('a valid signature from a key that was not attested is refused', () => {
  const { sig, ctx } = sigCase();
  const r = V.checkSignature(sig, { ...ctx, attestation: { modelSigners: ['cd'.repeat(32)], algo: 'ed25519' } });
  assert.equal(r.status, 'failed');
  assert.match(r.reason, /signer/);
});

test('gateway signatures use request:response and the gateway key', () => {
  const key = H.ed25519Key();
  const text = `${'1'.repeat(64)}:${'2'.repeat(64)}`;
  const r = V.checkSignature({ text, signature: key.sign(text), signing_address: key.hex, signing_algo: 'ed25519', signature_kind: 'gateway' },
    { model: 'm', requestHash: '1'.repeat(64), responseHash: '2'.repeat(64), attestation: { modelSigners: [], gatewaySigner: key.hex, algo: 'ed25519' } });
  assert.equal(r.status, 'verified');
});

test('unavailable results are not treated as signatures', () => {
  assert.equal(V.checkSignature({ error_code: 'stream_disconnected', message: 'gone' }, {}).status, 'unavailable');
  assert.equal(V.checkSignature(null, {}).status, 'unavailable');
});

test('ECDSA path: EIP-191 signature recovers the signing address', () => {
  // Public test vector (private key 0x4c08...2318, message "Some data").
  const sig = '0x' + ['b91467e570a6466aa9e9876cbcd013baba02900b8979d43fe208a4a4f339f5fd', '6007e74cd82e037b800186422fc2da167c747ef045e5d18a5f5d4300f8e1a029', '1c'].join('');
  assert.equal(V.verifyEcdsa('Some data', sig, '0x2c7536E3605D9C16a7a3D7b1898e529396a65c23'), true);
  assert.equal(V.verifyEcdsa('Other data', sig, '0x2c7536E3605D9C16a7a3D7b1898e529396a65c23'), false);
});

test('attest() refuses when the service binds a different nonce', async () => {
  for (const kind of ['redpill', 'model']) {
    const up = await H.mockProvider(kind, { tamper: { nonce: true } });
    try {
      const r = await V.attest(H.configFor(kind, { baseUrl: up.base }), { rootFingerprint: up.rootFingerprint });
      assert.equal(r.ok, false);
      assert.match(r.error, /nonce/);
    } finally { await up.close(); }
  }
});

test('attest() passes against a well-behaved mock and pins every signer', async () => {
  for (const kind of ['redpill', 'model']) {
    const up = await H.mockProvider(kind);
    try {
      const r = await V.attest(H.configFor(kind, { baseUrl: up.base }), { rootFingerprint: up.rootFingerprint });
      assert.equal(r.ok, true, r.error);
      assert.deepEqual(r.modelSigners, kind === 'model' ? [up.modelKey.hex] : []);
      assert.equal(r.gatewaySigner, up.gatewayKey.hex);
    } finally { await up.close(); }
  }
});

test('shortSigner matches the banner format', () => {
  assert.equal(V.shortSigner('3f2a00000000000000000000000000000000009c1b'), '0x3f2a…9c1b');
});
