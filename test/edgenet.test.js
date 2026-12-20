'use strict';
// oberig prove --network edgenet, against an in-memory cluster that checks ML-DSA-44 signatures
// and runs the signature programs of solana-mock.js. Nothing here reaches a network.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const W = require('../src/solana/wire.js');
const PQ = require('../src/solana/pq.js');
const V = require('../src/verify.js');
const C = require('../src/commands/prove.js');
const H = require('./helpers.js');
const K = require('./solana-mock.js');
const recorded = require('./fixtures/proof-tx.json');
const sample = require('../src/solana/sample.json');

const mlDsa = (() => { try { crypto.generateKeyPairSync('ml-dsa-44'); return true; } catch { return false; } })();
const options = { skip: mlDsa ? false : 'this Node.js has no ML-DSA' };

function mockEdgenet(opts = {}) {
  const s = { calls: [], sent: [], funded: new Set(), leader: K.address(), blockhash: K.address(), looks: 0, ...opts };
  const simulate = (bytes, sigVerify) => {
    const pq = bytes[bytes.length - PQ.TYPED] === 1 && bytes.length > 7000;
    const tx = pq ? PQ.fromV2(bytes) : { v1: W.concat([Uint8Array.of(0x81), bytes.subarray(1, bytes.length - 65), new Uint8Array(64)]) };
    const run = K.execute(W.parse(tx.v1));
    const payer = W.parse(tx.v1).keys[0];
    let { err } = run;
    if (sigVerify && !(pq && tx.signed) && !s.lenient) err = 'SignatureFailure';
    else if (payer !== s.leader && !s.funded.has(payer)) err = 'InvalidAccountForFee';
    return { context: { slot: 1277424, apiVersion: '5.0.0-alpha.2' }, value: { err, fee: run.fee, unitsConsumed: run.units, logs: [] } };
  };
  const methods = {
    getGenesisHash: () => s.genesis || PQ.EDGENET.genesis,
    getSlotLeader: () => s.leader,
    getLatestBlockhash: () => ({ value: { blockhash: s.blockhash, lastValidBlockHeight: 500 }, context: { slot: 1277400 } }),
    getBlockHeight: () => 400,
    requestAirdrop: ([address]) => { s.airdrop = address; return 'f'.repeat(64); },
    getBalance: ([address]) => { if (!s.dry && s.airdrop === address && ++s.looks > 1) s.funded.add(address); return { value: s.funded.has(address) ? 100000000 : 0 }; },
    simulateTransaction: ([b64, o]) => simulate(W.unb64(b64), o.sigVerify),
    sendTransaction: ([b64]) => { const bytes = W.unb64(b64); assert.equal(simulate(bytes, true).value.err, null); s.sent.push(bytes); return 'ab'.repeat(32); },
    getSignatureStatuses: () => ({ value: [s.sent.length ? { slot: 1277430, confirmationStatus: 'confirmed', err: s.fails || null } : null] }),
  };
  s.handle = (url, init) => {
    if (url.host !== 'edgenet.solana.com') return null;
    const { id, method, params } = JSON.parse(init.body);
    s.calls.push(method);
    return { ok: true, status: 200, headers: { get: () => null }, json: async () => ({ jsonrpc: '2.0', id, result: methods[method](params) }) };
  };
  return s;
}

/** The recorded sample, or with `gateway` an answer of the running gateway at the moment it was recorded. */
async function run(t, args = {}, { gateway = false, ...opts } = {}) {
  const s = mockEdgenet(gateway ? { blockhash: recorded.blockhash, ...opts } : opts);
  const asked = [];
  t.mock.method(V, 'attest', async (cfg, { nonce }) => {
    asked.push(cfg);
    assert.equal(nonce, W.hex(W.b58decode(s.blockhash)), 'the blockhash is the nonce');
    return { ok: true, evidence: [{ signer: sample.signer, quote: recorded.quote }] };
  });
  const out = { text: '', write: (x) => { out.text += x; } };
  const { text, signature, signer } = sample;
  const receipt = { hash: 'ab'.repeat(32), id: 'abab', time: Date.parse(sample.time), verdict: 'verified', model: sample.model, proof: { text, signature, signer, algo: 'ed25519', provider: 'model' } };
  const fetch = gateway ? K.online(s, K.mockGateway({ receipts: [receipt] })) : K.online(s);
  const code = await C.prove({ _: ['prove'], sample: !gateway, network: 'edgenet', ...args }, { loadConfig: (o = {}) => H.configFor(o.provider || 'redpill', o), env: {}, out, fetch, wait: async () => {} });
  return { code, text: out.text, s, asked };
}

test('dry run: the proof, the changed bit and the post-quantum signature, and nothing is sent', options, async (t) => {
  const r = await run(t);
  assert.equal(r.code, 0, r.text);
  assert.deepEqual(r.asked, [], 'the sample brings its own quote');
  assert.ok(!r.s.calls.includes('sendTransaction') && !r.s.calls.includes('requestAirdrop'));
  for (const want of ['7,388 of 8,192 bytes · one v2 transaction · 804 to spare', '3,654 bytes  the proof', "1,312 bytes  the signer's post-quantum key", '2,420 bytes  its signature',
    '✓ Solana edgenet accepts the proof', "✓ one bit of the answer's hash changed: refused", '✓ the ML-DSA-44 signature is accepted, and refused with one bit changed', 'nothing was sent']) assert.ok(r.text.includes(want), `missing: ${want}\n${r.text}`);
});

test('--send: the faucet pays, the transaction goes out once, and the link names it', options, async (t) => {
  const r = await run(t, { send: true });
  assert.equal(r.code, 0, r.text);
  assert.equal(r.s.sent.length, 1);
  const { signed, payer, v1 } = PQ.fromV2(r.s.sent[0]);
  assert.equal(signed, true);
  assert.equal(payer, r.s.airdrop);
  assert.equal(W.readProof(v1).answer.text, sample.text);
  assert.ok(r.text.includes(`https://explorer.solana.com/tx/${'ab'.repeat(32)}?cluster=edgenet`));
});

test('--json says the same, and whether the quote was made for this transaction', options, async (t) => {
  for (const gateway of [false, true]) {
    const r = await run(t, { json: true }, { gateway });
    const j = JSON.parse(r.text);
    assert.deepEqual([j.ok, j.dryRun, j.bytes, j.limit, j.version, j.accepted, j.changedBitRefused, j.signatureAccepted, j.sent], [true, true, 7388, 8192, 'v2', true, true, true, null]);
    assert.equal(j.signer.scheme, 'ML-DSA-44');
    assert.deepEqual([j.fresh, j.blockhash], [gateway, r.s.blockhash]);
    assert.deepEqual(r.asked.map((cfg) => [cfg.provider, cfg.model]), gateway ? [['model', sample.model]] : [], 'an answer of the gateway gets a fresh quote');
  }
});

test('a silent faucet, another cluster and a transaction that fails', options, async (t) => {
  await assert.rejects(run(t, { send: true }, { dry: true }), /faucet did not arrive/);
  await assert.rejects(run(t, {}, { genesis: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG' }), /not on Solana edgenet/);
  const failed = await run(t, { send: true }, { fails: { InstructionError: [0, { Custom: 2 }] } });
  assert.equal(failed.code, 1);
  assert.ok(failed.text.includes('✗'));
});

test('a cluster that does not check the signature gets no tick for it', options, async (t) => {
  const r = await run(t, {}, { lenient: true });
  assert.equal(r.code, 1);
  assert.ok(r.text.includes('✗ the ML-DSA-44 signature is not accepted'));
});
