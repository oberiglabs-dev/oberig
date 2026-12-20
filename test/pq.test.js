'use strict';
// Post-quantum fee payers on edgenet (src/solana/pq.js). Nothing here touches the network.

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const W = require('../src/solana/wire.js');
const PQ = require('../src/solana/pq.js');
const recorded = require('./fixtures/proof-tx.json');

const mlDsa = (() => { try { crypto.generateKeyPairSync('ml-dsa-44'); return true; } catch { return false; } })();
const options = { skip: mlDsa ? false : 'this Node.js has no ML-DSA' };
const v1 = { bytes: W.unb64(recorded.transaction) };
v1.message = W.parse(v1.bytes).message;
const pays = (payer) => {
  const tx = W.parse(v1.bytes);
  return W.build({ payer, blockhash: tx.blockhash, instructions: tx.instructions.map((ix) => ({ program: ix.program, accounts: [], data: ix.data })) });
};

test('curve check: Ed25519 keys are on it, about half of all other strings are not', () => {
  for (let i = 0; i < 20; i++) {
    const { x } = crypto.generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
    assert.strictEqual(PQ.onCurve(Buffer.from(x, 'base64url')), true);
  }
  const hits = Array.from({ length: 200 }, (_, i) => PQ.onCurve(crypto.createHash('sha256').update(`point ${i}`).digest())).filter(Boolean).length;
  assert.ok(hits > 60 && hits < 140, `${hits} of 200`);
});

test('an address belongs to one key and is never on the curve', () => {
  const key = crypto.createHash('shake256', { outputLength: PQ.PUBLIC_KEY }).update('a key').digest();
  const a = PQ.addressOf(new Uint8Array(key));
  assert.strictEqual(PQ.onCurve(a.address), false);
  assert.deepStrictEqual(PQ.addressOf(new Uint8Array(key)), a);
  key[0] ^= 1;
  assert.notDeepStrictEqual(PQ.addressOf(new Uint8Array(key)).address, a.address);
});

test('a v2 transaction is the v1 message with another version byte and a typed signature', options, () => {
  const signer = PQ.createSigner();
  const mine = pays(signer.address);
  const tx = PQ.toV2(mine, signer);
  assert.strictEqual(tx.bytes.length, v1.bytes.length - 64 + PQ.TYPED);
  assert.strictEqual(tx.bytes.length, 7388);
  assert.strictEqual(tx.bytes[0], 0x82);
  assert.ok(W.equal(tx.bytes.subarray(1, tx.message[1]), mine.bytes.subarray(1, mine.message[1])));
  const back = PQ.fromV2(tx.bytes);
  assert.strictEqual(back.signed, true);
  assert.strictEqual(back.payer, signer.address);
  assert.strictEqual(W.readProof(back.v1).ok, true); // the proof inside is untouched
});

test('the post-quantum signature covers every byte of the message and belongs to one address', options, () => {
  const signer = PQ.createSigner();
  const tx = PQ.toV2(pays(signer.address), signer);
  for (const at of [12, 700, 3000, tx.message[1] - 1, tx.message[1] + 5, tx.bytes.length - 1]) {
    const bad = tx.bytes.slice();
    bad[at] ^= 1;
    let signed = false;
    try { signed = PQ.fromV2(bad).signed; } catch { /* no longer a transaction at all */ }
    assert.strictEqual(signed, false, `byte ${at}`);
  }
  // Signed by somebody else, for an address that is not theirs.
  const other = PQ.createSigner();
  const stolen = PQ.toV2(pays(signer.address), { ...other, address: signer.address });
  assert.strictEqual(PQ.fromV2(stolen.bytes).signed, false);
});

test('the map names every byte', options, () => {
  const signer = PQ.createSigner();
  const { bytes } = PQ.toV2(pays(signer.address), signer);
  const map = PQ.describe(bytes);
  let at = 0;
  for (const s of map) { assert.strictEqual(s.start, at); at = s.end; }
  assert.strictEqual(at, bytes.length);
  const size = (id) => map.filter((s) => s.id === id).reduce((n, s) => n + s.end - s.start, 0);
  assert.strictEqual(size('pqkey'), PQ.PUBLIC_KEY);
  assert.strictEqual(size('pqsig'), PQ.SIGNATURE);
});

test('anything else is refused', () => {
  assert.throws(() => PQ.fromV2(v1.bytes), /v2 transaction/);
  assert.throws(() => PQ.fromV2(new Uint8Array(0)), /v2 transaction/);
  assert.throws(() => PQ.fromV2(new Uint8Array(9000).fill(0x82)), /v2 transaction/);
  assert.strictEqual(PQ.toV2({ ...v1 }).bytes.length, v1.bytes.length + 1); // a stand-in payer: an empty Ed25519 signature
});
