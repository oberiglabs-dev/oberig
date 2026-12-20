'use strict';
// Solana keys: a secret key and a signature are both 64 bytes. Only one of them is a keypair.

const test = require('node:test');
const assert = require('node:assert/strict');
const util = require('node:util');
const W = require('../src/solana/wire.js');
const { isKeypair, keypairFromSecret, publicKey } = require('../src/solana/keys.js');
const K = require('./solana-mock.js');

// RFC 8032, 7.1: seed, public key, message and signature of test 3.
const RFC = {
  seed: 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7', key: 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025', msg: 'af82',
  sig: '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a',
};
const pair = () => { const seed = K.random(32); return W.concat([seed, publicKey(seed)]); };

test('the public key of a seed, as published', () => assert.equal(W.hex(publicKey(W.unhex(RFC.seed))), RFC.key));

test('isKeypair: true for a secret key, false for a signature and for any other 64 bytes', () => {
  assert.equal(isKeypair(W.unhex(RFC.seed + RFC.key)), true);
  assert.equal(isKeypair(W.unhex(RFC.sig)), false, 'a signature has the same length and looks the same in base58');
  for (let i = 0; i < 50; i++) {
    assert.equal(isKeypair(pair()), true);
    assert.equal(isKeypair(Buffer.from(pair())), true);
    assert.equal(isKeypair(K.random(64)), false);
    assert.equal(isKeypair(K.ed().sign(K.random(40))), false);
  }
  const bent = pair();
  bent[63] ^= 1;
  assert.equal(isKeypair(bent), false);
  for (const n of [0, 32, 63, 65]) assert.equal(isKeypair(K.random(n)), false, `${n} bytes`);
  assert.equal(isKeypair(new Uint8Array(64)), false);
});

test('a key from the environment signs for its address, in both forms people have', () => {
  const b = W.unhex(RFC.seed + RFC.key);
  for (const text of [W.b58encode(b), `  ${W.b58encode(b)}\n`, JSON.stringify([...b]), ` [${[...b].join(', ')}] `]) {
    const k = keypairFromSecret(text);
    assert.equal(k.address, W.b58encode(W.unhex(RFC.key)));
    assert.equal(W.hex(k.sign(W.unhex(RFC.msg))), RFC.sig);
  }
});

test('a wrong key is refused without being repeated, and a good one never prints itself', () => {
  const b = pair();
  const text = W.b58encode(b);
  const swapped = W.concat([b.subarray(32), b.subarray(0, 32)]);
  const bad = [undefined, '', 'hello world', text.slice(1), text + '1', W.b58encode(b.subarray(0, 32)), JSON.stringify([...b].slice(1)), '[1,2', '["a"]', W.b58encode(swapped), W.b58encode(K.random(64)), `ed25519:${text}`];
  for (const s of bad) {
    assert.throws(() => keypairFromSecret(s), (err) => {
      assert.match(err.message, /^SOLANA_PRIVATE_KEY (must be|is not a valid keypair)/);
      const shown = err.message + util.inspect(err);
      for (const part of [text.slice(4, 20), W.hex(b).slice(0, 16), [...b].slice(0, 5).join(',')]) assert.ok(!shown.includes(part), 'the error repeats the key');
      return true;
    });
  }
  const shown = util.inspect(keypairFromSecret(text), { depth: 9, showHidden: true }) + JSON.stringify(keypairFromSecret(text));
  assert.ok(!shown.includes(text) && !shown.includes(W.hex(b.subarray(0, 32))) && !shown.includes([...b].slice(0, 5).join(', ')));
});
