'use strict';
// Post-quantum fee payers. A v2 transaction (SIMD-0759) can be signed with ML-DSA-44
// instead of Ed25519 and may hold 8,192 bytes (SIMD-0742). Both run on edgenet, Solana's
// public test cluster, and not on mainnet: this is an experiment with test SOL.
//
// Only the transaction's own signature becomes post-quantum. The proof inside it does not:
// Intel signs with P-256 and the enclave with Ed25519.

const crypto = require('node:crypto');
const W = require('./wire.js');

const EDGENET = {
  id: 'edgenet', name: 'Solana edgenet', rpc: ['https://edgenet.solana.com'], limit: 8192,
  genesis: 'wnK3YuJPu95kQmNkCsSNZVphQBANPDxqXVrwBQndFWk', explorer: (id) => `https://explorer.solana.com/tx/${id}?cluster=edgenet`,
};
const PUBLIC_KEY = 1312;
const SIGNATURE = 2420;
const TYPED = 2 + PUBLIC_KEY + SIGNATURE; // scheme, bump, key, signature
const SPKI = Buffer.from('30820532300b06096086480165030403110382052100', 'hex'); // DER prefix of an ML-DSA-44 public key

// Edwards25519: is this 32-byte string a point on the curve? A typed signer's address must not be,
// so that no Ed25519 key can ever sign for it.
const P = 2n ** 255n - 19n;
const D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;
function power(base, exponent) {
  let out = 1n;
  for (let b = base % P, e = exponent; e > 0n; e >>= 1n, b = b * b % P) if (e & 1n) out = out * b % P;
  return out;
}
function onCurve(address) {
  const be = Uint8Array.from(address).reverse();
  be[0] &= 127; // the top bit is the sign of x
  const y = BigInt('0x' + W.hex(be));
  if (y >= P) return false;
  const x2 = (y * y - 1n + P) * power(D * y % P * y + 1n, P - 2n) % P;
  return x2 === 0n || power(x2, (P - 1n) / 2n) === 1n;
}

const derive = (publicKey, bump) => W.sha256(W.concat([W.utf8('typed-signer'), Uint8Array.of(1), W.sha256(publicKey), Uint8Array.of(bump), new Uint8Array(32), W.utf8('ProgramDerivedAddress')]));

/** The address of an ML-DSA-44 public key, with the largest bump that lands off the curve. */
function addressOf(publicKey) {
  for (let bump = 255; bump >= 0; bump--) {
    const address = derive(publicKey, bump);
    if (!onCurve(address)) return { address, bump };
  }
  throw new Error('this key has no address');
}

/** A throwaway ML-DSA-44 signer: made in memory, gone when the command ends. */
function createSigner() {
  let pair;
  try { pair = crypto.generateKeyPairSync('ml-dsa-44'); } catch {
    throw new Error(`post-quantum signing needs Node.js 24.8 or newer (this is ${process.version})`);
  }
  const spki = pair.publicKey.export({ format: 'der', type: 'spki' });
  const publicKey = new Uint8Array(spki.subarray(spki.length - PUBLIC_KEY));
  const { address, bump } = addressOf(publicKey);
  // The address is the signing context, so a signature is good for one address only.
  return { address: W.b58encode(address), bump, publicKey, sign: (message) => new Uint8Array(crypto.sign(null, message, { key: pair.privateKey, context: Buffer.from(address) })) };
}

/**
 * A v1 transaction from W.build() as a v2 transaction. The message is the same but for its
 * version byte; the signature after it names its scheme. Without a signer the space holds
 * an empty Ed25519 signature, for dry runs with a stand-in fee payer.
 */
function toV2(v1, signer = null) {
  const message = v1.bytes.slice(...v1.message);
  message[0] = 0x82;
  const bytes = W.concat([message, signer ? W.concat([Uint8Array.of(1, signer.bump), signer.publicKey, signer.sign(message)]) : new Uint8Array(65)]);
  if (bytes.length > EDGENET.limit) throw new Error(`the transaction is ${bytes.length} bytes, the limit on edgenet is ${EDGENET.limit}`);
  return { version: 'v2', bytes, message: [0, message.length] };
}

/**
 * Takes a v2 transaction with one ML-DSA-44 signer apart: the same message as v1 bytes, which
 * wire.js reads, and whether the signature and the address belong together.
 */
function fromV2(bytes) {
  const end = bytes.length - TYPED;
  if (bytes[0] !== 0x82 || bytes[1] !== 1 || end < 74 || bytes.length > EDGENET.limit || bytes[end] !== 1) throw new Error('a v2 transaction with one post-quantum signer expected');
  const v1 = W.concat([bytes.subarray(0, end), new Uint8Array(64)]);
  v1[0] = 0x81;
  const tx = W.parse(v1); // refuses anything that does not end exactly where the signature starts
  const bump = bytes[end + 1];
  const publicKey = bytes.slice(end + 2, end + 2 + PUBLIC_KEY);
  const address = derive(publicKey, bump);
  let signed = false;
  if (!onCurve(address) && W.b58encode(address) === tx.keys[0]) {
    let key;
    try { key = crypto.createPublicKey({ key: Buffer.concat([SPKI, publicKey]), format: 'der', type: 'spki' }); } catch {
      throw new Error(`checking a post-quantum signature needs Node.js 24.8 or newer (this is ${process.version})`);
    }
    signed = crypto.verify(null, bytes.slice(0, end), { key, context: Buffer.from(address) }, bytes.slice(end + 2 + PUBLIC_KEY));
  }
  return { v1, payer: tx.keys[0], signed, end };
}

/** What every byte of a v2 transaction is, like W.describe for v1. */
function describe(bytes) {
  const { v1, end } = fromV2(bytes);
  const map = W.describe(v1).filter((s) => s.start < end);
  map[0] = { ...map[0], label: 'transaction version 2' };
  return map.concat(
    { id: 'frame', label: 'signature scheme and bump', start: end, end: end + 2 },
    { id: 'pqkey', label: "the fee payer's post-quantum key (ML-DSA-44)", start: end + 2, end: end + 2 + PUBLIC_KEY },
    { id: 'pqsig', label: "the fee payer's post-quantum signature (ML-DSA-44)", start: end + 2 + PUBLIC_KEY, end: bytes.length },
  );
}

const ask = async (rpc, bytes, sigVerify) => {
  const r = await rpc.call('simulateTransaction', [W.b64(bytes), { encoding: 'base64', sigVerify, replaceRecentBlockhash: false, commitment: 'confirmed' }]);
  return { err: r.value.err, units: r.value.unitsConsumed, fee: r.value.fee, slot: r.context.slot, node: r.context.apiVersion };
};

module.exports = { EDGENET, PUBLIC_KEY, SIGNATURE, TYPED, onCurve, addressOf, createSigner, toV2, fromV2, describe, ask };
