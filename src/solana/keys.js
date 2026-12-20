'use strict';
// Solana keypairs: 64 bytes, a 32-byte seed followed by the public key it gives.
// Errors never repeat the input.

const crypto = require('node:crypto');
const W = require('./wire.js');

const PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex'); // DER prefix of an Ed25519 seed

const privateKey = (seed) => crypto.createPrivateKey({ key: Buffer.concat([PKCS8, Buffer.from(seed)]), format: 'der', type: 'pkcs8' });
const publicKey = (seed) => new Uint8Array(Buffer.from(crypto.createPublicKey(privateKey(seed)).export({ format: 'jwk' }).x, 'base64url'));

/**
 * True when 64 bytes are a Solana secret key and not a signature or any other 64 bytes:
 * the second half has to be the public key of the first half. A pattern cannot tell them
 * apart, this can.
 */
function isKeypair(bytes) {
  return bytes.length === 64 && W.equal(publicKey(bytes.subarray(0, 32)), bytes.subarray(32, 64));
}

/** SOLANA_PRIVATE_KEY as base58 or as the JSON array a Solana CLI keypair file holds. */
function keypairFromSecret(text) {
  const t = String(text || '').trim();
  let bytes = null;
  try { bytes = t.startsWith('[') ? Uint8Array.from(JSON.parse(t)) : W.b58decode(t); } catch { bytes = null; }
  if (!bytes || bytes.length !== 64) throw new Error('SOLANA_PRIVATE_KEY must be a 64-byte secret key, in base58 or as a JSON array of numbers');
  if (!isKeypair(bytes)) throw new Error('SOLANA_PRIVATE_KEY is not a valid keypair: its public half does not belong to its secret half');
  const key = privateKey(bytes.subarray(0, 32));
  const address = W.b58encode(bytes.subarray(32));
  bytes.fill(0); // from here on the secret lives only in node:crypto's key object
  return { address, sign: (message) => new Uint8Array(crypto.sign(null, message, key)) };
}

module.exports = { isKeypair, keypairFromSecret, publicKey };
