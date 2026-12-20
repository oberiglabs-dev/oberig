'use strict';
// Stand-ins for the tests. Everything is in memory, nothing reaches a network:
//
//   mockSolana()   a Solana node: the JSON-RPC calls Oberig makes, with the checks a validator
//                  does. The two signature programs are written a second time here, from agave's
//                  source and with node:crypto only, so that wire.js can be wrong and be caught.
//   mockGateway()  the routes of a running gateway that the commands use
//   intelChain()   certificates, a quoting enclave, a quote and an answer of our own, shaped like
//                  Intel's, where any single part can be bent while every signature stays valid
//   online(...)    one fetch for all of them. Any other address fails.

const crypto = require('node:crypto');
const W = require('../src/solana/wire.js');
const M = require('../src/solana/merkle.js');
const { CLUSTERS } = require('../src/solana/rpc.js');

const bytes = (b) => new Uint8Array(b);
const random = (n = 32) => bytes(crypto.randomBytes(n));
const address = () => W.b58encode(random());

// ---- the signature programs, after agave precompiles/src/ed25519.rs and secp256r1.rs ----

const BAD = { key: 0, signature: 2, offsets: 3, size: 4 };
const HALF = BigInt('0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8'); // (n - 1) / 2 of P-256

/**
 * null when every signature verifies, else the program's error number. Compared with mainnet on
 * 2026-12-20, the only difference: node:crypto does not tell an Ed25519 key that is not a point from
 * a wrong signature, so that is error 2 here and error 0 there. Both refuse it.
 */
function precompile(curve, data, datas) {
  const ed = curve === 'ed25519';
  if (data.length < 2) return BAD.size;
  const n = data[0];
  if (n === 0) return ed && data.length === 2 ? null : BAD.size;
  if ((!ed && n > 8) || data.length < 2 + 14 * n) return BAD.size;
  for (let i = 0; i < n; i++) {
    const w = (j) => data.readUInt16LE(2 + 14 * i + 2 * j);
    const read = (at, ix, size) => {
      const from = ix === 0xffff ? data : datas[ix];
      return from && at + size <= from.length ? from.subarray(at, at + size) : null;
    };
    const sig = read(w(0), w(1), 64);
    if (!sig) return BAD.offsets;
    if (ed && sig[63] & 0xe0) return BAD.signature;
    const key = read(w(2), w(3), ed ? 32 : 33);
    const msg = read(w(4), w(6), w(5));
    if (!key || !msg) return BAD.offsets;
    let pub;
    try {
      if (ed) pub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: key.toString('base64url') }, format: 'jwk' });
      else {
        const s = BigInt('0x' + sig.subarray(32).toString('hex'));
        if (s === 0n || s > HALF) return BAD.signature;
        const xy = crypto.ECDH.convertKey(key, 'prime256v1', undefined, undefined, 'uncompressed');
        pub = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: xy.subarray(1, 33).toString('base64url'), y: xy.subarray(33).toString('base64url') }, format: 'jwk' });
      }
    } catch { return BAD.key; }
    if (!(ed ? crypto.verify(null, msg, pub, sig) : crypto.verify('sha256', msg, { key: pub, dsaEncoding: 'ieee-p1363' }, sig))) return BAD.signature;
  }
  return null;
}

/** Runs the instructions of a transaction: the error a validator would report, or null, and the fee. */
function execute(tx) {
  const datas = tx.instructions.map((ix) => Buffer.from(ix.data));
  let checked = 0;
  let err = null;
  tx.instructions.forEach((ix, i) => {
    const curve = ix.program === W.PROGRAMS.ed25519 ? 'ed25519' : ix.program === W.PROGRAMS.secp256r1 ? 'secp256r1' : null;
    if (curve) checked += datas[i][0] || 0;
    if (err) return;
    if (curve) { const code = precompile(curve, datas[i], datas); if (code !== null) err = { InstructionError: [i, { Custom: code }] }; }
    else if (W.isMemo(ix.program)) { try { new TextDecoder('utf-8', { fatal: true }).decode(ix.data); } catch { err = { InstructionError: [i, 'ProgramFailedToComplete'] }; } }
  });
  return { err, fee: 5000 * (tx.signatures.length + checked), units: err ? 0 : 200 + datas[datas.length - 1].length };
}

// ---- a Solana node ----

/**
 * opts: {network, blockhash, leader, slot, time, host}. What the tests steer:
 *   status(polls, id)  the answer to getSignatureStatuses; by default a transaction is final at the second look
 *   answer[method]     (params, n) -> a result, {error} or {http} instead of the normal answer, undefined for the normal one
 *   balances           lamports by address; the leader is always funded
 */
function mockSolana(opts = {}) {
  const net = CLUSTERS[opts.network || 'mainnet'];
  const hosts = opts.host ? [opts.host] : net.rpc.map((u) => new URL(u).host);
  const s = {
    net, blockhash: opts.blockhash || address(), leader: opts.leader || address(), slot: opts.slot || 483842287, height: 461000000,
    time: opts.time || Date.UTC(2026, 11, 20, 15, 0, 0), genesis: opts.genesis || net.genesis,
    balances: new Map(), answer: {}, calls: [], hosts: [], sent: [], chain: new Map(), polls: 0,
    status: (polls) => (polls >= 2 ? { confirmationStatus: 'finalized', err: null } : null),
  };
  const lastValid = s.height + 150;
  const fail = (code, message, data) => ({ error: { code, message, ...(data ? { data } : {}) } });

  function simulate(b64, o = {}) {
    let tx;
    try { tx = W.parse(W.unb64(b64)); } catch (err) { return fail(-32602, err.message); }
    const run = execute(tx);
    const funds = tx.keys[0] === s.leader ? Infinity : s.balances.get(tx.keys[0]) || 0;
    if (!o.replaceRecentBlockhash && tx.blockhash !== s.blockhash) run.err = 'BlockhashNotFound';
    else if (!funds) run.err = 'AccountNotFound';
    else if (funds < run.fee) run.err = 'InsufficientFundsForFee';
    return { tx, value: { err: run.err, fee: run.fee, unitsConsumed: run.units, logs: [] }, context: { slot: s.slot, apiVersion: '4.5.1' } };
  }

  const methods = {
    getGenesisHash: () => s.genesis,
    getSlotLeader: () => s.leader,
    getLatestBlockhash: () => ({ value: { blockhash: s.blockhash, lastValidBlockHeight: lastValid }, context: { slot: s.slot } }),
    getBlockHeight: () => { s.height += 8; return s.height; },
    getBalance: ([a]) => ({ value: s.balances.get(a) || 0 }),
    getMinimumBalanceForRentExemption: () => 329600,
    simulateTransaction: ([b64, o]) => { const r = simulate(b64, o); return r.error ? r : { value: r.value, context: r.context }; },
    sendTransaction: ([b64]) => {
      const r = simulate(b64);
      if (r.error) return r;
      const raw = W.unb64(b64);
      const key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(W.b58decode(r.tx.keys[0])).toString('base64url') }, format: 'jwk' });
      if (!crypto.verify(null, raw.subarray(...r.tx.message), key, r.tx.signatures[0])) return fail(-32003, 'Transaction signature verification failure');
      if (r.value.err) return fail(-32002, 'Transaction simulation failed', { err: r.value.err, logs: [] });
      s.sent.push(raw);
      return W.b58encode(r.tx.signatures[0]);
    },
    getSignatureStatuses: ([[id]]) => {
      const st = s.sent.length ? s.status(++s.polls, id) : null;
      if (st && (st.err || st.confirmationStatus !== 'processed')) s.put(s.sent[s.sent.length - 1], { err: st.err });
      return { value: [st ? { slot: s.slot + 2, confirmations: null, ...st } : null] };
    },
    getTransaction: ([id]) => s.chain.get(id) || null,
  };

  /** Puts a transaction on the chain, whatever is in it. */
  s.put = (raw, { err = null, time = s.time, meta = true } = {}) => {
    const tx = W.parse(raw);
    const id = W.b58encode(tx.signatures[0]);
    s.chain.set(id, { slot: s.slot + 2, blockTime: time === null ? null : Math.floor(time / 1000), transaction: [W.b64(raw), 'base64'], meta: meta ? { err, fee: execute(tx).fee } : null });
    return id;
  };

  s.handle = (url, init) => {
    if (!hosts.includes(url.host)) return null;
    const { id, method, params } = JSON.parse(init.body);
    s.calls.push(method);
    s.hosts.push(url.host);
    const special = s.answer[method] && s.answer[method](params, s.calls.filter((m) => m === method).length);
    const r = special !== undefined ? special : methods[method](params);
    if (r && r.http) return { ok: false, status: r.http, headers: { get: (h) => (r.headers || {})[h] || null }, json: async () => { if (r.body) return r.body; throw new SyntaxError('not JSON'); } };
    return { ok: true, status: 200, headers: { get: () => null }, json: async () => ({ jsonrpc: '2.0', id, ...(r && r.error ? r : { result: r }) }) };
  };
  s.fetch = online(s);
  return s;
}

// ---- a gateway ----

/** receipts as GET /_oberig/receipts lists them. Anchors that arrive on /_oberig/anchored are checked against their root. */
function mockGateway({ port = 8790, receipts = [], anchors = [] } = {}) {
  const g = { port, receipts, anchors, told: [] };
  const reply = (status, body) => ({ ok: status === 200, status, headers: { get: () => null }, json: async () => body });
  g.handle = (url, init) => {
    if (url.host !== `127.0.0.1:${port}`) return null;
    if (url.pathname === '/_oberig/receipts') return reply(200, { receipts: g.receipts, anchors: g.anchors });
    if (url.pathname === '/_oberig/anchored') {
      const a = JSON.parse(init.body);
      g.told.push(a);
      if (M.root(a.leaves).toString('hex') !== a.root) return reply(400, { error: 'the leaves do not give this root' });
      g.anchors.push(a);
      return reply(200, { ok: true, marked: a.leaves.length });
    }
    return reply(404, { error: 'not found' });
  };
  return g;
}

function online(...parts) {
  return async (url, init) => {
    for (const p of parts) { const r = p.handle(new URL(url), init); if (r) return r; }
    throw new TypeError('fetch failed');
  };
}

// ---- an Intel chain of our own ----

const size = (n) => (n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255]);
const der = (tag, ...parts) => { const c = Buffer.concat(parts.map((p) => Buffer.from(p))); return Buffer.concat([Buffer.from([tag, ...size(c.length)]), c]); };
const oid = (hex) => der(0x06, Buffer.from(hex, 'hex'));
const ECDSA = der(0x30, oid('2a8648ce3d040302'));
const name = (cn) => der(0x30, der(0x31, der(0x30, oid('550403'), der(0x0c, Buffer.from(cn)))));
const utc = (ms) => der(0x17, Buffer.from(new Date(ms).toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));

function p256() {
  const k = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const j = k.publicKey.export({ format: 'jwk' });
  return { xy: bytes(Buffer.concat([Buffer.from(j.x, 'base64url'), Buffer.from(j.y, 'base64url')])), sign: (m) => bytes(crypto.sign('sha256', m, { key: k.privateKey, dsaEncoding: 'ieee-p1363' })) };
}
function ed() {
  const k = crypto.generateKeyPairSync('ed25519');
  const key = bytes(Buffer.from(k.publicKey.export({ format: 'jwk' }).x, 'base64url'));
  return { key, address: W.b58encode(key), sign: (m) => bytes(crypto.sign(null, m, k.privateKey)) };
}

/** The signed part of a certificate. */
function tbs({ subject, issuer, xy, from = Date.UTC(2026, 0, 1), to = Date.UTC(2033, 0, 1) }) {
  const spki = der(0x30, der(0x30, oid('2a8648ce3d0201'), oid('2a8648ce3d030107')), der(0x03, [0, 4], xy));
  return bytes(der(0x30, der(0xa0, der(0x02, [2])), der(0x02, [1, 2, 3]), ECDSA, name(issuer), der(0x30, utc(from), utc(to)), name(subject), spki, der(0xa3, der(0x30))));
}

/**
 * A whole proof with keys of our own. Every signature in it is valid, whatever is bent:
 *   ca, pck        fields of the two certificates, see tbs()
 *   pckBy, qeBy    who really signs the next step (a p256() of your own)
 *   qe, quote      (buffer) => change the report or the quote before it is signed
 *   names          the key the quoting enclave vouches for, when it is not the one that signs the quote
 *   signer         who signs the answer (an ed()), when it is not the key in the quote
 *   memo           the text in the memo, when the signed text is somewhere else
 */
function intelChain(bend = {}) {
  const [root, platform, machine, quoting, enclave] = [p256(), p256(), p256(), p256(), ed()];
  const blockhash = bend.blockhash || address();
  const text = bend.text || `test/model-1:${W.hex(random())}:${W.hex(random())}`;
  const ca = tbs({ subject: 'Intel SGX PCK Platform CA', issuer: 'Intel SGX Root CA', xy: platform.xy, ...bend.ca });
  const pck = tbs({ subject: 'Intel SGX PCK Certificate', issuer: 'Intel SGX PCK Platform CA', xy: machine.xy, ...bend.pck });
  const qe = new Uint8Array(384);
  qe[48] = 0x15; // attributes of Intel's quoting enclave: no debug
  qe.set(W.unhex(W.INTEL.qeSigner), 128);
  qe[256] = W.INTEL.qeProduct;
  qe.set(W.sha256(W.concat([bend.names || quoting.xy, W.unhex(W.INTEL.qeAuth)])), 320);
  if (bend.qe) bend.qe(qe);
  let quote = new Uint8Array(632);
  quote.set([4, 0, 2, 0, 0x81, 0, 0, 0]);
  quote.set(enclave.key, W.SIGNER_AT);
  quote.set(W.b58decode(bend.nonce || blockhash, 32), W.NONCE_AT);
  if (bend.quote) quote = bend.quote(quote) || quote;
  const qeBy = bend.qeBy || machine;
  const pckBy = bend.pckBy || platform;
  const signer = bend.signer || enclave;
  const message = W.utf8(text);
  const signed = W.secp256r1([
    { key: root.xy, sig: root.sign(ca), msg: ca }, { key: pckBy.xy, sig: pckBy.sign(pck), msg: pck },
    { key: qeBy.xy, sig: qeBy.sign(qe), msg: qe }, { key: quoting.xy, sig: quoting.sign(quote), msg: quote },
  ]);
  const inline = bend.signer || bend.memo;
  const answer = inline ? W.ed25519({ key: signer.key, sig: signer.sign(message), msg: message })
    : W.ed25519({ key: { ix: 0, at: W.readTable(signed.program, signed.data)[3].msg.at + W.SIGNER_AT, length: 32 }, sig: signer.sign(message), msg: { ix: 2, at: 0, length: message.length } });
  return { blockhash, text, enclave, instructions: [signed, answer, W.memo(bend.memo ? W.utf8(bend.memo) : message)] };
}

module.exports = { mockSolana, mockGateway, online, intelChain, precompile, execute, p256, ed, tbs, random, address, bytes };
