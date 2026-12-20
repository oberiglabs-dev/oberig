'use strict';
// Proofs: what a stranger could bend and who notices, building the recorded proof again byte for
// byte, the dry run, sending in all its endings, reading back, and the commands prove and check.
// Solana is the in-memory one of solana-mock.js. Nothing here reaches a network.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const W = require('../src/solana/wire.js');
const P = require('../src/solana/prove.js');
const V = require('../src/verify.js');
const Cloth = require('../src/solana/cloth.js');
const { connect } = require('../src/solana/rpc.js');
const { loadConfig } = require('../src/config.js');
const C = require('../src/commands/prove.js');
const H = require('./helpers.js');
const K = require('./solana-mock.js');
const recorded = require('./fixtures/proof-tx.json');
const sample = require('../src/solana/sample.json');

const PROOF = W.unb64(recorded.transaction);
const ANSWER = { text: sample.text, signature: sample.signature, signer: sample.signer, algo: 'ed25519' };
const ROOT = "the first key is Intel's root key";
const failing = (proof) => proof.links.filter((l) => !l.ok).map((l) => l.label);
const build = (c) => W.build({ payer: K.address(), blockhash: c.blockhash, instructions: c.instructions }).bytes;
const rpcOf = (s) => connect(s.net, { fetch: s.fetch, wait: async () => {} });

/** The node and the attestation of the moment the proof was recorded. */
function then(opts = {}) {
  const s = K.mockSolana({ blockhash: recorded.blockhash, leader: recorded.payer, slot: recorded.slot, ...opts });
  const attest = async (nonce) => {
    assert.equal(nonce, W.hex(W.b58decode(recorded.blockhash)), 'the blockhash is the nonce');
    return { ok: true, evidence: [{ signer: 'ff'.repeat(32), quote: '00' }, { signer: sample.signer, quote: recorded.quote }] };
  };
  return { s, rpc: rpcOf(s), attest };
}

// ---- what can be bent ----

test('one signature: the rules of Solana, with a published Ed25519 vector', () => {
  const rfc = { // RFC 8032, 7.1, test 3
    curve: 'Ed25519', msg: W.unhex('af82'), key: W.unhex('fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025'),
    sig: W.unhex('6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a'),
  };
  assert.equal(P.verifyStep(rfc), true);
  assert.equal(P.verifyStep({ ...rfc, msg: W.unhex('af83') }), false);
  assert.equal(P.verifyStep({ ...rfc, key: new Uint8Array(5) }), false);
  const k = K.p256();
  const msg = K.random(60);
  const low = W.lowS(k.sign(msg));
  const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  const high = W.concat([low.subarray(0, 32), W.unhex((n - BigInt('0x' + W.hex(low.subarray(32)))).toString(16).padStart(64, '0'))]);
  const step = { curve: 'P-256', key: W.compress(k.xy), msg };
  assert.equal(P.verifyStep({ ...step, sig: low }), true);
  assert.equal(P.verifyStep({ ...step, sig: high }), false, 'valid ECDSA, but Solana takes only the lower s');
  assert.equal(P.verifyStep({ ...step, sig: low, key: W.concat([Uint8Array.of(4), step.key.subarray(1)]) }), false);
});

test('a chain with keys of our own: Solana accepts every signature, Oberig refuses the link that is bent', () => {
  const links = {
    cert: 'it signed an Intel platform certificate', pck: "that certificate's key signed the machine's certificate", qe: "the machine's key signed Intel's quoting enclave, debug off",
    names: 'the quoting enclave names the key that signed the quote', quote: 'the quote is an Intel TDX quote, debug off', answer: 'the key in the quote is the key that signed the answer', memo: 'the memo is exactly the text that was signed',
  };
  const tcb = 'Intel SGX TCB Signing';
  const hash = 'ab'.repeat(32);
  const cases = [
    ['nothing but the root key', {}, []],
    ['a TCB signing certificate in place of the platform certificate', { ca: { subject: tcb }, pck: { issuer: tcb } }, ['cert']],
    ['a platform certificate from another issuer', { ca: { issuer: 'Some Other Root CA' } }, ['cert']],
    ['a machine certificate signed by another key than the platform key', { pckBy: K.p256() }, ['pck']],
    ['a platform certificate in place of the machine certificate', { pck: { subject: 'Intel SGX PCK Platform CA' } }, ['pck']],
    ['a machine certificate that names another issuer', { pck: { issuer: 'Intel SGX PCK Processor CA' } }, ['pck']],
    ["a quoting enclave signed by another machine's key", { qeBy: K.p256() }, ['qe']],
    ['a quoting enclave that Intel did not sign', { qe: (r) => { r[130] ^= 1; } }, ['qe']],
    ['another enclave by Intel', { qe: (r) => { r[256] = 1; } }, ['qe']],
    ['a quoting enclave in debug mode', { qe: (r) => { r[48] |= 2; } }, ['qe']],
    ['a quoting enclave that names another key', { names: K.p256().xy }, ['names']],
    ['extra report data of the quoting enclave', { qe: (r) => { r[352] = 1; } }, ['names']],
    ['a machine in debug mode', { quote: (q) => { q[168] = 1; } }, ['quote']],
    ['an SGX quote', { quote: (q) => { q[4] = 0; } }, ['quote']],
    ['another quote version', { quote: (q) => { q[0] = 5; } }, ['quote']],
    ['another kind of key', { quote: (q) => { q[2] = 3; } }, ['quote']],
    ['a longer quote', { quote: (q) => W.concat([q, new Uint8Array(1)]) }, ['quote']],
    ['an answer signed by a key that is not in the quote', { signer: K.ed() }, ['answer']],
    ['a memo that shows another answer than the signed one', { memo: `test/model-1:${hash}:${hash}` }, ['memo']],
  ];
  for (const [what, bend, want] of cases) {
    const b = build(K.intelChain(bend));
    assert.equal(K.execute(W.parse(b)).err, null, `${what}: every signature is valid`);
    const proof = W.readProof(b);
    assert.deepEqual(failing(proof), [ROOT, ...want.map((k) => links[k])], what);
    assert.equal(proof.ok, false);
    assert.equal(P.check(b).ok, false);
  }
});

test("Intel's real TCB signing certificate cannot stand in for the platform certificate", () => {
  // Intel's root key signed this one too. It is in the collateral Intel serves.
  const chain = decodeURIComponent(JSON.stringify(H.fixture('redpill-full-capture').intel).match(/-----BEGIN%20CERTIFICATE-----[^"]+/)[0]);
  const der = W.pemToDer(chain).find((d) => W.readTbs(W.splitCert(d).tbs).subject === 'Intel SGX TCB Signing');
  assert.ok(der, 'the capture holds the certificate');
  const cert = W.splitCert(der);
  const real = W.readProof(PROOF).steps;
  const swapped = W.secp256r1([{ key: W.unhex(W.INTEL.rootKey), sig: cert.sig, msg: cert.tbs }, ...real.slice(1, 4).map((s) => ({ key: W.decompress(s.key), sig: s.sig, msg: s.msg }))]);
  const b = W.build({ payer: recorded.payer, blockhash: recorded.blockhash, instructions: [swapped, W.ed25519({ key: W.unhex(sample.signer), sig: W.unhex(sample.signature), msg: W.utf8(sample.text) })] }).bytes;
  assert.equal(K.execute(W.parse(b)).err, null, 'all five signatures are real');
  const r = P.check(b);
  assert.equal(r.ok, false);
  assert.deepEqual(failing(r.proof), ['it signed an Intel platform certificate', "that certificate's key signed the machine's certificate"]);
  assert.match(r.rows[0].detail, /not true that it signed an Intel platform certificate/);
});

test('no bit of the signed parts can change unnoticed (a sample; bench/flip.js tries all 27,120)', () => {
  const signed = W.describe(PROOF).filter((s) => !['frame', 'table'].includes(s.id)).flatMap((s) => Array.from({ length: (s.end - s.start) * 8 }, (_, i) => s.start * 8 + i));
  assert.equal(signed.length, 27120);
  for (let i = 0; i < signed.length; i += 37) {
    const b = P.flip(PROOF, signed[i] >> 3, signed[i] & 7);
    const { err } = K.execute(W.parse(b));
    assert.ok(err && [0, 2].includes(err.InstructionError[1].Custom), `bit ${signed[i]}: Solana refuses it for its signature or its key`);
    let ok = false;
    try { ok = P.check(b).ok; } catch (e) { assert.match(e.message, /no signed answer/); }
    assert.equal(ok, false, `bit ${signed[i]}`);
  }
});

test('nothing else in a transaction can pass for a proof', () => {
  const own = K.intelChain();
  const four = W.signatures(W.parse(build(own)), 0).map((s) => ({ key: W.decompress(s.key), sig: s.sig, msg: s.msg }));
  const k = K.ed();
  const text = W.utf8(sample.text);
  const answer = W.ed25519({ key: k.key, sig: k.sign(text), msg: text });
  const read = (...instructions) => W.readProof(W.build({ payer: K.address(), blockhash: K.address(), instructions }).bytes);
  for (const items of [four.slice(0, 3), [...four, four[0]]]) assert.equal(read(W.secp256r1(items), answer).kind, 'answer', `${items.length} P-256 signatures are not a chain`);
  assert.equal(read(W.secp256r1(four.slice(0, 2)), W.secp256r1(four.slice(2)), answer).kind, 'answer', 'nor are they when they are split');
  assert.throws(() => read(W.secp256r1(four)), /no signed answer/);
  assert.throws(() => read(W.memo(text)), /no signed answer/, 'a memo alone proves nothing');
  assert.throws(() => read(W.ed25519({ key: k.key, sig: k.sign(W.utf8('hello')), msg: W.utf8('hello') })), /no signed answer/);
  assert.throws(() => read({ program: K.address(), accounts: [], data: answer.data }), /no signed answer/, 'the same bytes for another program');

  // An attacker's answer in front does not hide the enclave's, and is not taken for it.
  const c = K.intelChain();
  const moved = { ...c.instructions[1], data: c.instructions[1].data.slice() };
  moved.data[14] = 3; // the memo it reads is now instruction 3
  const both = W.readProof(W.build({ payer: K.address(), blockhash: c.blockhash, instructions: [c.instructions[0], answer, moved, c.instructions[2]] }).bytes);
  assert.deepEqual([both.answer.text, both.answers, failing(both)], [c.text, 2, [ROOT]]);
  // And two memos, the second one signed by somebody else: what people would read is not what the enclave signed.
  const two = W.readProof(W.build({ payer: K.address(), blockhash: c.blockhash, instructions: [...c.instructions, answer, W.memo(text)] }).bytes);
  assert.deepEqual([failing(two), two.unsignedMemos], [[ROOT, 'the memo is exactly the text that was signed'], 1]);
  const gm = W.readProof(W.build({ payer: K.address(), blockhash: c.blockhash, instructions: [...c.instructions, W.memo(W.utf8('gm'))] }).bytes);
  assert.deepEqual([failing(gm), gm.unsignedMemos], [[ROOT], 1], 'an ordinary memo next to it is mentioned, not refused');
});

test('the dates are those that both certificates share', () => {
  const day = (n) => Date.UTC(2026, 0, n);
  const of = (ca, pck) => W.readProof(build(K.intelChain({ ca: { from: day(ca[0]), to: day(ca[1]) }, pck: { from: day(pck[0]), to: day(pck[1]) } }))).valid;
  assert.deepEqual(of([1, 30], [5, 20]), { from: day(5), to: day(20) });
  assert.deepEqual(of([5, 20], [1, 30]), { from: day(5), to: day(20) });
});

test('fresh: only the blockhash of the transaction itself, and not a stored nonce', () => {
  const c = K.intelChain({ nonce: K.address() });
  assert.equal(W.readProof(build(c)).fresh, false, 'another nonce');
  const d = K.intelChain();
  const advance = { program: W.PROGRAMS.system, accounts: [{ key: K.address(), writable: true }], data: Uint8Array.of(4, 0, 0, 0) };
  const shift = (ix) => { const data = ix.data.slice(); if (ix.program === W.PROGRAMS.ed25519) { data[8]++; data[14]++; } return { ...ix, data }; }; // everything moves down by one
  const tx = W.parse(build({ ...d, instructions: [advance, ...d.instructions.map(shift)] }));
  assert.equal(K.execute(tx).err, null);
  const p = W.readProof(tx);
  assert.equal(p.quote.nonce, tx.blockhash);
  assert.equal(p.fresh, false, 'a nonce account can keep a blockhash for months');
});

// ---- building ----

test('prepare: builds the recorded proof again, byte for byte', async () => {
  const { s, rpc, attest } = then();
  const p = await P.prepare({ answer: ANSWER, rpc, attest });
  assert.equal(W.b64(p.tx.bytes), recorded.transaction);
  assert.deepEqual([p.payer, p.blockhash, p.slot], [recorded.payer, recorded.blockhash, recorded.slot]);
  assert.deepEqual(p.programs, [W.PROGRAMS.secp256r1, W.PROGRAMS.ed25519, W.PROGRAMS.memo]);
  assert.equal(p.proof.ok && p.proof.fresh, true);
  assert.deepEqual(s.calls.sort(), ['getLatestBlockhash', 'getSlotLeader'], 'two questions to Solana, nothing sent');
  const mine = K.address();
  const own = await P.prepare({ answer: ANSWER, rpc, attest, payer: mine });
  assert.equal(W.parse(own.tx.bytes).keys[0], mine);
});

test('prepare: an answer with a recorded quote asks no enclave, and Solana runs it under a newer blockhash', async () => {
  const { s, rpc } = then({ blockhash: K.address() }); // a node of today: the recorded blockhash is long gone
  const attest = () => assert.fail('no enclave is asked');
  const answer = { ...ANSWER, recorded: sample.proof };
  const p = await P.prepare({ answer, rpc, attest });
  assert.equal(W.b64(p.tx.bytes), recorded.transaction, 'the recorded transaction, byte for byte');
  assert.deepEqual([p.recorded, p.attestation, p.blockhash, p.slot], [true, null, recorded.blockhash, recorded.slot]);
  assert.deepEqual(s.calls, ['getSlotLeader']);
  const run = await P.dryRun(p, rpc);
  assert.deepEqual([run.ok, run.real.text, run.changed.refused], [true, 'accepted', true]);
  assert.equal((await rpc.simulate(p.tx.bytes)).err, 'BlockhashNotFound', 'as it is, nobody could send it');

  // With a blockhash of now the same quote is an old one, and the proof says so.
  const now = await P.prepare({ answer, rpc, attest, current: true });
  assert.deepEqual([now.blockhash, now.proof.ok, now.proof.fresh], [s.blockhash, true, false]);
  const bent = { ...sample.proof, quote: sample.proof.quote.slice(0, 800) + (sample.proof.quote[800] === '0' ? '1' : '0') + sample.proof.quote.slice(801) };
  await assert.rejects(P.prepare({ answer: { ...ANSWER, recorded: bent }, rpc, attest }), /the signature over the TDX quote does not match/);
  await assert.rejects(P.prepare({ answer: { ...ANSWER, recorded: { ...sample.proof, blockhash: s.blockhash } }, rpc, attest }), /not made for this blockhash/);
});

test('prepare: the short form needs no quote', async () => {
  const { rpc } = then();
  const p = await P.prepare({ answer: ANSWER, rpc, attest: () => assert.fail('no attestation'), light: true });
  assert.deepEqual([p.tx.version, p.tx.bytes.length, p.proof.kind, p.proof.fresh], ['legacy', 483, 'answer', false]);
  const run = await P.dryRun(p, rpc);
  assert.deepEqual([run.ok, run.real.fee], [true, 10000]);
});

test('prepare refuses what cannot be proved, and says why', async () => {
  const { rpc, attest } = then();
  const make = (answer, at = attest) => P.prepare({ answer, rpc, attest: at });
  const evidence = (quote, signer = sample.signer) => async () => ({ ok: true, evidence: [{ signer, quote }] });
  await assert.rejects(make(null), /no enclave signature/);
  await assert.rejects(make({ text: sample.text }), /no enclave signature/);
  await assert.rejects(make({ ...ANSWER, algo: 'ecdsa' }), /proofs need Ed25519/);
  await assert.rejects(make({ ...ANSWER, text: 'hello' }), /signed text is not/);
  await assert.rejects(make({ ...ANSWER, text: sample.text.replace(/.$/, '0') }), /does not verify/);
  await assert.rejects(make({ ...ANSWER, signature: '00' + sample.signature.slice(2) }), /does not verify/);
  await assert.rejects(make(ANSWER, async () => ({ ok: false, error: 'GPU evidence nonce matched: failed' })), /enclave check failed \(GPU evidence nonce matched/);
  await assert.rejects(make(ANSWER, evidence(recorded.quote, 'ee'.repeat(32))), /new key since this answer was signed/);

  const at = (hex, byte) => hex.slice(0, byte * 2) + (parseInt(hex.substr(byte * 2, 2), 16) ^ 1).toString(16).padStart(2, '0') + hex.slice(byte * 2 + 2);
  await assert.rejects(make(ANSWER, evidence(at(recorded.quote, 400))), /the signature over the TDX quote does not match/);
  await assert.rejects(make(ANSWER, evidence(at(recorded.quote, 632 + 4 + 134 + 450))), /unexpected authentication data/);
  const later = K.mockSolana({ leader: recorded.payer });
  await assert.rejects(P.prepare({ answer: ANSWER, rpc: rpcOf(later), attest: evidence(recorded.quote) }), /not made for this blockhash/, 'a quote from another moment');
});

test('attach: one instruction that stands on its own in any transaction', () => {
  const a = P.attach(ANSWER);
  assert.deepEqual([a.programId, a.accounts, a.encoding], [W.PROGRAMS.ed25519, [], 'base64']);
  const data = W.unb64(a.data);
  assert.equal(data.length, 278);
  const own = { program: K.address(), accounts: [], data: K.random(20) };
  const tx = W.parse(W.build({ version: 'legacy', payer: K.address(), blockhash: K.address(), instructions: [own, { program: a.programId, accounts: [], data }] }).bytes);
  assert.equal(K.execute(tx).err, null);
  assert.equal(W.readProof(tx).answer.text, sample.text);
  data[277] ^= 1;
  assert.deepEqual(K.execute(W.parse(W.build({ version: 'legacy', payer: K.address(), blockhash: K.address(), instructions: [own, { program: a.programId, accounts: [], data }] }).bytes)).err, { InstructionError: [1, { Custom: 2 }] });
  assert.throws(() => P.attach({ ...ANSWER, algo: 'ecdsa' }), /Ed25519/);
});

// ---- asking Solana ----

test('dry run: accepted as it is, refused with one bit changed, and no other failure counts as a refusal', async () => {
  const { s, rpc, attest } = then();
  const p = await P.prepare({ answer: ANSWER, rpc, attest });
  const run = await P.dryRun(p, rpc);
  assert.deepEqual([run.ok, run.real.err, run.real.fee, run.real.text], [true, null, recorded.fee, 'accepted']);
  assert.deepEqual([run.changed.refused, run.changed.text], [true, 'Ed25519: a signature does not match']);
  assert.equal(run.changed.at, 3653, 'the last character of the answer hash');
  assert.equal(s.sent.length, 0);
  assert.equal(W.b64(p.tx.bytes), recorded.transaction, 'the proof itself is not touched');

  // A node that does not know the blockhash refuses both copies. That says nothing about signatures.
  s.answer.simulateTransaction = () => ({ value: { err: 'BlockhashNotFound', fee: 30000 }, context: { slot: 1 } });
  const old = await P.dryRun(p, rpc);
  assert.deepEqual([old.ok, old.changed.refused], [false, false]);
  assert.match(old.real.text, /blockhash is too old/);
  s.answer.simulateTransaction = () => ({ value: { err: null, fee: 30000 }, context: { slot: 1 } });
  assert.equal((await P.dryRun(p, rpc)).ok, false, 'a node that accepts everything is no proof');
});

test('flip changes one bit of a copy, also of a Buffer', () => {
  const b = Buffer.from([0, 0, 0]);
  assert.deepEqual([...P.flip(b, 1, 3)], [0, 8, 0]);
  assert.deepEqual([...b], [0, 0, 0]);
});

/** A proof paid by a key of our own, ready to send. */
async function ready(opts = {}) {
  const { s, rpc, attest } = then(opts);
  const k = K.ed();
  s.balances.set(k.address, 10000000);
  const p = await P.prepare({ answer: ANSWER, rpc, attest, payer: k.address });
  const waits = [];
  const go = (more = {}) => P.send(p, { rpc, cluster: s.net, keypair: k, wait: async (ms) => { waits.push(ms); }, ...more });
  return { s, rpc, k, p, go, waits };
}

test('send: lands, with the id and the link of the transaction the payer signed', async () => {
  const { s, p, go, waits } = await ready();
  const r = await go();
  assert.deepEqual([r.ok, r.landed, r.slot, r.reason], [true, true, recorded.slot + 2, null]);
  assert.equal(r.explorer, `https://explorer.solana.com/tx/${r.id}`);
  assert.equal(s.sent.length, 1);
  const tx = W.parse(s.sent[0]);
  assert.equal(P.isSigned(r.id, tx, s.sent[0]), true);
  assert.deepEqual(s.sent[0].slice(...p.tx.message), p.tx.bytes.slice(...p.tx.message), 'only the signature was added');
  assert.deepEqual(waits, [500, 500]);
});

test('send: a transaction that lands and fails is reported as landed, with its reason', async () => {
  const { s, go } = await ready();
  s.status = () => ({ confirmationStatus: 'finalized', err: { InstructionError: [1, { Custom: 2 }] } });
  const r = await go();
  assert.deepEqual([r.ok, r.landed, r.reason], [false, true, 'Ed25519: a signature does not match']);
});

test('send: refused before it leaves', async () => {
  const { s, k, go } = await ready();
  s.balances.set(k.address, 0);
  const r = await go();
  assert.deepEqual([r.ok, r.landed, s.sent.length], [false, false, 0]);
  assert.match(r.reason, /has no SOL on this network/);
});

test('send: expires, and the same bytes are sent again until then', async () => {
  const { s, go } = await ready();
  s.status = () => null;
  const r = await go();
  assert.deepEqual([r.ok, r.landed], [false, false]);
  assert.match(r.reason, /blockhash expired, so nothing was paid/);
  assert.ok(s.sent.length > 3, `${s.sent.length} times`);
  assert.equal(new Set(s.sent.map((b) => W.b64(b))).size, 1, 'one transaction, one fee at most');
  assert.ok(r.id);
});

test('send: one that lands in the last moment is not called lost', async () => {
  const { s, rpc, p, go } = await ready();
  s.status = () => (s.height > p.lastValidBlockHeight ? { confirmationStatus: 'confirmed', err: null } : null);
  const r = await go();
  assert.equal(r.ok, true);
  assert.ok(await rpc.height() > p.lastValidBlockHeight);
});

test('send: after a lost connection it looks for the transaction instead of giving up', async () => {
  const { s, go } = await ready();
  s.answer.sendTransaction = ([b64], n) => {
    if (n > 1) return { error: { code: -32002, message: 'Transaction simulation failed', data: { err: 'AlreadyProcessed' } } };
    s.sent.push(W.unb64(b64)); // it got through, the answer did not
    throw new TypeError('socket hang up');
  };
  const r = await go();
  assert.equal(r.ok, true);
  assert.equal(s.sent.length, 1);
});

test('send: an answer that got lost is not a refusal, whatever the next node says about the copy', async () => {
  for (const lost of [() => { throw new TypeError('socket hang up'); }, () => ({ http: 504 })]) {
    const { s, go } = await ready();
    const ids = [];
    s.answer.sendTransaction = ([b64], n) => {
      if (n === 1) { s.sent.push(W.unb64(b64)); return lost(); } // the first node passed it on
      return { error: { code: -32002, message: 'Transaction simulation failed: Blockhash not found', data: { err: 'BlockhashNotFound' } } };
    };
    const r = await go({ onId: (id) => ids.push([id, s.sent.length]) });
    assert.deepEqual([r.ok, r.landed, r.reason], [true, true, null]);
    assert.deepEqual(ids, [[r.id, 0]], 'the id is known before anything leaves');
  }
});

test('send: a node that is behind gets time before "nothing was paid" is said', async () => {
  const { s, p, go } = await ready();
  let late = 0;
  s.status = () => (s.height > p.lastValidBlockHeight + 10 && ++late > 15 ? { confirmationStatus: 'confirmed', err: null } : null);
  const r = await go();
  assert.deepEqual([r.ok, r.reason], [true, null]);
});

test('send: when the RPC goes silent the result says so and still names the transaction', async () => {
  const { s, go } = await ready();
  s.answer.getSignatureStatuses = () => ({ http: 503 });
  const r = await go();
  assert.deepEqual([r.ok, r.landed], [false, false]);
  assert.match(r.reason, /may still have landed/);
  assert.ok(r.id.length > 80);
  assert.equal(s.calls.filter((m) => m === 'getSignatureStatuses').length, 15, 'three looks, five tries each');
});

test('send: never to another cluster, never with another key', async () => {
  const wrong = await ready({ genesis: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG' });
  await assert.rejects(wrong.go(), /not on Solana mainnet/);
  assert.equal(wrong.s.sent.length, 0);
  const { s, go } = await ready();
  await assert.rejects(go({ keypair: K.ed() }), /another fee payer/);
  assert.equal(s.sent.length, 0);
});

// ---- reading back ----

test('check: the recorded proof from a file', () => {
  const r = P.check(PROOF);
  assert.equal(r.ok, true);
  assert.deepEqual(r.rows.map((x) => x.label), ["Intel's root key signed Intel's platform certificate", "the platform key signed this machine's certificate", "this machine's key signed Intel's quoting enclave", "the quoting enclave's key signed the TDX quote", 'the key inside the quote signed the answer', 'both certificates are in date now']);
});

test('check: after a broken step nothing that rests on it is called true', () => {
  const tx = W.parse(PROOF);
  const rows = W.signatures(tx, 0);
  const bent = (row, at) => P.check(P.flip(PROOF, tx.instructions[0].at + rows[row].at.msg.at + at)).rows.map((x) => x.ok);
  assert.deepEqual(bent(0, 500), [false, false, false, false, false, false]);
  assert.deepEqual(bent(1, 600), [true, false, false, false, false, false]);
  assert.deepEqual(bent(2, 5), [true, true, false, false, false, true]);
  assert.deepEqual(bent(3, 200), [true, true, true, false, false, true]);
  const last = P.check(P.flip(PROOF, 3653));
  assert.deepEqual(last.rows.map((x) => x.ok), [true, true, true, true, false, true]);
  assert.equal(last.rows[4].detail, 'the signature does not match');
});

test('check: a landed transaction, and a node that lies about it', async () => {
  const { s, rpc, go } = await ready();
  const { id } = await go();
  const t = await rpc.transaction(id);
  const landed = (more = {}) => ({ id, err: t.err, time: t.time, ...more });
  const good = P.check(t.bytes, landed());
  assert.equal(good.ok, true);
  assert.equal(good.rows.length, 8);
  assert.equal(good.rows[7].label, 'both certificates were in date when it landed');

  const firstBad = (bytes, l) => P.check(bytes, l).rows.find((x) => !x.ok);
  assert.equal(firstBad(t.bytes, landed({ id: W.b58encode(K.random(64)) })).label, 'this is the transaction you asked for');
  assert.equal(firstBad(P.flip(t.bytes, 60), landed()).label, 'this is the transaction you asked for', 'the payer was changed');
  assert.equal(firstBad(P.flip(t.bytes, 12), landed()).label, 'this is the transaction you asked for', 'the blockhash was changed');
  assert.deepEqual(firstBad(t.bytes, landed({ err: { InstructionError: [0, { Custom: 2 }] } })), { label: 'Solana ran it without an error', ok: false, detail: 'Secp256r1: a signature does not match' });
  assert.equal(firstBad(t.bytes, landed({ err: undefined })).detail, 'the node did not say');
  const { from, to } = good.proof.valid;
  for (const time of [from - 1000, to + 1000]) assert.equal(firstBad(t.bytes, landed({ time })).label, 'both certificates were in date when it landed');
  assert.equal(P.check(t.bytes, landed({ time: null })).rows[7].label, 'both certificates are in date now', 'no time from the node');
  assert.equal(s.sent.length, 1);
});

// ---- the commands ----

const sink = (tty = false) => { const o = { isTTY: tty, text: '', write: (s) => { o.text += s; } }; return o; };
/** loadConfig, which here also knows the service of helpers.js. */
const loader = (settings = {}) => (o = {}) => (o.provider === 'model' ? H.configFor('model', o, settings) : loadConfig(o, settings));
const config = loader();
const tmp = (t) => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'oberig-prove-')); t.after(() => fs.rmSync(d, { recursive: true, force: true })); return d; };

/** An answer that came through the running gateway: the recorded one, at the moment it was recorded. */
const RECEIPT = { hash: 'c153' + '0'.repeat(60), id: 'c153', time: Date.parse(sample.time), verdict: 'verified', model: sample.model, proof: { ...ANSWER, provider: 'model' } };
const GATEWAY = { receipts: [RECEIPT] };

/** Runs a command in this process against the moment of the recording. */
function run(t, command, args, { env = {}, tty = false, gateway = null, node = {}, settings = {} } = {}) {
  const { s, attest } = then(node);
  const asked = [];
  t.mock.method(V, 'attest', (cfg, { nonce }) => { asked.push(cfg); return attest(nonce); });
  const out = sink(tty);
  const parts = gateway ? [s, K.mockGateway(gateway)] : [s];
  const done = C[command]({ _: [command], ...args }, { loadConfig: loader(settings), env, out, fetch: K.online(...parts), wait: async () => {} });
  return done.then((code) => ({ code, text: out.text, s, asked }));
}

/** Both kinds of answer: these lines are the same. */
const SAME = [
  '  OBERIG · prove',
  `  model      ${sample.model}`,
  '  hashes     request b2191f6c…92de38b1 · answer e2352ea7…90f60ff9',
  '  size       3,718 of 4,096 bytes · one v1 transaction · no program deployed',
  "  1  Intel's root key          signed  Intel's platform certificate  577 bytes  ✓",
  "  2  the platform key          signed  this machine's certificate  1,179 bytes  ✓",
  "  3  this machine's key        signed  Intel's quoting enclave       384 bytes  ✓",
  "  4  the quoting enclave's key signed  the TDX quote                 632 bytes  ✓",
  '  5  the key inside the quote  signed  the answer                    166 bytes  ✓',
  '  ✓ Solana mainnet accepts it · slot 483,842,287 · 366 compute units · fee 30,000 lamports',
  "  ✓ one bit of the answer's hash changed: refused (Ed25519: a signature does not match)",
];
function shows(r, more) {
  assert.equal(r.code, 0);
  assert.equal(r.s.sent.length, 0);
  assert.ok(!r.text.includes('\x1b'), 'no colour when it is not a terminal');
  const lines = r.text.split('\n');
  for (const want of [...SAME, ...more]) assert.ok(lines.includes(want), `missing line: ${want}\n${r.text}`);
}

test('prove --sample: the recorded proof, as a dry run that asks Solana and nobody else', async (t) => {
  const r = await run(t, 'prove', { sample: true }, { node: { blockhash: K.address() } });
  shows(r, [
    '  asked      One short sentence: should an agent ever put a private key in a prompt?',
    '  answer     the recorded sample: answer and quote of an Intel TDX enclave, recorded on 20 December 2026',
    '  nonce      EWyNPfwz…rfeAjW9k · a Solana blockhash of that day, inside the quote',
    '  Solana checks the five signatures. Oberig checks that each key is the one the step before it vouched for.',
    '  A valid proof says which key signed, not that the answer is right.',
    '  This was a dry run: nothing was signed, sent or paid. To prove an answer of your own, start Oberig,',
    '  ask your agent something and run node bin/oberig.js prove.',
  ]);
  assert.doesNotMatch(r.text, /just now|--send|oberig verify/, 'nothing that is only true for a fresh quote');
  assert.deepEqual(r.asked, [], 'no provider is asked');
  assert.deepEqual(r.s.calls.sort(), ['getSlotLeader', 'simulateTransaction', 'simulateTransaction']);
});

test('prove: an answer of the running gateway, with a quote made for it, as a dry run', async (t) => {
  const r = await run(t, 'prove', {}, { gateway: GATEWAY });
  shows(r, [
    '  answer     seal c153 · 2026-12-20 14:51:37 UTC, from the running gateway',
    "  nonce      EWyNPfwz…rfeAjW9k · a Solana blockhash, inside a quote the enclave's hardware made just now",
    '  Solana checks the five signatures. Oberig checks that each key is the one the step before it vouched for,',
    '  and everything else in oberig verify. A valid proof says which key signed, not that the answer is right.',
    '  This was a dry run: nothing was signed, sent or paid. Add --send to put it on chain with your own key.',
  ]);
  assert.deepEqual(r.asked.map((cfg) => [cfg.provider, cfg.model]), [['model', sample.model]]);
});

test('prove --json, --out and --light', async (t) => {
  const dir = tmp(t);
  const file = path.join(dir, 'proof.txt');
  for (const fresh of [false, true]) {
    const j = fresh ? await run(t, 'prove', { json: true, out: file }, { gateway: GATEWAY }) : await run(t, 'prove', { sample: true, json: true, out: file });
    const rep = JSON.parse(j.text);
    assert.equal(rep.transaction, recorded.transaction);
    assert.equal(fs.readFileSync(file, 'utf8').trim(), recorded.transaction);
    assert.deepEqual([rep.ok, rep.dryRun, rep.accepted, rep.network, rep.bytes, rep.limit, rep.fee, rep.units, rep.fresh, rep.sent], [true, true, true, 'mainnet', 3718, 4096, 30000, 366, fresh, null], 'a recorded quote is never called fresh');
    assert.deepEqual(rep.changedBit, { at: 3653, refused: true, solana: 'Ed25519: a signature does not match' });
    assert.deepEqual(rep.steps[4], { by: 'the key inside the quote', signed: 'the answer', curve: 'Ed25519', bytes: 166 });
    assert.ok(rep.links.every((l) => l.ok));
  }

  const svg = path.join(dir, 'proof.svg');
  const s = await run(t, 'prove', { sample: true, out: svg });
  assert.ok(s.text.includes(`Written to ${svg}`));
  assert.equal(fs.readFileSync(svg, 'utf8'), Cloth.svg(PROOF, W.describe(PROOF)));

  for (const l of [await run(t, 'prove', { sample: true, light: true }), await run(t, 'prove', { light: true }, { gateway: GATEWAY })]) {
    assert.equal(l.code, 0);
    assert.equal(l.asked.length, 0);
    assert.match(l.text, /size {7}483 of 1,232 bytes · one legacy transaction/);
    assert.match(l.text, /1 {2}the signer's key {10}signed {2}the answer/);
    assert.match(l.text, /Leave out --light to also prove that the key belongs\n {2}to an Intel TDX machine/);
    assert.doesNotMatch(l.text, /enclave's key|nonce/);
  }
});

test('prove: in a terminal it draws the transaction, 64 stitches wide and 32 lines high', async (t) => {
  const r = await run(t, 'prove', { sample: true }, { tty: true });
  const cloth = r.text.split('\n').filter((l) => l.split('▀').length === 65);
  assert.equal(cloth.length, 32);
  assert.ok(!(await run(t, 'prove', { sample: true, cloth: 'off' }, { tty: true })).text.includes('▀'));
  assert.ok(!(await run(t, 'prove', { sample: true }, { tty: true, env: { NO_COLOR: '1' } })).text.includes('\x1b'));
});

test('prove --attach prints the one instruction and asks nobody', async (t) => {
  const r = await run(t, 'prove', { sample: true, attach: true });
  assert.deepEqual(JSON.parse(r.text), P.attach(ANSWER));
  assert.deepEqual(r.s.calls, []);
});

test("prove: Intel's verdict on the platform is shown when it was asked for", async (t) => {
  const { attest } = then();
  for (const tcb of [{ model: 'OutOfDate', gateway: 'UpToDate' }, null]) {
    const { s } = then();
    t.mock.method(V, 'attest', async (cfg, { nonce }) => ({ ...(await attest(nonce)), tcb }));
    const go = async (args) => { const out = sink(); await C.prove({ _: ['prove'], ...args }, { loadConfig: config, env: {}, out, fetch: K.online(s, K.mockGateway(GATEWAY)), wait: async () => {} }); return out.text; };
    const text = await go({});
    if (tcb) assert.match(text, /^ {2}platform {3}Intel TCB OutOfDate$/m); else assert.doesNotMatch(text, /TCB/);
    assert.deepEqual(JSON.parse(await go({ json: true })).tcb, tcb);
  }
});

test('prove: says it when Solana refuses, and when the changed copy got no verdict', async (t) => {
  const { s, attest } = then();
  t.mock.method(V, 'attest', (cfg, { nonce }) => attest(nonce));
  const go = async () => { const out = sink(); return { code: await C.prove({ _: ['prove'] }, { loadConfig: config, env: {}, out, fetch: K.online(s, K.mockGateway(GATEWAY)), wait: async () => {} }), text: out.text }; };
  s.answer.simulateTransaction = () => ({ value: { err: 'BlockhashNotFound', fee: 30000 }, context: { slot: 1 } });
  let r = await go();
  assert.equal(r.code, 1);
  assert.match(r.text, /✗ Solana mainnet refuses it: its blockhash is too old/);
  assert.match(r.text, /✗ one bit of the answer's hash changed: no verdict on the signature/);
  assert.doesNotMatch(r.text, /bytes {2}✓/, 'no step gets a tick');
  s.answer.simulateTransaction = () => ({ value: { err: null, fee: 30000, unitsConsumed: 1 }, context: { slot: 1 } });
  r = await go();
  assert.equal(r.code, 1);
  assert.match(r.text, /changed: accepted, which should not happen/);
});

test('prove: takes an answer from the running gateway, by seal or the last one', async (t) => {
  const { proof } = RECEIPT;
  const list = (n, more = {}) => ({ hash: crypto.createHash('sha256').update('receipt' + n).digest('hex'), id: 'x', time: Date.UTC(2026, 11, 20, 12, n), verdict: 'verified', model: sample.model, proof, ...more });
  const receipts = [list(1), list(2), list(3, { proof: null, verdict: 'attested' })].map((r) => ({ ...r, id: r.hash.slice(0, 4) }));
  const last = await run(t, 'prove', {}, { gateway: { receipts } });
  assert.match(last.text, new RegExp(`answer {5}seal ${receipts[1].id} · 2026-12-20 12:02:00 UTC, from the running gateway`));
  const first = await run(t, 'prove', { _: ['prove', receipts[0].id.toUpperCase()] }, { gateway: { receipts } });
  assert.match(first.text, new RegExp(`seal ${receipts[0].id} `));
  const no = (args, gateway) => run(t, 'prove', args, { gateway });
  await assert.rejects(no({ _: ['prove', receipts[2].id] }, { receipts }), /no verified Ed25519 signature/);
  await assert.rejects(no({ _: ['prove', 'zzzz'] }, { receipts }), /no answer with seal zzzz/);
  await assert.rejects(no({ _: ['prove', '7f3a'] }, null), /no Oberig gateway is running/);
  const twins = [{ ...receipts[0], hash: 'abcd1' + '0'.repeat(59) }, { ...receipts[1], hash: 'abcd2' + '0'.repeat(59) }];
  await assert.rejects(no({ _: ['prove', 'abcd'] }, { receipts: twins }), /2 answers have a seal that begins with abcd/);
  assert.equal((await no({ _: ['prove', 'abcd2'] }, { receipts: twins })).code, 0);
  assert.match((await no({}, null)).text, /the recorded sample/, 'a dry run without a gateway shows the sample');

  // An answer signed by a gateway enclave has no model in its text. The output must not pretend it has.
  const k = K.ed();
  const text = sample.text.split(':').slice(1).join(':');
  const bare = { text, signature: W.hex(k.sign(W.utf8(text))), signer: W.hex(k.key), algo: 'ed25519', provider: 'redpill' };
  const r = await run(t, 'prove', { light: true }, { gateway: { receipts: [{ ...receipts[0], model: 'z-ai/glm-5.3', proof: bare }] } });
  assert.match(r.text, /model {6}z-ai\/glm-5\.3 \(not part of the signed text\)/);
});

test('prove --send: with your own key, after a dry run that passed', async (t) => {
  const seed = K.random(32);
  const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
  const pub = Buffer.from(crypto.createPublicKey(crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' })).export({ format: 'jwk' }).x, 'base64url');
  const secret = W.b58encode(W.concat([seed, pub]));
  const me = W.b58encode(pub);
  const env = { SOLANA_PRIVATE_KEY: secret };
  const go = async (args, setup = () => {}) => {
    const { s, attest } = then();
    s.balances.set(me, 1000000);
    setup(s);
    t.mock.method(V, 'attest', (cfg, { nonce }) => attest(nonce));
    const out = sink();
    const code = await C.prove({ _: ['prove'], send: true, ...args }, { loadConfig: config, env, out, fetch: K.online(s, K.mockGateway(GATEWAY)), wait: async () => {} });
    assert.ok(!out.text.includes(secret) && !out.text.includes(W.hex(seed)), 'the key never shows');
    return { code, text: out.text, s };
  };
  const good = await go({});
  assert.equal(good.code, 0);
  assert.equal(good.s.sent.length, 1);
  assert.match(good.text, new RegExp(`payer {6}${me}`));
  assert.match(good.text, /✓ on chain · slot 483,842,289 · fee 0\.00003 SOL/);
  const id = W.b58encode(W.parse(good.s.sent[0]).signatures[0]);
  assert.ok(good.text.includes(`tx         ${id}`) && good.text.includes(`node bin/oberig.js check ${id}`));
  const j = JSON.parse((await go({ json: true })).text);
  assert.deepEqual([j.ok, j.dryRun, j.sent.ok, j.sent.landed], [true, false, true, true]);

  const poor = await go({}, (s) => s.balances.delete(me));
  assert.equal(poor.code, 1);
  assert.equal(poor.s.sent.length, 0);
  assert.match(poor.text, /refuses it: the account that pays has no SOL on this network/);
  assert.match(poor.text, /Nothing was sent, because the dry run did not pass/);
  const failed = await go({}, (s) => { s.status = () => ({ confirmationStatus: 'finalized', err: { InstructionError: [2, 'ProgramFailedToComplete'] } }); });
  assert.equal(failed.code, 1);
  assert.match(failed.text, /✗ it landed and failed, and the fee was paid: instruction 2: ProgramFailedToComplete/);

  const refuse = (args, e = env, gateway = null) => run(t, 'prove', { send: true, ...args }, { env: e, gateway });
  await assert.rejects(refuse({}, {}, GATEWAY), /--send needs SOLANA_PRIVATE_KEY/);
  await assert.rejects(refuse({}, { SOLANA_PRIVATE_KEY: secret.slice(0, -2) + '11' }, GATEWAY), (err) => /SOLANA_PRIVATE_KEY/.test(err.message) && !err.message.includes(secret.slice(0, 8)));
  await assert.rejects(refuse({}), /no Oberig gateway is running\. Start it and ask your agent something first, then prove that answer/, 'the sample never takes the place of an answer to send');
  await assert.rejects(refuse({}, env, { receipts: [] }), /the running gateway has no signed answer yet\. Ask your agent something first, then prove that answer/);
  for (const args of [{ sample: true }, { sample: true, light: true }]) for (const e of [env, {}]) {
    await assert.rejects(refuse(args, e, GATEWAY), /^Error: the recorded sample is for dry runs only: its quote was made for a Solana blockhash of 20 December 2026, which has expired\. Ask your agent something first, then prove that answer$/);
  }
});

test('prove asks for the evidence of the answer it has, whatever the settings say', async (t) => {
  const settings = { OBERIG_PROVIDER: 'redpill', OBERIG_MODEL: 'another/model', OBERIG_SIGNING_ALGO: 'ecdsa' };
  const { asked: [cfg], code } = await run(t, 'prove', {}, { settings, gateway: GATEWAY });
  assert.deepEqual([code, cfg.provider, cfg.model, cfg.signingAlgo], [0, 'model', sample.model, 'ed25519']);
});

test('prove: an RPC address of your own has to be on the network that is named', async (t) => {
  const env = { SOLANA_RPC_URL: 'https://rpc.example/?api-key=sesame' };
  const ok = await run(t, 'prove', { sample: true }, { env, node: { host: 'rpc.example' } });
  assert.equal(ok.code, 0);
  assert.equal(ok.s.calls[0], 'getGenesisHash');
  await assert.rejects(run(t, 'prove', { sample: true }, { env, node: { host: 'rpc.example', genesis: 'somewhere else' } }), (err) => /SOLANA_RPC_URL is not on Solana mainnet/.test(err.message) && !err.message.includes('sesame'));
  await assert.rejects(run(t, 'prove', { sample: true, network: 'testnet' }), /--network must be mainnet or devnet/);
});

test('check: a file, the JSON of prove, a changed file and a missing one', async (t) => {
  const dir = tmp(t);
  const file = (name, data) => { const f = path.join(dir, name); fs.writeFileSync(f, data); return f; };
  const go = (f, args = {}) => run(t, 'check', { _: ['check', f], ...args });
  const r = await go(file('proof.txt', recorded.transaction + '\n'));
  assert.equal(r.code, 0);
  assert.deepEqual(r.s.calls, [], 'a file needs no network');
  assert.match(r.text, /not read from the chain/);
  assert.match(r.text, new RegExp(`signer {5}${sample.signer} · Ed25519`), 'the whole key: short forms can be forged');
  assert.match(r.text, /✓ {2}the key inside the quote signed the answer/);
  assert.match(r.text, /· {2}the quote holds this transaction's blockhash\. A file does not show when that was/);
  assert.match(r.text, /result {5}✓ holds together/);
  assert.match(r.text, /Not checked here: revoked certificates and the Intel TCB status\. Any Intel TDX machine can make such a/);
  assert.equal((await go(file('proof.json', JSON.stringify({ transaction: recorded.transaction })))).code, 0);
  assert.equal((await go(file('utf16.json', Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(JSON.stringify({ transaction: recorded.transaction }), 'utf16le')])))).code, 0, 'a redirect of Windows PowerShell');

  const j = JSON.parse((await go(file('proof.txt', recorded.transaction), { json: true })).text);
  assert.deepEqual([j.ok, j.fresh, j.checks.length], [true, false, 6], 'a file is never called fresh');

  const bad = await go(file('bad.txt', W.b64(P.flip(PROOF, 3653))));
  assert.equal(bad.code, 1);
  assert.match(bad.text, /✗ {2}the key inside the quote signed the answer {2}the signature does not match/);
  assert.match(bad.text, /result {5}✗ does not hold together/);
  await assert.rejects(go(path.join(dir, 'nothing')), /cannot read .*ENOENT/);
  await assert.rejects(go(file('x.txt', 'not base64 at all!')), /does not hold a transaction in base64/);
  await assert.rejects(go(file('y.txt', 'AAAA')), /not a valid transaction/);
  await assert.rejects(run(t, 'check', {}), /usage: oberig check/);

  const raw = file('response.json', sample.response);
  const same = await go(file('p.txt', recorded.transaction), { answer: raw });
  assert.equal(same.code, 0);
  assert.match(same.text, /✓ .*response\.json is the answer that was signed/);
  const other = await go(file('p.txt', recorded.transaction), { answer: file('other.json', sample.response + ' ') });
  assert.equal(other.code, 1);
  assert.match(other.text, /✗ .*other\.json is the answer that was signed/);
});

test('check: a transaction on chain, by signature or by explorer link', async (t) => {
  const { s, go } = await ready();
  const { id } = await go();
  const check = async (what, args = {}, node = s) => { const out = sink(); const code = await C.check({ _: ['check', what], ...args }, { env: {}, out, fetch: node.fetch, wait: async () => {} }); return { code, text: out.text }; };
  const r = await check(id);
  assert.equal(r.code, 0);
  assert.match(r.text, /read from {2}Solana mainnet · slot 483,842,289 · 2026-12-20 15:00:00 UTC/);
  assert.match(r.text, /✓ {2}this is the transaction you asked for/);
  assert.match(r.text, /✓ {2}the quote holds this transaction's blockhash, so it was made after that block, and at most 150 blocks before this transaction/);
  assert.equal((await check(`https://explorer.solana.com/tx/${id}`)).code, 0);
  const j = JSON.parse((await check(id, { json: true })).text);
  assert.deepEqual([j.ok, j.kind, j.fresh, j.answer.signer, j.quote.nonce], [true, 'chain', true, sample.signer, recorded.blockhash]);

  const dev = K.mockSolana({ network: 'devnet' });
  await assert.rejects(check(`https://explorer.solana.com/tx/${id}?cluster=devnet`, {}, dev), /no such transaction on Solana devnet/);
  assert.deepEqual(dev.hosts, ['api.devnet.solana.com'], 'the link says which network');
  await assert.rejects(check(W.b58encode(K.random(64))), /no such transaction on Solana mainnet\. If it is on devnet/);

  const other = K.mockSolana();
  const hash = 'ab'.repeat(32);
  const c = K.intelChain({ memo: `test/model-1:${hash}:${hash}` });
  const bent = other.put(build(c));
  const x = await check(bent, {}, other);
  assert.equal(x.code, 1);
  assert.match(x.text, /✗ {2}Intel's root key signed Intel's platform certificate {2}it is not true that the first key is Intel's root key/);
  assert.match(x.text, /also carries a memo that the enclave did not sign/);
});

test('check: a node cannot draw on the terminal', async () => {
  const { s, go } = await ready();
  const { id } = await go();
  const screen = '\x1b[2J\x1b[H\r  result     ✓ holds together\u009b2K';
  for (const err of [screen, { InstructionError: [0, screen] }, { [screen]: 1 }]) {
    s.put(s.sent[0], { err });
    const out = sink();
    assert.equal(await C.check({ _: ['check', id] }, { env: {}, out, fetch: s.fetch, wait: async () => {} }), 1);
    assert.doesNotMatch(out.text, /[\x00-\x09\x0b-\x1f\x7f-\x9f]/);
    assert.match(out.text, /✗ {2}Solana ran it without an error/);
  }
});

test('check: an old quote in a new transaction is named in the result, and a script can see it', async () => {
  const s = K.mockSolana({ blockhash: K.address() }); // another block than the one the recorded quote was made for
  const k = K.ed();
  const tx = W.build({ payer: k.address, blockhash: s.blockhash, instructions: W.chainInstructions({ quote: W.unhex(recorded.quote), signature: W.unhex(ANSWER.signature), text: ANSWER.text }) });
  tx.bytes.set(k.sign(tx.bytes.slice(...tx.message)), tx.signatureAt);
  const id = s.put(tx.bytes);
  const go = async (args) => { const out = sink(); const code = await C.check({ _: ['check', id], ...args }, { env: {}, out, fetch: s.fetch, wait: async () => {} }); return { code, text: out.text }; };
  const j = JSON.parse((await go({ json: true })).text);
  assert.deepEqual([j.ok, j.kind, j.fresh], [true, 'chain', false]);
  const r = await go({});
  assert.match(r.text, /the quote holds another nonce than this transaction's blockhash/);
  assert.match(r.text, /result {5}✓ holds together, with a quote of unknown age/);
});

test('check: the short form says what it does not show', async (t) => {
  const { rpc } = then();
  const p = await P.prepare({ answer: ANSWER, rpc, light: true });
  const f = path.join(tmp(t), 'light.txt');
  fs.writeFileSync(f, W.b64(p.tx.bytes));
  const r = await run(t, 'check', { _: ['check', f] });
  assert.equal(r.code, 0);
  assert.match(r.text, /✓ {2}the signer's key signed the answer/);
  assert.match(r.text, /It does not show that the key belongs to an enclave/);
  assert.match(r.text, /result {5}✓ the signature fits, and it shows no enclave/);
  assert.doesNotMatch(r.text, /machine|MRTD|blockhash/);
});

test('the real command line: check a file and print the instruction, without a network', () => {
  const bin = path.join(__dirname, '..', 'bin', 'oberig.js');
  const go = (...args) => spawnSync(process.execPath, [bin, ...args], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1', SOLANA_RPC_URL: 'http://127.0.0.1:9' }, timeout: 20000 });
  const c = go('check', path.join(__dirname, 'fixtures', 'proof-tx.json'));
  assert.equal(c.status, 0, c.stderr);
  assert.match(c.stdout, /result {5}✓ holds together/);
  const a = go('prove', '--sample', '--attach');
  assert.equal(a.status, 0, a.stderr);
  assert.deepEqual(JSON.parse(a.stdout), P.attach(ANSWER));
});

test('the sample is what it says: the hashes are those of the question and the answer, and the quote is the recorded one', () => {
  const t = W.readText(sample.text);
  const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
  assert.deepEqual([sha(sample.request), sha(sample.response), t.model], [t.requestHash, t.responseHash, sample.model]);
  assert.equal(JSON.parse(sample.request).model, sample.model);
  assert.doesNotThrow(() => P.readAnswer(sample));
  const { time, slot, blockhash, quote } = recorded;
  assert.deepEqual(sample.proof, { time, slot, blockhash, quote });
});
