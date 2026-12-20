'use strict';
// wire.js: encodings against published values, transactions against real ones from Solana
// mainnet, and what the parser, the byte map and the proof reader do with hostile input.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const W = require('../src/solana/wire.js');
const P = require('../src/solana/prove.js');
const H = require('./helpers.js');
const K = require('./solana-mock.js');
const recorded = require('./fixtures/proof-tx.json');
const mainnet = require('./fixtures/mainnet-txs.json');
const sample = require('../src/solana/sample.json');
const { INTEL_ROOT_SHA256 } = require('../src/quote.js');

const PROOF = W.unb64(recorded.transaction);
const bytes = (b) => new Uint8Array(b);
const program = (key, data, accounts = []) => ({ program: key, accounts, data: bytes(data) });
const legacy = (instructions, more = {}) => W.build({ version: 'legacy', payer: K.address(), blockhash: K.address(), instructions, ...more }).bytes;
const v1 = (instructions, more = {}) => W.build({ payer: K.address(), blockhash: K.address(), instructions, ...more }).bytes;

/** Every byte belongs to exactly one part, in order. */
function covers(map, size) {
  let at = 0;
  for (const s of map) {
    assert.equal(s.start, at, `gap or overlap at byte ${at}`);
    assert.ok(s.end > s.start);
    assert.ok(s.id && s.label);
    at = s.end;
  }
  assert.equal(at, size, 'the map ends with the transaction');
}

// ---- encodings ----

test('base58: published values, leading zeros, round trips, and errors that keep the input to themselves', () => {
  for (const [hex, text] of [['', ''], ['61', '2g'], ['626262', 'a3gV'], ['636363', 'aPEr'], ['516b6fcd0f', 'ABnLTmg'], ['572e4794', '3EFU7m'], ['10c8511e', 'Rt5zm'], ['00000000000000000000', '1111111111'],
    ['48656c6c6f20576f726c6421', '2NEpo7TZRRrLZSi2U'], ['0000287fb4cd', '11233QC4']]) {
    assert.equal(W.b58encode(W.unhex(hex)), text);
    assert.equal(W.hex(W.b58decode(text)), hex);
  }
  for (let n = 0; n < 70; n++) { const b = K.random(n); assert.deepEqual(W.b58decode(W.b58encode(b)), b); }
  assert.equal(W.b58decode(W.PROGRAMS.system, 32).length, 32);
  const secret = W.b58encode(K.random(64));
  for (const bad of [secret + '0', secret + 'l', secret.slice(0, 40)]) {
    assert.throws(() => W.b58decode(bad, 64), (err) => /^base58: /.test(err.message) && !err.message.includes(bad.slice(0, 8)));
  }
  assert.throws(() => W.b58decode(7), TypeError);
});

test('hex, base64 and UTF-8 refuse what they cannot represent', () => {
  assert.deepEqual(W.unhex(' 0xAb01 '), Uint8Array.of(0xab, 1));
  assert.throws(() => W.unhex('abc'), /hex expected/);
  assert.throws(() => W.unhex('zz'), /hex expected/);
  const b = K.random(100);
  assert.deepEqual(W.unb64(W.b64(b)), b);
  assert.equal(W.b64(b), Buffer.from(b).toString('base64'));
  assert.throws(() => W.unutf8(Uint8Array.of(0xc3, 0x28)), TypeError);
  assert.equal(W.unutf8(Uint8Array.of(0xef, 0xbb, 0xbf, 0x61)), '\uFEFFa', 'a byte order mark stays visible');
});

test('SHA-256 equals node:crypto for every length around the block borders', () => {
  for (let n = 0; n < 200; n++) { const b = K.random(n); assert.equal(W.hex(W.sha256(b)), crypto.createHash('sha256').update(b).digest('hex')); }
  const long = K.random(100001);
  assert.equal(W.hex(W.sha256(long)), crypto.createHash('sha256').update(long).digest('hex'));
});

test('P-256: keys compress and come back, points off the curve are refused, s goes to the lower half', () => {
  for (let i = 0; i < 20; i++) {
    const k = K.p256();
    const c = W.compress(k.xy);
    assert.deepEqual(bytes(crypto.ECDH.convertKey(c, 'prime256v1', undefined, undefined, 'uncompressed').subarray(1)), k.xy);
    assert.deepEqual(W.decompress(c), k.xy);
    const msg = K.random(50);
    const sig = W.lowS(k.sign(msg));
    assert.deepEqual(W.lowS(sig), sig);
    const step = { curve: 'P-256', key: c, sig, msg };
    assert.equal(P.verifyStep(step), true, '(r, n - s) is the same signature');
    assert.equal(K.precompile('secp256r1', Buffer.from(W.secp256r1([{ key: k.xy, sig: k.sign(msg), msg }]).data), []), null);
  }
  const offCurve = W.concat([Uint8Array.of(2), new Uint8Array(31), Uint8Array.of(1)]); // x = 1 is not on P-256
  assert.throws(() => W.decompress(offCurve), /not a point/);
  assert.throws(() => W.decompress(new Uint8Array(33)), /compressed P-256 key expected/);
});

// ---- transactions ----

test('real mainnet transactions: every format parses, the payer signed the message range, the map has no gaps', () => {
  for (const t of mainnet.txs) {
    const b = W.unb64(t.transaction);
    const tx = W.parse(b);
    assert.equal(tx.version, t.version, t.what);
    assert.equal(W.b58encode(tx.signatures[0]), t.signature, t.what);
    assert.ok(P.isSigned(t.signature, tx, b), `${t.what}: the payer signed exactly tx.message`);
    covers(W.describe(b), b.length);
  }
  const of = (what) => W.parse(W.unb64(mainnet.txs.find((t) => t.what === what).transaction));
  assert.equal(of('v1 without instructions').instructions.length, 0);
  const all = of('v1 with every limit set').limits;
  assert.ok([all.priority, all.cu, all.data, all.heap].every(Number.isInteger), JSON.stringify(all));
  assert.equal(of('v1 with two signers').signatures.length, 2);
  assert.equal(W.isDurable(of('v0 on a durable nonce')), true);
  assert.equal(W.isDurable(of('legacy')), false);
  const ed = of('v0 with an Ed25519 instruction');
  const i = ed.instructions.findIndex((ix) => ix.program === W.PROGRAMS.ed25519);
  for (const r of W.signatures(ed, i)) assert.equal(P.verifyStep(r), true, 'a signature Solana accepted verifies here');
});

test('build and parse are inverse: legacy and v1, accounts in the order Solana wants them', () => {
  const [payer, a, b, c] = [K.address(), K.address(), K.address(), K.address()];
  const blockhash = K.address();
  const instructions = [
    program(W.PROGRAMS.memo3, [1, 2, 3], [{ key: payer, signer: true }, { key: a }]),
    program(c, K.random(300), [{ key: b, writable: true }, { key: a }, { key: payer }]),
  ];
  for (const version of ['legacy', 'v1']) {
    const out = W.build({ version, payer, blockhash, instructions });
    const tx = W.parse(out.bytes);
    assert.equal(tx.version, version);
    assert.equal(tx.blockhash, blockhash);
    assert.deepEqual(tx.keys, [payer, b, a, W.PROGRAMS.memo3, c], 'signers first, then writable, then read-only');
    assert.deepEqual(tx.header, [1, 0, 3]);
    assert.deepEqual(tx.message, out.message);
    assert.deepEqual(tx.instructions.map((ix) => [ix.program, ix.accounts]), [[W.PROGRAMS.memo3, [0, 2]], [c, [1, 2, 0]]]);
    tx.instructions.forEach((ix, i) => assert.deepEqual(bytes(ix.data), instructions[i].data));
    assert.deepEqual(bytes(tx.signatures[0]), new Uint8Array(64), 'room for the payer signature');
    covers(W.describe(out.bytes), out.bytes.length);
  }
  assert.deepEqual(W.parse(v1([W.memo(bytes([1]))], { cu: 777, data: 888 })).limits, { priority: null, cu: 777, data: 888, heap: null });
  assert.throws(() => W.build({ payer, blockhash, instructions: [program(c, [], [{ key: a, signer: true }])] }), /only the fee payer can sign/);
  assert.throws(() => legacy([W.memo(new Uint8Array(1200))]), /the limit is 1232/);
  assert.throws(() => v1([W.memo(new Uint8Array(4000))]), /the limit is 4096/);
  assert.equal(v1([W.memo(new Uint8Array(4096 - 250 + 8))]).length <= 4096, true);
});

test('parse refuses every cut-off transaction, and bytes after the end', () => {
  for (const b of [legacy([W.memo(K.random(200))]), v1([W.memo(K.random(200)), program(W.PROGRAMS.ed25519, [0, 0])]), W.unb64(mainnet.txs.find((t) => /lookup/.test(t.what)).transaction)]) {
    for (let n = 0; n < b.length; n++) assert.throws(() => W.parse(b.subarray(0, n)), /not a valid transaction/, `${n} of ${b.length} bytes`);
    assert.throws(() => W.parse(W.concat([b, new Uint8Array(1)])), /bytes after its end/);
  }
});

test('parse refuses what a validator refuses before it runs anything', () => {
  const good = v1([W.memo(W.utf8('x')), program(W.PROGRAMS.memo3, [121])]);
  const keysAt = 42;
  const headAt = keysAt + 3 * 32 + 8;
  const bend = (at, ...values) => { const b = good.slice(); b.set(values, at); return b; };
  assert.equal(W.parse(good).instructions.length, 2);
  const twice = good.slice();
  twice.copyWithin(keysAt + 64, keysAt + 32, keysAt + 64);
  const cases = [
    [twice, /listed twice/], // "Account loaded twice"
    [bend(headAt, 0), /without a program/], // the fee payer cannot be the program
    [bend(headAt, 3), /without a program/], // no such address
    [bend(1, 0), /signer counts|after its end/], // nobody signs
    [bend(2, 1), /signer counts/], // the payer would be read-only
    [bend(3, 3), /signer counts/], // more read-only addresses than there are
    [bend(4, 0x2c), /unknown limits/], // a limit bit that does not exist
    [bend(4, 0x0d), /unknown limits/], // half of the priority fee
    [bend(0, 0x82), /unknown version/],
    [bend(0, 0xff), /unknown version/],
  ];
  for (const [b, why] of cases) assert.throws(() => W.parse(b), why);
  const point = v1([program(W.PROGRAMS.memo, [1], [{ key: K.address() }])]);
  point[point.length - 64 - 2] = 9; // the one account index
  assert.throws(() => W.parse(point), /points at an address that is not there/);

  // The same length written with one byte more: 1 as 81 00. Validators refuse it, so it cannot hide anything here.
  const b = legacy([W.memo(W.utf8('x'))]);
  assert.throws(() => W.parse(W.concat([b.subarray(0, 68), Uint8Array.of(0x82, 0), b.subarray(69)])), /bad length/);
  assert.throws(() => W.parse(W.concat([b.subarray(0, 68), Uint8Array.of(0xff, 0xff, 4), b.subarray(69)])), /bad length/, 'more than 16 bits');
  assert.throws(() => W.parse(W.concat([Uint8Array.of(0), b.subarray(65)])), /signer counts/, 'no signature');

  const limit = W.LIMIT.legacy;
  W.LIMIT.legacy = 5000; // to build one that is too large
  const big = legacy([W.memo(new Uint8Array(1300))]);
  W.LIMIT.legacy = limit;
  assert.throws(() => W.parse(big), /the limit is 1232/);
});

test('parse: v0 lookup tables lend addresses to accounts, never to programs', () => {
  const b = legacy([program(W.PROGRAMS.memo, [7], [{ key: K.address() }])]);
  const message = b.slice(65);
  const account = message.length - 3; // .. program index, 1, account index, 1, data
  const build = (index, table, prog) => {
    const m = message.slice();
    m[account] = index;
    if (prog !== undefined) m[account - 2] = prog;
    return W.concat([b.subarray(0, 65), Uint8Array.of(0x80), m, Uint8Array.of(1), K.random(32), Uint8Array.from(table)]);
  };
  const tx = W.parse(build(4, [1, 9, 1, 8]));
  assert.equal(tx.version, 'v0');
  assert.deepEqual(tx.instructions[0].accounts, [4], 'the second borrowed address');
  covers(W.describe(build(4, [1, 9, 1, 8])), build(4, [1, 9, 1, 8]).length);
  assert.throws(() => W.parse(build(5, [1, 9, 1, 8])), /not there/);
  assert.throws(() => W.parse(build(1, [0, 0])), /lookup table without indexes/);
  assert.throws(() => W.parse(build(1, [1, 9, 1, 8], 3)), /without a program/, 'a program from a lookup table');
});

// ---- signature instructions ----

test('offset tables: the limits of the programs themselves', () => {
  const { ed25519, secp256r1 } = W.PROGRAMS;
  assert.deepEqual(W.readTable(ed25519, Uint8Array.of(0, 0)), [], 'allowed, and checks nothing');
  for (const [p, data] of [[ed25519, []], [ed25519, [0]], [ed25519, [0, 0, 0]], [secp256r1, [0, 0]], [ed25519, [1, 0, ...new Array(13).fill(0)]], [secp256r1, [9, 0, ...new Array(126).fill(0)]]]) {
    assert.throws(() => W.readTable(p, Uint8Array.from(data)), /bad offset table/);
    assert.notEqual(K.precompile(p === ed25519 ? 'ed25519' : 'secp256r1', Buffer.from(data), []), null, 'the program refuses it too');
  }
  assert.equal(W.readTable(secp256r1, new Uint8Array(114).fill(0).map((_, i) => (i ? 0 : 8))).length, 8);
});

test('signatures: parts may come from other instructions, and nothing is read past the end', () => {
  const k = K.ed();
  const msg = W.utf8('hello from another instruction');
  const body = W.concat([k.key, k.sign(msg), msg]);
  const at = (key, sig, m, length = msg.length) => W.ed25519({ key: { ix: 1, at: key, length: 32 }, sig: { ix: 1, at: sig, length: 64 }, msg: { ix: 1, at: m, length } });
  const read = (ix) => { const tx = W.parse(legacy([ix, program(K.address(), body)])); return { rows: () => W.signatures(tx, 0), run: K.execute(tx).err }; };
  const good = read(at(0, 32, 96));
  assert.equal(good.run, null);
  const [r] = good.rows();
  assert.equal(P.verifyStep(r), true);
  assert.deepEqual([r.curve, r.ix, r.row, r.of, r.at.msg], ['Ed25519', 0, 0, 1, { ix: 1, at: 96, length: msg.length }]);
  for (const bad of [at(body.length - 31, 32, 96), at(0, body.length - 63, 96), at(0, 32, 97), at(0, 32, 96, 65535), W.ed25519({ key: k.key, sig: k.sign(msg), msg: { ix: 2, at: 0, length: 1 } })]) {
    const b = read(bad);
    assert.throws(b.rows, /points outside the transaction/);
    assert.deepEqual(b.run, { InstructionError: [0, { Custom: 3 }] }, 'Solana: an offset outside the transaction');
  }
});

// ---- the map of every byte ----

test('describe: names all 3,718 bytes of the recorded proof, and names them right', () => {
  const map = W.describe(PROOF);
  covers(map, 3718);
  const find = (label) => map.find((s) => s.label === label) || assert.fail(label);
  const slice = (label) => { const s = find(label); return PROOF.slice(s.start, s.end); };
  assert.equal(W.b58encode(slice('recent blockhash')), recorded.blockhash);
  assert.equal(W.b58encode(slice('address: who pays the fee')), recorded.payer);
  assert.equal(W.b58encode(slice('address: the Memo program')), W.PROGRAMS.memo);
  assert.deepEqual(slice("key: Intel's root key"), W.compress(W.unhex(W.INTEL.rootKey)));
  assert.equal(W.b58encode(slice("TDX quote: the nonce, this transaction's blockhash")), recorded.blockhash);
  assert.equal(W.hex(slice("TDX quote: the enclave's own Ed25519 key")), sample.signer);
  assert.equal(W.unutf8(slice('memo: what the enclave signed (model, request hash, answer hash)')), sample.text);
  assert.equal(W.hex(slice('signature over the answer')), sample.signature);
  const sum = (ids) => map.filter((s) => ids.includes(s.id)).reduce((n, s) => n + s.end - s.start, 0);
  assert.equal(sum(['sig']), 5 * 64);
  assert.equal(sum(['key']), 4 * 33);
  assert.equal(sum(['ca', 'pck', 'link', 'qe', 'quote', 'signer', 'nonce', 'answer']), 577 + 1179 + 384 + 632 + 166);
  assert.equal(sum(['unused', 'other']), 0, 'nothing in it is padding');
});

test('describe: says Intel, machine and enclave only when the links of a proof hold', () => {
  const claims = /Intel|machine|enclave|TDX|platform/;
  const four = Array.from({ length: 4 }, () => { const k = K.p256(); const msg = K.random(40); return { key: k.xy, sig: k.sign(msg), msg }; });
  const strangers = v1([W.secp256r1(four), W.memo(W.utf8('gm'))]);
  covers(W.describe(strangers), strangers.length);
  assert.ok(!W.describe(strangers).some((s) => claims.test(s.label)), 'four signatures of strangers');
  const own = K.intelChain(); // every signature valid, the first key is not Intel's
  const fake = v1(own.instructions, { blockhash: own.blockhash });
  covers(W.describe(fake), fake.length);
  assert.ok(!W.describe(fake).some((s) => claims.test(s.label)), 'a chain from another root');
  const k = K.ed();
  const light = legacy([W.answerInstruction({ signer: k.key, signature: k.sign(W.utf8(sample.text)), text: sample.text })]);
  const labels = W.describe(light).map((s) => s.label);
  assert.ok(labels.includes("key: the signer's key") && labels.includes('what was signed (model, request hash, answer hash)'));
  assert.ok(!labels.some((l) => claims.test(l)), 'an answer signed by anybody');
});

test('describe: only the signed part of a memo is called signed', () => {
  const k = K.ed();
  const memo = W.concat([W.utf8('Approved by the council. '), W.utf8(sample.text)]);
  const b = legacy([W.ed25519({ key: k.key, sig: k.sign(W.utf8(sample.text)), msg: { ix: 1, at: 25, length: sample.text.length } }), W.memo(memo)]);
  const map = W.describe(b);
  covers(map, b.length);
  assert.deepEqual(map.filter((s) => ['memo', 'answer'].includes(s.id)).map((s) => [s.id, s.end - s.start]), [['memo', 25], ['answer', 166]]);
});

test('describe: one flipped bit anywhere never breaks the map', () => {
  let parsed = 0;
  for (let i = 0; i < PROOF.length; i++) {
    const b = P.flip(PROOF, i, (i * 5) % 8);
    let map;
    try { map = W.describe(b); } catch (err) { assert.match(err.message, /not a valid transaction/, `byte ${i}`); continue; }
    covers(map, b.length);
    parsed++;
  }
  assert.ok(parsed > 3400, `${parsed} of ${PROOF.length} copies still parse`);
});

// ---- proofs ----

test('readText: exactly the form an enclave signs, in characters that are safe to print', () => {
  const [h1, h2] = ['ab'.repeat(32), 'cd'.repeat(32)];
  assert.deepEqual(W.readText(`org/model:1.5:${h1}:${h2}`), { text: `org/model:1.5:${h1}:${h2}`, model: 'org/model:1.5', requestHash: h1, responseHash: h2 });
  assert.equal(W.readText(W.utf8(`${h1}:${h2}`)).model, null);
  for (const bad of [`${h1}`, `m:${h1}:${h2}\n`, ` m:${h1}:${h2}`, `m:${h1.toUpperCase()}:${h2}`, `m:${h1}:${h2}00`, `:${h1}:${h2}`, `a b:${h1}:${h2}`, `\x1b[2Jm:${h1}:${h2}`, `\u202Em:${h1}:${h2}`, `${'m'.repeat(201)}:${h1}:${h2}`, '']) {
    assert.equal(W.readText(bad), null, JSON.stringify(bad.slice(0, 12)));
    assert.equal(W.readText(W.utf8(bad)), null);
  }
  const mark = W.concat([Uint8Array.of(0xef, 0xbb, 0xbf), W.utf8(`m:${h1}:${h2}`)]);
  assert.equal(W.readText(mark), null, 'a byte order mark in front makes it another text');
  assert.equal(W.readText(Uint8Array.of(0xff)), null);
});

test('readProof: the recorded proof, from Intel to the answer', () => {
  const p = W.readProof(PROOF);
  assert.equal(p.ok, true);
  assert.equal(p.kind, 'chain');
  assert.equal(p.version, 'v1');
  assert.equal(p.fresh, true);
  assert.deepEqual(p.links.map((l) => [l.step, l.ok]), [[0, true], [0, true], [1, true], [2, true], [3, true], [3, true], [4, true], [4, true]]);
  assert.deepEqual(p.steps.map((s) => [s.by, s.what, s.msg.length]), [
    ["Intel's root key", "Intel's platform certificate", 577], ['the platform key', "this machine's certificate", 1179], ["this machine's key", "Intel's quoting enclave", 384],
    ["the quoting enclave's key", 'the TDX quote', 632], ['the key inside the quote', 'the answer', 166]]);
  assert.ok(p.steps.every(P.verifyStep));
  assert.deepEqual(p.answer, { ...W.readText(sample.text), signer: sample.signer, signature: sample.signature });
  assert.deepEqual([p.answers, p.unsignedMemos], [1, 0]);
  const quote = W.unhex(recorded.quote);
  assert.equal(p.quote.nonce, recorded.blockhash);
  assert.equal(p.quote.mrtd, W.hex(quote.subarray(184, 232)));
  assert.equal(p.quote.rtmr[3], W.hex(quote.subarray(520, 568)));
  assert.ok(p.valid.from < Date.parse(recorded.time) && p.valid.to > Date.parse(recorded.time));
});

test('the parts of a quote and of a certificate, and what they do with broken input', () => {
  const quote = W.unhex(recorded.quote);
  const q = W.splitQuote(quote);
  assert.deepEqual([q.signed.length, q.signature.length, q.key.length, q.qeReport.length, q.qeSignature.length, q.certs.length], [632, 64, 64, 384, 64, 3]);
  assert.equal(W.hex(q.qeAuth), W.INTEL.qeAuth);
  const ca = W.readTbs(W.splitCert(q.certs[1]).tbs);
  assert.deepEqual([ca.subject, ca.issuer], ['Intel SGX PCK Platform CA', 'Intel SGX Root CA']);
  const x509 = new crypto.X509Certificate(Buffer.from(q.certs[1]));
  assert.equal(ca.notBefore, Date.parse(x509.validFrom));
  assert.equal(ca.notAfter, Date.parse(x509.validTo));
  for (const n of [0, 631, 700, 769, 770, 1200, 1300, 4000]) assert.throws(() => W.splitQuote(quote.subarray(0, n)), Error, `${n} bytes`);
  const v5 = quote.slice();
  v5[0] = 5;
  assert.throws(() => W.splitQuote(v5), /version 4/);
  const { tbs } = W.splitCert(q.certs[1]);
  for (let i = 0; i < 60; i++) { try { W.readTbs(P.flip(tbs, i, i % 8)); } catch (err) { assert.ok(err instanceof Error); } }
  assert.throws(() => W.readTbs(tbs.subarray(0, 300)), /DER/);
  assert.equal(W.readTbs(K.tbs({ subject: 'a\x1b[2Jb', issuer: 'c', xy: K.p256().xy })).subject, 'a?[2Jb', 'a name that would write on the screen');
});

test('the pinned values are the ones Intel publishes', () => {
  const [, , root] = W.splitQuote(W.unhex(recorded.quote)).certs;
  assert.equal(new crypto.X509Certificate(Buffer.from(root)).fingerprint256, INTEL_ROOT_SHA256, "the root certificate that quote.js pins holds the key that wire.js pins");
  assert.equal(W.hex(W.readTbs(W.splitCert(root).tbs).key), W.INTEL.rootKey);
  const served = Object.entries(H.fixture('redpill-full-capture').intel).find(([url]) => /qe\/identity/.test(url))[1];
  const { enclaveIdentity: qe } = JSON.parse(served.bodyText);
  assert.deepEqual([qe.id, qe.mrsigner.toLowerCase(), qe.isvprodid], ['TD_QE', W.INTEL.qeSigner, W.INTEL.qeProduct]);
  const [flags, mask] = [qe.attributes, qe.attributesMask].map((x) => parseInt(x.slice(0, 2), 16));
  assert.deepEqual([mask & 2, flags & 2], [2, 0], 'Intel asks for the debug bit to be off');
});

test('the file runs as it is in a browser: no Node APIs, same results', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'src', 'solana', 'wire.js'), 'utf8');
  const page = vm.createContext({ TextEncoder, TextDecoder, atob, btoa });
  vm.runInContext(source, page);
  page.b64 = recorded.transaction;
  const there = vm.runInContext('(() => { const b = OberigWire.unb64(b64); const p = OberigWire.readProof(b); return JSON.stringify([p.ok, p.kind, p.fresh, p.answer, p.quote, OberigWire.describe(b)]); })()', page);
  const p = W.readProof(PROOF);
  assert.deepEqual(JSON.parse(there), JSON.parse(JSON.stringify([p.ok, p.kind, p.fresh, p.answer, p.quote, W.describe(PROOF)])));
});
