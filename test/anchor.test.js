'use strict';
// Anchoring: receipts in, one memo out, and back again. The memo is the only thing on chain.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const A = require('../src/solana/anchor.js');
const M = require('../src/solana/merkle.js');
const R = require('../src/receipt.js');
const W = require('../src/solana/wire.js');
const { connect } = require('../src/solana/rpc.js');
const K = require('./solana-mock.js');

const hashes = (n) => Array.from({ length: n }, (_, i) => crypto.createHash('sha256').update(`receipt ${i}`).digest('hex'));
const receipt = (i, more = {}) => R.seal({ v: 1, time: Date.UTC(2026, 11, 20, 12, 0, i), client: 'claude-code', route: 'messages', provider: 'redpill', model: 'm', verdict: 'verified', status: 200, requestHash: 'aa'.repeat(32), responseHash: 'bb'.repeat(32), ...more });
const tmp = (t) => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'oberig-anchor-')); t.after(() => fs.rmSync(d, { recursive: true, force: true })); return d; };
const wait = async () => {};

function setup(opts = {}) {
  const s = K.mockSolana(opts);
  const k = K.ed();
  s.balances.set(k.address, 1000000);
  return { s, k, rpc: connect(s.net, { fetch: s.fetch, wait }) };
}

test('receipts: order kept, oldest first when they carry a time, doubles dropped', () => {
  const r = [receipt(1), receipt(2), receipt(3)];
  assert.deepEqual(A.receiptHashes([r[0], r[1].hash, r[0].hash.toUpperCase(), { hash: r[2].hash }]), { hashes: r.map((x) => x.hash), bad: [] });
  assert.deepEqual(A.receiptHashes([r[2], r[0], r[1]]).hashes, r.map((x) => x.hash), 'the dashboard state lists the newest first');
  assert.deepEqual(A.receiptHashes([]), { hashes: [], bad: [] });
});

test('receipts: an edited receipt is refused, a line of the gateway list is not a whole receipt', () => {
  const r = receipt(4);
  assert.deepEqual(A.receiptHashes([{ ...r, verdict: 'refused' }]), { hashes: [], bad: [r.id] });
  assert.deepEqual(A.receiptHashes([{ ...r, model: 'another' }]).bad, [r.id]);
  const listed = { hash: r.hash, id: r.id, time: r.time, verdict: r.verdict, model: r.model, proof: { text: 't', signature: 's', signer: 'k', algo: 'ed25519', provider: 'redpill' } };
  assert.deepEqual(A.receiptHashes([listed, { ...listed, hash: receipt(5).hash, proof: null }]).bad, []);
  assert.deepEqual(A.receiptHashes(['xyz', null, 7, {}, 'ab'.repeat(33)]).bad, ['xyz', '(empty)', '7', '(empty)', 'ab'.repeat(6)]);
});

test('files: receipts, the gateway state, JSON Lines, hashes, anchor and proof files, PowerShell redirects', (t) => {
  const dir = tmp(t);
  const r = [receipt(1), receipt(2)];
  const file = (data) => { const f = path.join(dir, 'f'); fs.writeFileSync(f, data); return f; };
  const load = (data) => A.receiptHashes(A.loadFile(file(data)).items).hashes;
  const want = r.map((x) => x.hash);
  assert.deepEqual(load(JSON.stringify(r)), want);
  assert.deepEqual(load(JSON.stringify({ version: '0.3.0', receipts: [r[1], r[0]] })), want);
  assert.deepEqual(load(r.map((x) => JSON.stringify(x)).join('\n') + '\n'), want);
  assert.deepEqual(load(want.join('\r\n')), want);
  assert.deepEqual(load(JSON.stringify(r[0], null, 2)), [want[0]]);
  assert.deepEqual(load(Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(JSON.stringify(r), 'utf16le')])), want);
  assert.equal(A.loadFile(file(JSON.stringify({ oberig: 'anchor', leaves: want }))).kind, 'anchor');
  assert.equal(A.loadFile(file(JSON.stringify({ oberig: 'proof' }))).kind, 'proof');
  assert.throws(() => A.loadFile(file('{"nothing":1}')), /no receipts found/);
  assert.throws(() => A.loadFile(file('{"a":1}\n{broken')), /not valid JSON/);
  assert.throws(() => A.loadFile(path.join(dir, 'missing')), /cannot read .*ENOENT/);
});

test('files of 0.2.0: the receipts are still good, their transaction is not taken for one of Solana', (t) => {
  const f = path.join(tmp(t), 'old.json');
  const hs = hashes(3);
  const old = { oberig: 'anchor', v: 1, tree: A.TREE, network: 'mainnet', contract: 'registry.example', account: 'name.example', root: M.root(hs).toString('hex'), leaves: hs, tx: K.address() };
  fs.writeFileSync(f, JSON.stringify(old));
  const { anchor, items } = A.loadFile(f);
  assert.deepEqual([anchor.tx, anchor.network, anchor.root], [null, null, old.root]);
  assert.deepEqual(A.receiptHashes(items).hashes, hs);
});

test('proofs lead from a receipt to the root, and to nothing when they are changed', () => {
  const hs = hashes(7);
  const pr = A.proofFor(hs, hs[4], { network: 'mainnet', payer: 'P', tx: 'T' });
  assert.deepEqual({ ...pr, path: pr.path.length }, { oberig: 'proof', v: 2, tree: 'rfc6962-sha256', network: 'mainnet', payer: 'P', root: M.root(hs).toString('hex'), receipt: hs[4], index: 4, size: 7, path: 3, tx: 'T' });
  assert.equal(A.proofRoot(pr), pr.root);
  assert.notEqual(A.proofRoot({ ...pr, receipt: hs[3] }), pr.root);
  assert.notEqual(A.proofRoot({ ...pr, index: 3 }), pr.root);
  for (const bad of [null, {}, { ...pr, path: ['zz'] }, { ...pr, path: null }, { ...pr, index: 7 }, { ...pr, size: '7' }, { ...pr, receipt: 'xy' }]) assert.equal(A.proofRoot(bad), null);
  assert.equal(A.proofFor(hs, 'cd'.repeat(32)), null);
});

test('plan: one memo, run by Solana with a stand-in payer, for the fee of one signature', async () => {
  const { s, rpc } = setup();
  const hs = hashes(3);
  const p = await A.plan({ rpc, hashes: hs });
  const root = M.root(hs).toString('hex');
  assert.equal(p.memo, `oberig:1:3:${root}`);
  assert.deepEqual([p.ok, p.fee, p.count, p.standIn, p.payer, p.reason], [true, 5000, 3, true, s.leader, null]);
  const tx = W.parse(p.tx.bytes);
  assert.equal(tx.version, 'legacy');
  assert.deepEqual(tx.keys, [s.leader, W.PROGRAMS.memo], 'no other account is touched');
  assert.equal(tx.instructions.length, 1);
  assert.equal(W.unutf8(tx.instructions[0].data), p.memo);
  assert.deepEqual(s.calls.sort(), ['getLatestBlockhash', 'getSlotLeader', 'simulateTransaction']);
  assert.equal(s.sent.length, 0);
  await assert.rejects(A.plan({ rpc, hashes: [] }), /no receipts/);
  const poor = await A.plan({ rpc, hashes: hs, payer: K.address() });
  assert.deepEqual([poor.ok, poor.standIn], [false, false]);
  assert.match(poor.reason, /no SOL on this network/);
});

test('send: the payer signs the memo, it lands, and it reads back', async () => {
  const { s, k, rpc } = setup();
  const p = await A.plan({ rpc, hashes: hashes(5), payer: k.address });
  const r = await A.send(p, { rpc, cluster: s.net, keypair: k, wait });
  assert.deepEqual([r.ok, r.seen, r.slot], [true, true, s.slot + 2]);
  assert.equal(s.sent.length, 1);
  const c = await A.check({ rpc, id: r.id, root: p.root });
  assert.deepEqual(c, { ok: true, reason: null, payer: k.address, slot: s.slot + 2, time: s.time, count: 5, anchors: [{ count: 5, root: p.root }] });

  s.answer.getTransaction = (_, n) => (n < 4 ? null : undefined); // the node that answers has not caught up
  assert.equal((await A.send(await A.plan({ rpc, hashes: hashes(6), payer: k.address }), { rpc, cluster: s.net, keypair: k, wait })).seen, true);
  s.answer.getTransaction = () => null;
  const blind = await A.send(await A.plan({ rpc, hashes: hashes(7), payer: k.address }), { rpc, cluster: s.net, keypair: k, wait });
  assert.deepEqual([blind.ok, blind.seen], [true, false], 'landed is landed, even if it does not read back yet');
});

test('check: the right root in the right memo, and nothing that only looks like it', async () => {
  const { s, k, rpc } = setup();
  const root = 'ab'.repeat(32);
  const memo = `oberig:1:2:${root}`;
  const put = (instructions, opts) => {
    const t = W.build({ version: 'legacy', payer: k.address, blockhash: K.address(), instructions });
    const raw = t.bytes.slice();
    raw.set(k.sign(raw.slice(...t.message)), t.signatureAt);
    return s.put(raw, opts);
  };
  const ask = (id, r = root) => A.check({ rpc, id, root: r });
  const text = (m, key = W.PROGRAMS.memo) => ({ program: key, accounts: [], data: W.utf8(m) });
  assert.equal((await ask(put([text(memo)]))).ok, true);
  assert.equal((await ask(put([text('gm'), text(memo, W.PROGRAMS.memo3)]))).ok, true, 'next to other instructions, with the older memo program');
  for (const [instructions, why] of [
    [[text('gm')], /no Oberig anchor/],
    [[{ program: K.address(), accounts: [], data: W.utf8(memo) }], /no Oberig anchor/], // the same text for another program
    [[text(` ${memo}`)], /no Oberig anchor/], [[text(`${memo}\n`)], /no Oberig anchor/], [[text(memo.toUpperCase())], /no Oberig anchor/], [[text(`oberig:1:0:${root}`)], /no Oberig anchor/],
    [[text(`oberig:1:2:${'cd'.repeat(32)}`)], /another root: (cd){32}/],
  ]) {
    const c = await ask(put(instructions));
    assert.equal(c.ok, false);
    assert.match(c.reason, why);
  }
  assert.match((await ask(put([text(memo)], { err: { InstructionError: [0, 'ProgramFailedToComplete'] } }))).reason, /it failed: instruction 0/);
  assert.match((await ask(put([text(memo)], { meta: false }))).reason, /did not say how it ended/);
  assert.deepEqual(await ask(W.b58encode(K.random(64))), { ok: false, reason: 'there is no such transaction', payer: null, slot: null, time: null, count: null, anchors: [] });

  // A node that swaps the memo: the payer's signature does not cover what it shows.
  const id = put([text(memo)]);
  const shown = s.chain.get(id);
  const raw = W.unb64(shown.transaction[0]);
  raw[raw.length - 1] ^= 1;
  s.chain.set(id, { ...shown, transaction: [W.b64(raw), 'base64'] });
  assert.match((await ask(id)).reason, /the node returned another transaction/);
});

test('the gateway: its list is read, an anchor is reported, and a missing gateway is no error', async () => {
  const hs = hashes(2);
  const g = K.mockGateway({ port: 8791, receipts: [{ hash: hs[0] }] });
  const fetch = K.online(g);
  assert.deepEqual(await A.fromGateway(8791, fetch), { receipts: [{ hash: hs[0] }], anchors: [] });
  assert.equal(await A.fromGateway(8792, fetch), null);
  const anchor = { network: 'mainnet', payer: K.address(), root: M.root(hs).toString('hex'), leaves: hs, tx: W.b58encode(K.random(64)), slot: 5 };
  assert.equal(await A.tellGateway(8791, anchor, fetch), true);
  assert.deepEqual(g.told, [anchor]);
  assert.equal(await A.tellGateway(8791, { ...anchor, root: 'ab'.repeat(32) }, fetch), false);
  assert.equal(await A.tellGateway(8792, anchor, fetch), false);
});

test('the anchor file keeps every leaf, and names a payer and a transaction only when it was sent', async () => {
  const { s, k, rpc } = setup({ network: 'devnet' });
  const hs = hashes(4);
  const dry = A.anchorFile(await A.plan({ rpc, hashes: hs }), s.net);
  assert.deepEqual([dry.payer, dry.tx, dry.explorer, dry.slot, dry.network], [null, null, null, null, 'devnet']);
  const p = await A.plan({ rpc, hashes: hs, payer: k.address });
  const sent = await A.send(p, { rpc, cluster: s.net, keypair: k, wait });
  const f = A.anchorFile(p, s.net, { tx: sent.id, payer: p.payer, slot: sent.slot });
  assert.deepEqual([f.oberig, f.v, f.tree, f.payer, f.tx, f.slot, f.root, f.leaves], ['anchor', 2, 'rfc6962-sha256', k.address, sent.id, s.slot + 2, p.root, hs]);
  assert.match(f.explorer, /cluster=devnet$/);
});
