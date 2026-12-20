'use strict';
// "oberig anchor": the dry run, --send, --check with every way to name an anchor, the marks on
// the dashboard of a real gateway, and the real program against a Solana node of our own.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { anchor } = require('../src/commands/anchor.js');
const { loadConfig } = require('../src/config.js');
const { createGateway } = require('../src/server.js');
const { publicKey } = require('../src/solana/keys.js');
const M = require('../src/solana/merkle.js');
const R = require('../src/receipt.js');
const W = require('../src/solana/wire.js');
const K = require('./solana-mock.js');

const PORT = 8790;
const receipts = (n) => Array.from({ length: n }, (_, i) => R.seal({ v: 1, time: Date.UTC(2026, 11, 20, 12, 0, i), client: 'codex', route: 'chat', provider: 'redpill', model: 'm', verdict: 'verified', status: 200, requestHash: crypto.randomBytes(32).toString('hex'), responseHash: crypto.randomBytes(32).toString('hex') }));
const listed = (rs) => rs.map((r) => ({ hash: r.hash, id: r.id, time: r.time, verdict: r.verdict, model: r.model, proof: null }));
const rootOf = (rs) => M.root(rs.map((r) => r.hash)).toString('hex');
const tmp = (t) => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'oberig-anchor-cli-')); t.after(() => fs.rmSync(d, { recursive: true, force: true })); return d; };

/** A throwaway key, as it would be in SOLANA_PRIVATE_KEY. */
function wallet() {
  const seed = K.random(32);
  const pub = publicKey(seed);
  return { address: W.b58encode(pub), secret: W.b58encode(W.concat([seed, pub])) };
}

/** A node, a gateway and a wallet, and the command running between them. */
function setup({ network, rs = receipts(3), gateway = true } = {}) {
  const s = K.mockSolana({ network });
  const g = gateway ? K.mockGateway({ port: PORT, receipts: listed(rs) }) : null;
  const w = wallet();
  s.balances.set(w.address, 1000000);
  const env = { SOLANA_PRIVATE_KEY: w.secret };
  const run = async (args = {}, more = {}) => {
    const out = { text: '', write(x) { this.text += x; } };
    const code = await anchor({ _: ['anchor'], ...args }, { loadConfig: () => loadConfig({ port: PORT }, {}), env, out, fetch: K.online(...[s, g].filter(Boolean)), wait: async () => {}, ...more });
    assert.ok(!out.text.includes(w.secret), 'the key never shows');
    assert.ok(!out.text.includes('\x1b'), 'no colour when it is not a terminal');
    return { code, text: out.text };
  };
  return { s, g, w, rs, run, root: rootOf(rs) };
}

test('anchor: a dry run shows the root, the memo and the fee, and sends nothing', async () => {
  const { s, g, rs, run, root } = setup();
  const r = await run();
  assert.equal(r.code, 0);
  const lines = r.text.split('\n');
  for (const want of [
    '  OBERIG · anchor  dry run: nothing is signed, sent or paid',
    `  receipts   3 from the running gateway (127.0.0.1:${PORT})`,
    `  root       ${root}`,
    `  memo       oberig:1:3:${root}`,
    '  network    Solana mainnet',
    '  payer      a funded account stands in for yours in the dry run',
    '  fee        5,000 lamports (0.000005 SOL)',
    '  Nothing was sent. Add --send to sign it with SOLANA_PRIVATE_KEY and put the root on chain.',
  ]) assert.ok(lines.includes(want), `missing line: ${want}\n${r.text}`);
  assert.match(r.text, /✓ Solana mainnet accepts it · slot 483,842,287/);
  assert.deepEqual([s.sent.length, g.told.length], [0, 0]);
  const j = JSON.parse((await run({ json: true })).text);
  assert.deepEqual(j, { ok: true, dryRun: true, network: 'mainnet', receipts: 3, root, memo: `oberig:1:3:${root}`, payer: null, fee: 5000, units: j.units, accepted: true, reason: null, sent: null });
  assert.equal(rs.length, 3);
});

test('anchor: receipts from a file, and the refusals', async (t) => {
  const dir = tmp(t);
  const rs = receipts(4);
  const file = (name, x) => { const f = path.join(dir, name); fs.writeFileSync(f, typeof x === 'string' ? x : JSON.stringify(x)); return f; };
  const { run } = setup({ gateway: false });
  const good = await run({ receipts: file('r.json', rs), out: path.join(dir, 'a.json') });
  assert.equal(good.code, 0);
  assert.ok(good.text.includes(rootOf(rs)));
  const saved = JSON.parse(fs.readFileSync(path.join(dir, 'a.json'), 'utf8'));
  assert.deepEqual([saved.oberig, saved.root, saved.leaves, saved.tx, saved.payer], ['anchor', rootOf(rs), rs.map((r) => r.hash), null, null]);
  assert.equal((await run({ receipts: path.join(dir, 'a.json') })).code, 0, 'an anchor file can be anchored again');

  await assert.rejects(run(), /no Oberig gateway answered on 127\.0\.0\.1:8790, and no --receipts file was given/);
  await assert.rejects(run({ receipts: file('bent.json', [{ ...rs[0], verdict: 'refused' }, rs[1]]) }), /1 receipt in .*bent\.json cannot be used.*Nothing was anchored/);
  await assert.rejects(run({ receipts: file('empty.json', []) }), /no receipts to anchor yet/);
  await assert.rejects(run({ receipts: file('proof.json', { oberig: 'proof' }) }), /can be checked \(--check\), not anchored/);
  await assert.rejects(run({ receipts: path.join(dir, 'r.json'), network: 'testnet' }), /--network must be mainnet or devnet/);
  await assert.rejects(run({ receipts: path.join(dir, 'r.json'), send: true }, { env: {} }), /--send needs SOLANA_PRIVATE_KEY.*never reads a key from a file/);
  await assert.rejects(run({ receipts: path.join(dir, 'r.json'), send: true }, { env: { SOLANA_PRIVATE_KEY: 'nonsense' } }), /SOLANA_PRIVATE_KEY must be a 64-byte secret key/);
});

test('anchor --send: one memo on chain, the gateway is told, and the file proves any receipt later', async (t) => {
  const dir = tmp(t);
  const out = path.join(dir, 'anchor.json');
  const { s, g, w, rs, run, root } = setup({ network: 'devnet' });
  const r = await run({ send: true, network: 'devnet', out });
  assert.equal(r.code, 0);
  assert.equal(s.sent.length, 1);
  const tx = W.parse(s.sent[0]);
  const id = W.b58encode(tx.signatures[0]);
  assert.equal(W.unutf8(tx.instructions[0].data), `oberig:1:3:${root}`);
  assert.match(r.text, new RegExp(`payer {6}${w.address}`));
  assert.match(r.text, /✓ anchored · slot 483,842,289 · 3 receipts/);
  assert.ok(r.text.includes(`tx         ${id}`) && r.text.includes(`https://explorer.solana.com/tx/${id}?cluster=devnet`));
  assert.match(r.text, /✓ the memo reads back from the chain/);
  assert.match(r.text, /The dashboard now marks these receipts as anchored/);
  assert.doesNotMatch(r.text, /dry run/);
  assert.deepEqual(g.told, [{ network: 'devnet', payer: w.address, root, leaves: rs.map((x) => x.hash), tx: id, slot: s.slot + 2 }]);

  // The same receipts are not paid for twice, neither from the gateway nor from the file.
  await assert.rejects(run({ send: true, network: 'devnet' }), new RegExp(`already anchored on Solana devnet, in ${id}\\. Nothing was sent`));
  await assert.rejects(run({ send: true, network: 'devnet', receipts: out }), /already anchored/);
  assert.equal(s.sent.length, 1);
  assert.match((await run({ network: 'devnet' })).text, /These receipts are already anchored: node bin\/oberig\.js anchor --check/);
  for (const from of [{}, { receipts: out }]) { // a dry run afterwards does not lose the transaction in the file
    await run({ ...from, network: 'devnet', out });
    const kept = JSON.parse(fs.readFileSync(out, 'utf8'));
    assert.deepEqual([kept.tx, kept.payer, kept.slot, kept.explorer], [id, w.address, s.slot + 2, `https://explorer.solana.com/tx/${id}?cluster=devnet`]);
  }

  // While the gateway runs, a receipt hash is enough.
  const [, second] = rs;
  const c = await run({ check: second.hash });
  assert.equal(c.code, 0);
  assert.match(c.text, /✓ leaf 2 of 3: its proof \(2 hashes\) leads to the root/);
  assert.match(c.text, /network {4}Solana devnet/);
  assert.ok(c.text.includes(`payer      ${w.address}`));
  assert.match(c.text, /time {7}2026-12-20 15:00:00 UTC · slot 483,842,289/);
  assert.match(c.text, /✓ anchored: this root is in the memo, with 3 receipts\. The payer signed it/);
  assert.equal((await run({ check: root })).code, 0, 'or the root');

  // Afterwards the file is enough, and a proof for one receipt is enough for a stranger.
  g.handle = () => null;
  const proof = path.join(dir, 'proof.json');
  const f = await run({ check: second.hash.toUpperCase(), receipts: out, out: proof });
  assert.equal(f.code, 0);
  assert.match(f.text, /leaves from anchor\.json/);
  const pr = JSON.parse(fs.readFileSync(proof, 'utf8'));
  assert.deepEqual([pr.oberig, pr.receipt, pr.root, pr.tx, pr.network, pr.payer], ['proof', second.hash, root, id, 'devnet', w.address]);
  const p = await run({ check: second.hash, proof });
  assert.equal(p.code, 0);
  assert.match(p.text, /proof from proof\.json/);
  const j = JSON.parse((await run({ check: second.hash, proof, json: true })).text);
  assert.deepEqual([j.ok, j.receipts, j.payer, j.slot, j.time, j.tx], [true, 3, w.address, s.slot + 2, '2026-12-20T15:00:00.000Z', id]);
  assert.equal((await run({ check: root, tx: id, network: 'devnet' })).code, 0, 'a root with a transaction needs no file');
});

test('anchor --send again: not for the same receipts on the same network, but for new ones and for another network', async () => {
  const { s, g, w, rs, run } = setup();
  assert.equal((await run({ send: true })).code, 0);
  await assert.rejects(run({ send: true }), /already anchored on Solana mainnet/);
  const dev = K.mockSolana({ network: 'devnet' });
  dev.balances.set(w.address, 1000000);
  assert.equal((await run({ send: true, network: 'devnet' }, { fetch: K.online(dev, g) })).code, 0, 'devnet knows nothing of it');
  g.receipts = listed([...rs, ...receipts(1)]);
  assert.equal((await run({ send: true })).code, 0, 'one more receipt, another root');
  assert.deepEqual([s.sent.length, dev.sent.length, g.told.length], [2, 1, 3]);
});

test('anchor --check: what does not fit is refused, with the reason', async (t) => {
  const dir = tmp(t);
  const out = path.join(dir, 'anchor.json');
  const { s, g, rs, run, root } = setup();
  await run({ send: true, out });
  const id = W.b58encode(W.parse(s.sent[0]).signatures[0]);
  const other = rs[0].hash;
  g.handle = () => null;

  const loose = await run({ check: other, tx: id });
  assert.equal(loose.code, 1);
  assert.match(loose.text, new RegExp(`✗ not anchored there: its memo holds another root: ${root}`));
  assert.match(loose.text, /If this is the hash of a receipt, add --proof or --receipts/);
  assert.equal((await run({ check: root, tx: W.b58encode(K.random(64)) })).code, 1, 'no such transaction');

  // A file that claims more receipts than the memo speaks of.
  const a = JSON.parse(fs.readFileSync(out, 'utf8'));
  const save = (name, x) => { const f = path.join(dir, name); fs.writeFileSync(f, JSON.stringify(x)); return f; };
  await assert.rejects(run({ check: other, receipts: save('bent.json', { ...a, leaves: a.leaves.slice(1) }) }), /damaged: its leaves do not give its root/);
  await assert.rejects(run({ check: 'cd'.repeat(32), receipts: out }), /neither the root nor a receipt/);
  await run({ check: other, receipts: out, out: path.join(dir, 'p.json') });
  const pr = JSON.parse(fs.readFileSync(path.join(dir, 'p.json'), 'utf8'));
  await assert.rejects(run({ check: other, proof: save('q.json', { ...pr, path: ['ab'.repeat(32), ...pr.path.slice(1)] }) }), /does not lead to its root\. It proves nothing/);
  await assert.rejects(run({ check: rs[1].hash, proof: path.join(dir, 'p.json') }), /proof for another receipt/);
  await assert.rejects(run({ check: other, proof: save('r.json', { ...pr, receipt: 'x' }) }), /not a valid proof file/);
  const four = await run({ check: other, proof: save('s.json', { ...pr, size: 4 }) });
  assert.equal(four.code, 1);
  assert.match(four.text, /its memo speaks of 3 receipts, the proof of 4/);

  await assert.rejects(run({ check: root }), /which transaction holds the anchor\? Pass --tx/);
  await assert.rejects(run({ check: root, tx: 'https://example.com' }), /must be a Solana transaction signature/);
  await assert.rejects(run({ check: 'xyz' }), /usage: oberig anchor --check/);
  await assert.rejects(run({ check: true }), /usage: oberig anchor --check/);
});

test('anchor --check: a receipt of the session that is not on chain yet', async () => {
  const { rs, run } = setup();
  await assert.rejects(run({ check: rs[0].hash }), /has not been anchored yet\. Run oberig anchor --send/);
});

test('anchor --send: what goes wrong is said, and nobody is told of an anchor that is none', async (t) => {
  const { s, g, w, run } = setup();
  s.balances.delete(w.address);
  const poor = await run({ send: true });
  assert.equal(poor.code, 1);
  assert.match(poor.text, /✗ Solana mainnet refuses it: the account that pays has no SOL on this network/);
  assert.match(poor.text, /Nothing was sent\./);
  assert.equal(s.sent.length, 0);
  s.balances.set(w.address, 1000000);
  s.status = () => null;
  const lost = await run({ send: true });
  assert.equal(lost.code, 1);
  assert.match(lost.text, /✗ it did not land before its blockhash expired, so nothing was paid/);
  assert.match(lost.text, /tx {9}[1-9A-HJ-NP-Za-km-z]{80,90}/);
  const out = path.join(tmp(t), 'a.json');
  const j = JSON.parse((await run({ send: true, json: true, out })).text);
  assert.deepEqual([j.ok, j.dryRun, j.accepted, j.sent.ok, j.sent.landed], [false, false, true, false, false]);
  assert.equal(fs.existsSync(out), false, 'no file for an anchor that is none');
  assert.equal(g.told.length, 0);
});

test('anchor --send: the first node takes it and its answer gets lost: paid once, also when the command is run again', async () => {
  const { s, g, run } = setup();
  s.answer.sendTransaction = ([b64], n) => {
    if (n > 1) return { error: { code: -32002, message: 'Transaction simulation failed: Blockhash not found', data: { err: 'BlockhashNotFound' } } };
    s.sent.push(W.unb64(b64));
    return { http: 504 };
  };
  const first = await run({ send: true });
  assert.equal(first.code, 0);
  const id = /^ {2}sending ([1-9A-HJ-NP-Za-km-z]{80,90})$/m.exec(first.text)[1];
  assert.ok(first.text.indexOf('sending') < first.text.indexOf('✓ anchored'), 'the id stands there before the wait');
  assert.match(first.text, new RegExp(`tx {9}${id}`));
  assert.equal(g.told.length, 1);
  await assert.rejects(run({ send: true }), /already anchored on Solana mainnet, in /);
  assert.equal(s.sent.length, 1);
});

test('with the real gateway: its list is anchored, it checks what it is told, and marks the receipts', async () => {
  const gw = createGateway(loadConfig({ port: 0, quiet: true }, {}));
  const { port } = await gw.listen();
  try {
    const rs = receipts(3);
    for (const r of rs) gw.book.add(r);
    const s = K.mockSolana();
    const w = wallet();
    s.balances.set(w.address, 1000000);
    const out = { text: '', write(x) { this.text += x; } };
    const mixed = (url, init) => (new URL(url).hostname === '127.0.0.1' ? fetch(url, init) : s.fetch(url, init));
    const deps = { loadConfig: () => loadConfig({ port }, {}), env: { SOLANA_PRIVATE_KEY: w.secret }, out, fetch: mixed, wait: async () => {} };
    assert.equal(await anchor({ _: ['anchor'], send: true }, deps), 0, out.text);
    assert.match(out.text, /The dashboard now marks these receipts as anchored/);
    assert.equal(gw.anchors.length, 1);
    const [a] = gw.anchors;
    assert.deepEqual([a.root, a.payer, a.network, a.count, a.slot], [rootOf(rs), w.address, 'mainnet', 3, s.slot + 2]);
    assert.deepEqual(a.hashes, rs.map((r) => r.hash), 'oldest first');
    out.text = '';
    assert.equal(await anchor({ _: ['anchor'], check: rs[2].hash }, deps), 0, out.text);
    assert.match(out.text, /leaf 3 of 3/);
  } finally { await gw.close(); }
});

test('the real program: a dry run and a check over HTTP', async (t) => {
  const s = K.mockSolana({ host: 'node' });
  const node = http.createServer(async (req, res) => {
    let body = '';
    for await (const c of req) body += c;
    const r = s.handle(new URL('http://node/'), { body });
    res.writeHead(r.status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(await r.json()));
  });
  await new Promise((r) => node.listen(0, '127.0.0.1', r));
  t.after(() => node.close());
  const run = (...args) => new Promise((resolve) => {
    const child = spawn(process.execPath, [path.join(__dirname, '..', 'bin', 'oberig.js'), 'anchor', ...args], { env: { ...process.env, NO_COLOR: '1', OBERIG_PORT: '1', SOLANA_PRIVATE_KEY: '', SOLANA_RPC_URL: `http://127.0.0.1:${node.address().port}` } });
    const got = { stdout: '', stderr: '' };
    for (const k of ['stdout', 'stderr']) child[k].on('data', (d) => { got[k] += d; });
    child.on('close', (status) => resolve({ status, ...got }));
  });
  const rs = receipts(2);
  const file = path.join(tmp(t), 'r.json');
  fs.writeFileSync(file, JSON.stringify(rs));
  const dry = await run('--receipts', file);
  assert.equal(dry.status, 0, dry.stderr);
  assert.ok(dry.stdout.includes(`memo       oberig:1:2:${rootOf(rs)}`));
  assert.deepEqual([s.calls[0], s.sent.length], ['getGenesisHash', 0], 'it asks an address of your own where it is');

  const k = K.ed();
  const b = W.build({ version: 'legacy', payer: k.address, blockhash: s.blockhash, instructions: [W.memo(W.utf8(`oberig:1:2:${rootOf(rs)}`))] });
  b.bytes.set(k.sign(b.bytes.slice(...b.message)), b.signatureAt);
  const id = s.put(b.bytes);
  const c = await run('--check', rs[1].hash, '--receipts', file, '--tx', id);
  assert.equal(c.status, 0, c.stderr);
  assert.match(c.stdout, /leaf 2 of 2/);
  assert.ok(c.stdout.includes(`payer      ${k.address}`));
});
