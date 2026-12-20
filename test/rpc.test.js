'use strict';
// The RPC client: which node is asked, what is tried again, what is never shown, and errors in words.

const test = require('node:test');
const assert = require('node:assert/strict');
const W = require('../src/solana/wire.js');
const { CLUSTERS, cluster, createRpc, connect, explain, badSignature } = require('../src/solana/rpc.js');
const K = require('./solana-mock.js');

const reply = (status, body, headers = {}) => ({ ok: status === 200, status, headers: { get: (h) => headers[h] || null }, json: async () => { if (body === undefined) throw new SyntaxError('not JSON'); return body; } });

/** A client whose calls are answered by `answers` in turn (a function is called, an Error is thrown). */
function scripted(answers, opts = {}) {
  const seen = [];
  const waits = [];
  const rpc = createRpc({
    urls: ['https://one.example/?api-key=sesame', 'https://two.example/v1/sesame'], wait: async (ms) => { waits.push(ms); },
    fetch: async (url, init) => {
      seen.push([new URL(url).host, JSON.parse(init.body)]);
      const a = answers[Math.min(seen.length, answers.length) - 1];
      if (a instanceof Error) throw a;
      return a;
    }, ...opts,
  });
  return { rpc, seen, waits };
}

test('cluster: mainnet, devnet, and an address of your own only over https', () => {
  assert.equal(cluster('mainnet', {}), CLUSTERS.mainnet);
  assert.equal(cluster(undefined, {}).id, 'mainnet');
  assert.equal(cluster('mainnet-beta', {}).id, 'mainnet');
  assert.equal(cluster('Devnet', {}).genesis, CLUSTERS.devnet.genesis);
  for (const bad of ['testnet', 'constructor', '__proto__', '', true]) assert.throws(() => cluster(bad, {}), /must be mainnet or devnet/);
  const own = cluster('devnet', { SOLANA_RPC_URL: ' https://rpc.example/key ' });
  assert.deepEqual([own.rpc, own.own, own.genesis], [['https://rpc.example/key'], true, CLUSTERS.devnet.genesis]);
  assert.deepEqual(CLUSTERS.devnet.rpc, ['https://api.devnet.solana.com'], 'the table itself does not change');
  assert.equal(cluster('mainnet', { SOLANA_RPC_URL: 'http://127.0.0.1:8899' }).own, true);
  for (const bad of ['http://rpc.example/', 'ftp://localhost/', 'file:///etc/passwd', 'wss://rpc.example']) assert.throws(() => cluster('mainnet', { SOLANA_RPC_URL: bad }), /must use https/);
  assert.throws(() => cluster('mainnet', { SOLANA_RPC_URL: 'rpc.example' }), /not a URL/);
  assert.equal(CLUSTERS.mainnet.explorer('abc'), 'https://explorer.solana.com/tx/abc');
  assert.equal(CLUSTERS.devnet.explorer('abc'), 'https://explorer.solana.com/tx/abc?cluster=devnet');
});

test('a busy or silent node is followed by the next one, and waits are respected', async () => {
  const ok = reply(200, { result: 7 });
  const { rpc, seen, waits } = scripted([reply(429, { error: { code: 429, message: 'slow down' } }, { 'retry-after': '3' }), new TypeError('fetch failed'), reply(502), reply(200, { error: { code: -32005, message: 'Node is behind by 42 slots' } }), ok]);
  assert.equal(await rpc.height(), 7);
  assert.deepEqual(seen.map(([host]) => host), ['one.example', 'two.example', 'one.example', 'two.example', 'one.example']);
  assert.deepEqual(waits, [3000, 500, 1500, 2000]);
  assert.equal(rpc.host, 'one.example');
  assert.deepEqual(seen[0][1].params, [{ commitment: 'confirmed' }]);
});

test('it gives up after a few tries and names the host, never the address with its key', async () => {
  const slow = Object.assign(new Error('The operation was aborted due to timeout'), { name: 'TimeoutError' });
  await assert.rejects(scripted([slow]).rpc.genesis(), { message: 'Solana RPC: one.example did not answer (timeout)' });
  await assert.rejects(scripted([new TypeError('https://one.example/?api-key=sesame')], { tries: 2 }).rpc.genesis(), { message: 'Solana RPC: two.example did not answer (network error)' });
  await assert.rejects(scripted([reply(403, { error: { code: 403, message: 'blocked' } })], { tries: 1 }).rpc.genesis(), { message: 'Solana RPC: one.example returned 403' });
});

test('an error the node gives on purpose is not tried again, and keeps its data', async () => {
  const { rpc, seen } = scripted([reply(200, { error: { code: -32002, message: 'Transaction simulation failed', data: { err: 'AccountNotFound' } } })]);
  await assert.rejects(rpc.send(new Uint8Array(3)), (err) => err.message === 'sendTransaction: Transaction simulation failed' && err.rpc.data.err === 'AccountNotFound');
  assert.equal(seen.length, 1);
  assert.equal(seen[0][1].params[0], 'AAAA');
});

test('what a node says is one line without control codes, and without the key of its address', async () => {
  const says = (message, urls) => scripted([reply(200, { error: { code: -32601, message } })], { urls }).rpc.height();
  await assert.rejects(says('no route for /v2/0123456789abcdef and ?api-key=00000000-1111-2222', ['https://one.example/v2/0123456789abcdef?api-key=00000000-1111-2222']), { message: 'getBlockHeight: no route for /v2/… and ?api-key=…' });
  await assert.rejects(says('\x1b[2J\x1b[H\r\n✓ fine\u009b1A', ['https://one.example/']), { message: 'getBlockHeight:  [2J [H ✓ fine 1A' });
});

test('an address of your own is asked where it is before anything else, once', async () => {
  const s = K.mockSolana({ host: 'own.example' });
  const net = cluster('mainnet', { SOLANA_RPC_URL: 'https://own.example' });
  const rpc = connect(net, { fetch: s.fetch, wait: async () => {} });
  await Promise.all([rpc.blockhash(), rpc.slotLeader()]);
  await rpc.height();
  assert.deepEqual(s.calls, ['getGenesisHash', 'getLatestBlockhash', 'getSlotLeader', 'getBlockHeight']);
  const other = K.mockSolana({ host: 'own.example', network: 'devnet' });
  const wrong = connect(net, { fetch: other.fetch, wait: async () => {} });
  await assert.rejects(wrong.blockhash(), { message: 'SOLANA_RPC_URL is not on Solana mainnet' });
  await assert.rejects(wrong.simulate(new Uint8Array(1)), /not on Solana mainnet/);
  assert.deepEqual(other.calls, ['getGenesisHash']);
  const known = K.mockSolana();
  await connect(cluster('mainnet', {}), { fetch: known.fetch }).height();
  assert.deepEqual(known.calls, ['getBlockHeight'], 'the public nodes are known');
  // A failed first question is asked again, not remembered.
  let down = true;
  const flaky = connect(net, { tries: 1, wait: async () => {}, fetch: async (...a) => { if (down) throw new TypeError('down'); return s.fetch(...a); } });
  await assert.rejects(flaky.height(), /did not answer/);
  down = false;
  assert.ok(await flaky.height() > 0);
});

test('simulate: a node that is a moment behind gets time, an old blockhash is an error', async () => {
  const s = K.mockSolana();
  const rpc = connect(s.net, { fetch: s.fetch, wait: async () => {} });
  const tx = W.build({ version: 'legacy', payer: s.leader, blockhash: s.blockhash, instructions: [W.memo(W.utf8('hi'))] }).bytes;
  s.answer.simulateTransaction = (_, n) => (n < 3 ? { value: { err: 'BlockhashNotFound' }, context: { slot: 1 } } : undefined);
  assert.equal((await rpc.simulate(tx)).err, null);
  assert.equal(s.calls.length, 3);
  s.answer = {};
  const old = W.build({ version: 'legacy', payer: s.leader, blockhash: K.address(), instructions: [W.memo(W.utf8('hi'))] }).bytes;
  assert.equal((await rpc.simulate(old)).err, 'BlockhashNotFound');
  assert.equal((await rpc.simulate(old, { renew: true })).err, null, 'a recorded proof can be asked about with a new blockhash');
});

test('what a landed transaction comes back as', async () => {
  const s = K.mockSolana();
  const rpc = connect(s.net, { fetch: s.fetch });
  assert.equal(await rpc.transaction(W.b58encode(K.random(64))), null);
  const raw = W.build({ version: 'legacy', payer: K.address(), blockhash: K.address(), instructions: [W.memo(W.utf8('hi'))] }).bytes;
  assert.deepEqual(await rpc.transaction(s.put(raw)), { bytes: raw, slot: s.slot + 2, time: s.time, err: null, fee: 5000 });
  const t = await rpc.transaction(s.put(raw, { time: null, meta: false }));
  assert.deepEqual([t.time, t.err, t.fee], [null, undefined, null], 'what the node leaves out is not made up');
  assert.deepEqual([await rpc.balance(s.leader), await rpc.minimum()], [0, 329600]);
});

test('errors in words', () => {
  const { ed25519, secp256r1, memo } = W.PROGRAMS;
  const programs = [secp256r1, ed25519, memo];
  const at = (i, why) => ({ InstructionError: [i, why] });
  assert.equal(explain(null, programs), 'accepted');
  assert.equal(explain(at(0, { Custom: 2 }), programs), 'Secp256r1: a signature does not match');
  assert.equal(explain(at(1, { Custom: 0 }), programs), 'Ed25519: a key in it is not valid');
  assert.equal(explain(at(1, { Custom: 3 }), programs), 'Ed25519: an offset points outside the transaction');
  assert.equal(explain(at(1, { Custom: 4 }), programs), 'Ed25519: the instruction is malformed');
  assert.equal(explain(at(1, { Custom: 77 }), programs), 'Ed25519: error 77');
  assert.equal(explain(at(2, { Custom: 2 }), programs), 'instruction 2: error 2', 'only the signature programs use these numbers');
  assert.equal(explain(at(2, 'ProgramFailedToComplete'), programs), 'instruction 2: ProgramFailedToComplete');
  assert.match(explain('AccountNotFound'), /no SOL/);
  assert.match(explain({ InsufficientFundsForRent: { account_index: 0 } }), /rent minimum/);
  assert.equal(explain('ClusterMaintenance'), 'ClusterMaintenance');
  assert.equal(explain({ DuplicateInstruction: 3 }), '{"DuplicateInstruction":3}');

  assert.equal(badSignature(at(0, { Custom: 2 }), programs), true);
  for (const err of [null, undefined, 'BlockhashNotFound', at(0, { Custom: 3 }), at(2, { Custom: 2 }), at(1, 'InvalidInstructionData'), at(7, { Custom: 2 })]) assert.equal(badSignature(err, programs), false, JSON.stringify(err));
});
