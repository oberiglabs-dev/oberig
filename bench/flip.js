#!/usr/bin/env node
'use strict';
// Can one bit of a proof be changed without anybody noticing?
//
// Takes the recorded proof (test/fixtures/proof-tx.json), changes every bit of its signed
// parts, one at a time, and puts each copy to two checks:
//
//   signatures   the five signatures, with node:crypto. This is all that Solana checks.
//   links        readProof: is each key the one that the step before it vouched for?
//
// A change passes when all five signatures still verify. None may.
//
//   node bench/flip.js                    every bit, on this computer, no network (12 seconds here)
//   node bench/flip.js --live [--seed N]  the same, and 60 of those bits against Solana mainnet
//                                         (simulateTransaction: nothing is signed, sent or paid)

const W = require('../src/solana/wire.js');
const P = require('../src/solana/prove.js');
const { cluster, connect, explain } = require('../src/solana/rpc.js');
const recorded = require('../test/fixtures/proof-tx.json');

const FRAME = ['frame', 'table', 'memo', 'unused']; // not signed by anybody in the chain
const GROUPS = [['signatures', ['sig']], ['keys that check them', ['key']], ['certificates', ['ca', 'pck', 'link']], ['quoting enclave report', ['qe']], ['TDX quote', ['quote', 'signer', 'nonce']], ['answer text', ['answer']]];
const LIVE = 60;
const num = (n) => n.toLocaleString('en-US');

/** Which checks one copy survives. Bytes that cannot be read survive nothing. */
function judge(bytes) {
  let tx;
  let rows;
  try {
    tx = W.parse(bytes);
    rows = tx.instructions.flatMap((ix, i) => (['Ed25519', 'Secp256r1'].includes(W.PROGRAM_NAMES[ix.program]) ? W.signatures(tx, i) : []));
  } catch { return { signatures: false, links: false, fresh: false }; }
  const signatures = rows.length === 5 && rows.every(P.verifyStep);
  let proof = null;
  try { proof = W.readProof(tx); } catch { /* no proof in it */ }
  return { signatures, links: !!proof && proof.ok, fresh: !!proof && proof.fresh };
}

/** mulberry32: the same seed picks the same bits. */
function random(seed) {
  let a = seed >>> 0;
  return (n) => {
    a = a + 0x6d2b79f5 >>> 0;
    let t = Math.imul(a ^ a >>> 15, 1 | a);
    t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
    return ((t ^ t >>> 14) >>> 0) % n;
  };
}

async function main() {
  const argv = process.argv.slice(2);
  const bytes = W.unb64(recorded.transaction);
  const map = W.describe(bytes);
  const start = judge(bytes);
  if (!start.signatures || !start.links) throw new Error('the recorded proof does not hold before any change');
  process.stdout.write(`The recorded proof holds: ${num(bytes.length)} bytes, five signatures.\n\n`);

  const began = Date.now();
  const groupOf = (s) => (s.id === 'link' && s.label.startsWith('quoting enclave') ? 'qe' : s.id);
  const stats = new Map(GROUPS.map(([name]) => [name, { bits: 0, passed: 0, links: 0 }]));
  const signed = [];
  for (const s of map) {
    if (FRAME.includes(s.id)) continue;
    const st = stats.get(GROUPS.find(([, ids]) => ids.includes(groupOf(s)))[0]);
    for (let at = s.start; at < s.end; at++) for (let bit = 0; bit < 8; bit++) {
      const j = judge(P.flip(bytes, at, bit));
      signed.push({ at, bit, label: s.label });
      st.bits++;
      if (j.signatures) st.passed++;
      if (!j.links) st.links++;
    }
  }
  const total = [...stats.values()].reduce((t, s) => ({ bits: t.bits + s.bits, passed: t.passed + s.passed, links: t.links + s.links }), { bits: 0, passed: 0, links: 0 });
  const line = (name, s) => process.stdout.write(`  ${name.padEnd(26)}${num(s.bits).padStart(8)}${num(s.passed).padStart(10)}${num(s.links).padStart(24)}\n`);
  process.stdout.write(`  ${'changed, one bit each'.padEnd(26)}${'bits'.padStart(8)}${'passed'.padStart(10)}${'links noticed it too'.padStart(24)}\n`);
  for (const [name, s] of stats) line(name, s);
  line('all signed parts', total);
  process.stdout.write(`\n  ${num(total.bits)} bits tried, ${num(total.passed)} passed, ${((Date.now() - began) / 1000).toFixed(1)} s\n`);

  // The rest is the transaction around the proof: who pays, limits, offsets. Changing it may be harmless.
  const kept = new Map();
  let rest = 0;
  for (const s of map) if (FRAME.includes(s.id)) for (let at = s.start; at < s.end; at++) for (let bit = 0; bit < 8; bit++) {
    rest++;
    const j = judge(P.flip(bytes, at, bit));
    if (!j.signatures || !j.links) continue;
    const what = s.id === 'table' && at === s.start + 1 ? `${s.label.split(':')[0]}: the padding byte after the count, which nobody reads` : s.label;
    const name = j.fresh ? what : `${what} (the quote is then no longer fresh)`;
    kept.set(name, (kept.get(name) || 0) + 1);
  }
  process.stdout.write(`\n  The other ${num(rest)} bits are the transaction around the proof. These can change and the proof still holds:\n`);
  for (const [name, n] of kept) process.stdout.write(`    ${num(n).padStart(5)}  ${name}\n`);

  let live = 0;
  if (argv.includes('--live')) live = await ask(bytes, signed, Number(argv[argv.indexOf('--seed') + 1]) || 1);
  process.exitCode = total.passed || live ? 1 : 0;
}

/** Puts LIVE of the changed copies to Solana. Returns how many were not refused for their signatures. */
async function ask(bytes, signed, seed) {
  const net = cluster('mainnet');
  const rpc = connect(net);
  const programs = W.parse(bytes).instructions.map((i) => i.program);
  // The recorded blockhash is long gone: `renew` has the node put in a new one. No signature in the proof covers it.
  const real = await rpc.simulate(bytes, { renew: true });
  process.stdout.write(`\n  ${net.name}, solana-core ${real.node}: the recorded proof is ${explain(real.err, programs)}\n`);
  if (real.err) return 1;
  const pick = random(seed);
  const verdicts = new Map();
  let missed = 0;
  for (let i = 0; i < LIVE; i++) {
    // One from each of 60 equal stretches, so that every part of the proof is sampled.
    const from = Math.floor(signed.length * i / LIVE);
    const { at, bit, label } = signed[from + pick(Math.floor(signed.length / LIVE))];
    const r = await rpc.simulate(P.flip(bytes, at, bit), { renew: true });
    const code = r.err && r.err.InstructionError && r.err.InstructionError[1] && r.err.InstructionError[1].Custom;
    const words = explain(r.err, programs);
    verdicts.set(words, (verdicts.get(words) || 0) + 1);
    if (code !== 2 && code !== 0) { missed++; process.stdout.write(`  not refused for its signature: byte ${at}, bit ${bit} (${label}): ${words}\n`); }
    await new Promise((r) => setTimeout(r, 300)); // public endpoints are shared: about two calls a second
  }
  process.stdout.write(`  ${LIVE} changed copies (seed ${seed}), ${LIVE - missed} refused, ${missed} passed\n`);
  for (const [words, n] of verdicts) process.stdout.write(`    ${String(n).padStart(5)}  ${words}\n`);
  return missed;
}

main().catch((err) => { process.stderr.write(`flip: ${err.message}\n`); process.exitCode = 1; });
