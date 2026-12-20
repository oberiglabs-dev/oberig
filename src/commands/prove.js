'use strict';
// oberig prove: ask Solana to check one answer. A dry run unless --send is given.
// oberig check: read a proof back, from the chain or from a file, and check all of it here.

const fs = require('node:fs');
const ui = require('../ui.js');
const { COMMAND } = require('../config.js');
const V = require('../verify.js');
const W = require('../solana/wire.js');
const P = require('../solana/prove.js');
const Cloth = require('../solana/cloth.js');
const { cluster, connect } = require('../solana/rpc.js');
const { keypairFromSecret } = require('../solana/keys.js');
const { readTextFile } = require('../solana/anchor.js');

const num = (n) => Number(n).toLocaleString('en-US');
const sol = (lamports) => (lamports / 1e9).toFixed(9).replace(/\.?0+$/, '');
const short = (s, n = 4) => `${s.slice(0, n)}…${s.slice(-n)}`;
const utc = (ms) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
const row = (key, val) => `  ${key.padEnd(11)}${val}`;
const day = (time) => new Date(time).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

/** The recorded sample: one real question, one real answer, the enclave's signature over both, and the quote it made for a blockhash of that day. */
function sampleAnswer() {
  const s = require('../solana/sample.json');
  const signed = W.readText(s.text);
  const hash = (text) => W.hex(W.sha256(W.utf8(text)));
  if (hash(s.request) !== signed.requestHash || hash(s.response) !== signed.responseHash) throw new Error('the recorded sample is damaged');
  return {
    text: s.text, signature: s.signature, signer: s.signer, algo: s.algo, model: s.model, recorded: s.proof,
    question: JSON.parse(s.request).messages[0].content, reply: JSON.parse(s.response).choices[0].message.content,
    source: `the recorded sample: answer and quote of an Intel TDX enclave, recorded on ${day(s.time)}`,
  };
}

/** The answer to prove: a receipt of the running gateway, or the recorded sample. */
async function pickAnswer(args, { cfg, fetch = globalThis.fetch }) {
  if (args.sample) {
    const sample = sampleAnswer();
    if (args.send) throw new Error(`the recorded sample is for dry runs only: its quote was made for a Solana blockhash of ${day(sample.recorded.time)}, which has expired. Ask your agent something first, then prove that answer`);
    return sample;
  }
  const want = String(args._[1] || '').toLowerCase();
  let list = null;
  try {
    const res = await fetch(`http://127.0.0.1:${cfg.port}/_oberig/receipts`, { signal: AbortSignal.timeout(2500) });
    const body = res.ok ? await res.json() : null;
    if (body && Array.isArray(body.receipts)) list = body.receipts;
  } catch { /* no gateway running */ }
  const named = (r) => r.hash.startsWith(want); // a seal is how the hash of its receipt begins
  const signed = (list || []).filter((r) => r.proof);
  const hits = want ? signed.filter(named) : signed.slice(-1);
  if (hits.length > 1) throw new Error(`${hits.length} answers have a seal that begins with ${want}. Use more of the receipt hash`);
  if (hits.length) {
    const [r] = hits;
    return { ...r.proof, model: r.model, source: `seal ${r.id} · ${utc(r.time)}, from the running gateway` };
  }
  if (want && !list) throw new Error('a seal was given, but no Oberig gateway is running');
  if (want) throw new Error(list.some(named) ? `the answer with seal ${want} has no verified Ed25519 signature, so there is nothing to prove` : `no answer with seal ${want} in the running gateway`);
  // Without an answer of your own a dry run shows the sample. That one cannot be sent.
  if (args.send) throw new Error(`${list ? 'the running gateway has no signed answer yet. Ask' : 'no Oberig gateway is running. Start it and ask'} your agent something first, then prove that answer`);
  return sampleAnswer();
}

/** The result as plain JSON, for --json and for the dashboard. */
function report({ p, run, net, sent = null }) {
  return {
    ok: sent ? sent.ok : run.ok, dryRun: !sent, kind: p.proof.kind, network: net.id, networkName: net.name, version: p.tx.version, bytes: p.tx.bytes.length, limit: W.LIMIT[p.tx.version],
    fee: run.real.fee, units: run.real.units, slot: run.real.slot, blockhash: p.blockhash, fresh: p.proof.fresh && !p.recorded, answer: p.proof.answer,
    steps: p.proof.steps.map((s) => ({ by: s.by, signed: s.what, curve: s.curve, bytes: s.msg.length })), links: p.proof.links, tcb: (p.attestation && p.attestation.tcb) || null,
    accepted: !run.real.err, solana: run.real.text, changedBit: { at: run.changed.at, refused: run.changed.refused, solana: run.changed.text },
    sent: sent ? { signature: sent.id, ok: sent.ok, landed: sent.landed, slot: sent.slot, explorer: sent.explorer, reason: sent.reason } : null,
    transaction: W.b64(p.tx.bytes),
  };
}

async function prove(args, { loadConfig, env = process.env, out = process.stdout, fetch = globalThis.fetch, wait } = {}) {
  if (args.network === 'edgenet') {
    const answer = await pickAnswer({ ...args, send: false }, { cfg: loadConfig(), fetch });
    return require('./edgenet.js').proveOnEdgenet(args, { answer, loadConfig, env, out, fetch, wait });
  }
  const color = ui.useColor(out, env);
  const k = ui.colors(color);
  const net = cluster(args.network, env);
  const rpc = connect(net, { fetch, wait });
  const answer = await pickAnswer(args, { cfg: loadConfig(), fetch });
  if (args.attach) { out.write(JSON.stringify(P.attach(answer), null, 2) + '\n'); return 0; }

  let keypair = null;
  if (args.send) {
    if (!env.SOLANA_PRIVATE_KEY) throw new Error('--send needs SOLANA_PRIVATE_KEY in the environment. Oberig never reads a key from a file and never stores one');
    keypair = keypairFromSecret(env.SOLANA_PRIVATE_KEY);
  }
  // The quote has to come from the service and for the model that gave the answer, with the key that signed it.
  const attest = (nonce) => V.attest(loadConfig({ signingAlgo: 'ed25519', model: answer.model || undefined, provider: answer.provider || undefined }), { nonce, fetch });
  const p = await ui.during(out, env, answer.recorded || args.light ? 'building the transaction…' : 'asking the enclave for a fresh quote…', P.prepare({ answer, rpc, light: !!args.light, payer: keypair ? keypair.address : null, attest }));
  const run = await ui.during(out, env, 'asking Solana…', P.dryRun(p, rpc));
  if (args.out) fs.writeFileSync(args.out, /\.svg$/i.test(args.out) ? Cloth.svg(p.tx.bytes, p.map) : W.b64(p.tx.bytes) + '\n');
  const sent = keypair && run.ok ? await ui.during(out, env, 'waiting for Solana to confirm it…', (keep) => P.send(p, { rpc, cluster: net, keypair, wait, onId: args.json ? undefined : (id) => keep(`  sending ${id}`) })) : null;
  const ok = keypair ? !!sent && sent.ok : run.ok;

  if (args.json) { out.write(JSON.stringify(report({ p, run, net, sent }), null, 2) + '\n'); return ok ? 0 : 1; }

  const { proof, tx } = p;
  const a = proof.answer;
  const yes = k.gold('✓');
  const no = k.red('✗');
  const L = ['', `  ${k.bold('OBERIG · prove')}`, ''];
  if (color && !args.light && args.cloth !== 'off') L.push(Cloth.ansi(tx.bytes, p.map), `  ${k.dim('the transaction itself, one stitch per byte')}`, '');
  if (answer.question) L.push(row('asked', answer.question), row('answered', answer.reply));
  L.push(row('answer', answer.source), row('model', a.model || `${answer.model} (not part of the signed text)`), row('hashes', `request ${short(a.requestHash, 8)} · answer ${short(a.responseHash, 8)}`));
  if (proof.kind === 'chain') L.push(row('nonce', `${short(p.blockhash, 8)} · a Solana blockhash${p.recorded ? ' of that day, inside the quote' : ", inside a quote the enclave's hardware made just now"}`));
  const tcb = p.attestation && p.attestation.tcb; // only with OBERIG_VERIFY=full
  if (tcb) L.push(row('platform', `Intel TCB ${ui.plain(tcb.model || tcb.gateway)}`));
  if (keypair) L.push(row('payer', p.payer));
  L.push(row('size', `${num(tx.bytes.length)} of ${num(W.LIMIT[tx.version])} bytes · one ${tx.version} transaction · no program deployed`), '');
  proof.steps.forEach((s, i) => L.push(`  ${i + 1}  ${s.by.padEnd(25)} ${k.dim('signed')}  ${s.what.padEnd(28)}${num(s.msg.length).padStart(5)} bytes  ${run.real.err ? k.dim('·') : yes}`));
  L.push('');
  if (run.real.err) L.push(`  ${no} ${net.name} refuses it: ${run.real.text}`);
  else L.push(`  ${yes} ${net.name} accepts it · slot ${num(run.real.slot)} · ${num(run.real.units)} compute units${run.real.fee ? ` · fee ${num(run.real.fee)} lamports` : ''}`);
  const c = run.changed;
  if (c.refused) L.push(`  ${yes} one bit of the answer's hash changed: refused (${c.text})`);
  else L.push(`  ${no} one bit of the answer's hash changed: ${c.err ? `no verdict on the signature (${c.text})` : 'accepted, which should not happen'}`);
  L.push('');
  if (p.recorded) L.push(`  ${k.dim('Solana checks the five signatures. Oberig checks that each key is the one the step before it vouched for.')}`, `  ${k.dim('A valid proof says which key signed, not that the answer is right.')}`, '');
  else if (proof.kind === 'chain') L.push(`  ${k.dim('Solana checks the five signatures. Oberig checks that each key is the one the step before it vouched for,')}`, `  ${k.dim('and everything else in oberig verify. A valid proof says which key signed, not that the answer is right.')}`, '');
  else L.push(`  ${k.dim('This short form proves which key signed the answer. Leave out --light to also prove that the key belongs')}`, `  ${k.dim('to an Intel TDX machine.')}`, '');
  if (sent && sent.ok) L.push(`  ${yes} on chain · slot ${num(sent.slot)} · fee ${sol(run.real.fee)} SOL`, row('tx', sent.id), row('explorer', sent.explorer), row('check', `${COMMAND} check ${sent.id}${net.id === 'mainnet' ? '' : ` --network ${net.id}`}`));
  else if (sent) L.push(`  ${no} ${sent.landed ? `it landed and failed, and the fee was paid: ${sent.reason}` : sent.reason}`, row('tx', sent.id), row('explorer', sent.explorer));
  else if (keypair) L.push('  Nothing was sent, because the dry run did not pass.');
  else if (answer.recorded) L.push('  This was a dry run: nothing was signed, sent or paid. To prove an answer of your own, start Oberig,', `  ask your agent something and run ${COMMAND} prove.`);
  else L.push('  This was a dry run: nothing was signed, sent or paid. Add --send to put it on chain with your own key.');
  if (args.out) L.push(`  ${k.dim(`Written to ${args.out}`)}`);
  out.write(L.join('\n') + '\n\n');
  return ok ? 0 : 1;
}

/** A transaction from a file: base64, or the JSON that "oberig prove --json" prints. */
function readTransactionFile(file) {
  let text;
  try { text = readTextFile(file).trim(); } catch (err) { throw new Error(`cannot read ${file} (${err.code || err.message})`); }
  try { const j = JSON.parse(text); if (j && typeof j.transaction === 'string') text = j.transaction; } catch { /* base64, then */ }
  try { return W.unb64(text); } catch { throw new Error(`${file} does not hold a transaction in base64`); }
}

/** What the nonce in the quote says about time. */
function age(proof, tx, landed) {
  if (proof.fresh && landed) return [true, "the quote holds this transaction's blockhash, so it was made after that block, and at most 150 blocks before this transaction"];
  if (proof.fresh) return [false, "the quote holds this transaction's blockhash. A file does not show when that was"];
  if (proof.quote && proof.quote.nonce === tx.blockhash) return [false, 'this transaction lives on a stored nonce, so the quote in it can be much older'];
  return [false, "the quote holds another nonce than this transaction's blockhash, so it was not made for it"];
}

/** oberig check <signature | file>. The RPC node is believed only about the slot, the time and the result. */
async function check(args, { env = process.env, out = process.stdout, fetch = globalThis.fetch, wait } = {}) {
  const what = String(args._[1] || '');
  if (!what) throw new Error('usage: oberig check <transaction signature | file> [--answer <file>]');
  const color = ui.useColor(out, env);
  const k = ui.colors(color);
  let bytes;
  let landed = null;
  let from;
  const asked = /^(?:https:\/\/\S+\/tx\/)?([1-9A-HJ-NP-Za-km-z]{64,90})(?:[?#/]\S*)?$/.exec(what); // a signature, or an explorer link with one
  if (asked) {
    const net = cluster(args.network || (/[?&]cluster=devnet\b/.test(what) ? 'devnet' : 'mainnet'), env);
    const t = await connect(net, { fetch, wait }).transaction(asked[1]);
    if (!t) throw new Error(`no such transaction on ${net.name}${net.id === 'mainnet' ? '. If it is on devnet, add --network devnet' : ''}`);
    bytes = t.bytes;
    landed = { id: asked[1], err: t.err, time: t.time };
    from = `${net.name} · slot ${num(t.slot)}${t.time ? ` · ${utc(t.time)}` : ''}`;
  } else {
    bytes = readTransactionFile(what);
    from = `${what} · not read from the chain`;
  }
  const r = P.check(bytes, landed);
  if (args.answer) {
    const same = W.hex(W.sha256(new Uint8Array(fs.readFileSync(args.answer)))) === r.proof.answer.responseHash;
    r.rows.push({ label: `${args.answer} is the answer that was signed`, ok: same, detail: 'SHA-256 of the raw response' });
    r.ok = r.ok && same;
  }
  if (args.json) {
    out.write(JSON.stringify({ ok: r.ok, kind: r.proof.kind, fresh: r.proof.fresh && !!landed, answer: r.proof.answer, quote: r.proof.quote, checks: r.rows, unsignedMemos: r.proof.unsignedMemos }, null, 2) + '\n');
    return r.ok ? 0 : 1;
  }

  const a = r.proof.answer;
  const L = ['', `  ${k.bold('OBERIG · check')}`, ''];
  if (color && r.proof.kind === 'chain' && args.cloth !== 'off') L.push(Cloth.ansi(bytes, W.describe(bytes)), '');
  L.push(row('read from', from), row('model', a.model || 'not named in the signed text'), row('signer', `${a.signer} · Ed25519`), row('hashes', `request ${short(a.requestHash, 8)} · answer ${short(a.responseHash, 8)}`), '');
  for (const x of r.rows) L.push(`  ${x.ok ? k.gold('✓') : k.red('✗')}  ${x.label}${x.detail ? k.dim('  ' + x.detail) : ''}`);
  if (r.proof.kind === 'chain') { const [ok, words] = age(r.proof, r.tx, landed); L.push(`  ${ok ? k.gold('✓') : '·'}  ${words}`); }
  if (r.proof.unsignedMemos) L.push('  ·  this transaction also carries a memo that the enclave did not sign');
  if (r.proof.answers > 1) L.push(`  ·  there are ${r.proof.answers} signed answers in this transaction. This is one of them`);
  L.push('');
  if (r.proof.quote) L.push(row('machine', `MRTD ${short(r.proof.quote.mrtd, 8)} · app config ${r.proof.quote.mrconfigid.slice(0, 18)}… (in full with --json)`));
  // What holds together can still show less than it seems: that belongs into the same line.
  const less = r.proof.kind !== 'chain' ? 'the signature fits, and it shows no enclave' : landed && !r.proof.fresh ? 'holds together, with a quote of unknown age' : 'holds together';
  L.push(row('result', r.ok ? `${k.gold('✓')} ${less}` : `${k.red('✗')} does not hold together`), '');
  if (r.proof.kind === 'chain') L.push(`  ${k.dim('Not checked here: revoked certificates and the Intel TCB status. Any Intel TDX machine can make such a')}`, `  ${k.dim('proof. To know whose machine it is, compare the signer with oberig verify --json.')}`, '');
  else L.push(`  ${k.dim('This proof shows which key signed. It does not show that the key belongs to an enclave: compare the')}`, `  ${k.dim('signer with oberig verify --json.')}`, '');
  out.write(L.join('\n') + '\n');
  return r.ok ? 0 : 1;
}

module.exports = { prove, check, pickAnswer, report };
