'use strict';
// oberig prove --network edgenet: the same proof in a v2 transaction whose fee payer signs with
// ML-DSA-44, on Solana's public test cluster. The key is made for one run and the cluster's own
// faucet pays with test SOL, so this needs no wallet, not even with --send.

const fs = require('node:fs');
const ui = require('../ui.js');
const V = require('../verify.js');
const W = require('../solana/wire.js');
const P = require('../solana/prove.js');
const PQ = require('../solana/pq.js');
const { connect, explain, badSignature } = require('../solana/rpc.js');

const num = (n) => Number(n).toLocaleString('en-US');
const short = (s, n = 8) => `${s.slice(0, n)}…${s.slice(-n)}`;
const row = (key, val) => `  ${key.padEnd(11)}${val}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Test SOL from the cluster's faucet, enough for the fee. */
async function fund(rpc, address, wait) {
  await rpc.call('requestAirdrop', [address, 100000000]);
  for (let i = 0; i < 40; i++) {
    await wait(500);
    if (await rpc.balance(address) > 0) return;
  }
  throw new Error("the test SOL from edgenet's faucet did not arrive. Try again in a minute");
}

/** Sends the bytes and waits until they are on the cluster. An id there is a hash of the message, 64 hex digits. */
async function deliver(rpc, bytes, lastValidBlockHeight, wait) {
  const id = await rpc.call('sendTransaction', [W.b64(bytes), { encoding: 'base64', preflightCommitment: 'confirmed', maxRetries: 5 }]);
  const result = (ok, slot, reason = null) => ({ ok, id, explorer: PQ.EDGENET.explorer(id), slot, reason });
  for (let i = 1; i <= 240; i++) {
    await wait(500);
    const s = await rpc.status(id).catch(() => null);
    if (s && s.err) return result(false, s.slot, explain(s.err));
    if (s && ['confirmed', 'finalized'].includes(s.confirmationStatus)) return result(true, s.slot);
    if (i % 8 === 0 && await rpc.height().catch(() => 0) > lastValidBlockHeight) break;
  }
  return result(false, null, 'it did not land before its blockhash expired. Run the command again');
}

async function proveOnEdgenet(args, { answer, loadConfig, env = process.env, out = process.stdout, fetch = globalThis.fetch, wait = sleep }) {
  if (args.light || args.attach) throw new Error('--light and --attach are for mainnet and devnet');
  const net = PQ.EDGENET;
  const rpc = connect({ ...net, own: true }, { fetch, wait }); // own: make sure it is the cluster we think it is
  const signer = PQ.createSigner();
  if (args.send) await ui.during(out, env, 'waiting for test SOL…', fund(rpc, signer.address, wait));
  const attest = (nonce) => V.attest(loadConfig({ signingAlgo: 'ed25519', model: answer.model || undefined, provider: answer.provider || undefined }), { nonce, fetch });
  // current: the cluster checks our own signature too, and it only does that under a blockhash of now
  const p = await ui.during(out, env, answer.recorded ? 'building the transaction…' : 'asking the enclave for a fresh quote…', P.prepare({ answer, rpc, payer: signer.address, current: true, attest }));
  const tx = PQ.toV2(p.tx, signer);
  const map = PQ.describe(tx.bytes);

  // A new key holds nothing yet, so a funded account stands in to see what the cluster says about
  // the proof, and our own transaction shows what it says about the post-quantum signature.
  const instructions = W.parse(p.tx.bytes).instructions.map((ix) => ({ program: ix.program, accounts: [], data: ix.data }));
  const stand = PQ.toV2(W.build({ payer: await rpc.slotLeader(), blockhash: p.blockhash, instructions }));
  const at = stand.message[1] - 1; // the last character of the answer's hash
  const [real, changed, own, broken] = await Promise.all([
    PQ.ask(rpc, stand.bytes, false), PQ.ask(rpc, P.flip(stand.bytes, at), false),
    PQ.ask(rpc, tx.bytes, true), PQ.ask(rpc, P.flip(tx.bytes, tx.bytes.length - 100), true),
  ]);
  const refused = badSignature(changed.err, p.programs);
  // Without test SOL the cluster stops at the account, and it only gets there when the signature is good.
  const signed = own.err !== 'SignatureFailure' && broken.err === 'SignatureFailure';
  const accepted = !real.err && refused && signed;
  const sent = args.send && accepted ? await ui.during(out, env, 'sent, waiting for edgenet to confirm it…', deliver(rpc, tx.bytes, p.lastValidBlockHeight, wait)) : null;
  const ok = args.send ? !!sent && sent.ok : accepted;
  if (args.out) fs.writeFileSync(args.out, W.b64(tx.bytes) + '\n');

  if (args.json) {
    out.write(JSON.stringify({
      ok, dryRun: !sent, network: net.id, networkName: net.name, version: 'v2', bytes: tx.bytes.length, limit: net.limit, signer: { address: signer.address, scheme: 'ML-DSA-44' },
      blockhash: p.blockhash, fresh: p.proof.fresh, slot: real.slot, fee: real.fee, units: real.units, answer: p.proof.answer, accepted: !real.err, changedBitRefused: refused, signatureAccepted: signed,
      sent: sent ? { id: sent.id, ok: sent.ok, slot: sent.slot, explorer: sent.explorer, reason: sent.reason } : null, transaction: W.b64(tx.bytes),
    }, null, 2) + '\n');
    return ok ? 0 : 1;
  }

  const k = ui.colors(ui.useColor(out, env));
  const [yes, no] = [k.gold('✓'), k.red('✗')];
  const a = p.proof.answer;
  const size = (id) => map.filter((s) => s.id === id).reduce((n, s) => n + s.end - s.start, 0);
  const L = ['', `  ${k.bold('OBERIG · prove')}  ${k.dim('post-quantum signer, on a test cluster')}`, ''];
  if (answer.question) L.push(row('asked', answer.question), row('answered', answer.reply));
  L.push(row('answer', answer.source), row('model', a.model || answer.model), row('hashes', `request ${short(a.requestHash)} · answer ${short(a.responseHash)}`));
  L.push(row('signer', `${signer.address} · ML-DSA-44, made for this run`));
  L.push(row('size', `${num(tx.bytes.length)} of ${num(net.limit)} bytes · one v2 transaction · ${num(net.limit - tx.bytes.length)} to spare`), '');
  L.push(`  ${num(tx.message[1]).padStart(5)} bytes  the proof: five signatures, from Intel's root key to the answer`);
  L.push(`  ${num(size('pqkey')).padStart(5)} bytes  the signer's post-quantum key`, `  ${num(size('pqsig')).padStart(5)} bytes  its signature`, '');
  L.push(real.err ? `  ${no} ${net.name} refuses the proof: ${explain(real.err, p.programs)}` : `  ${yes} ${net.name} accepts the proof · slot ${num(real.slot)} · ${num(real.units)} compute units`);
  L.push(`  ${refused ? yes : no} one bit of the answer's hash changed: ${refused ? 'refused' : 'no verdict on the signature'}`);
  L.push(`  ${signed ? yes : no} the ML-DSA-44 signature ${signed ? 'is accepted, and refused with one bit changed' : 'is not accepted'}`, '');
  L.push(`  ${k.dim('The signer is post-quantum. The proof it carries is not: Intel signs with P-256, the enclave with Ed25519.')}`, '');
  if (sent && sent.ok) L.push(`  ${yes} on edgenet · slot ${num(sent.slot)} · paid with test SOL, which is worth nothing`, row('tx', sent.id), row('explorer', sent.explorer));
  else if (sent) L.push(`  ${no} ${sent.reason}`, row('tx', sent.id), row('explorer', sent.explorer));
  else if (args.send) L.push('  Nothing was sent, because the dry run did not pass.');
  else L.push("  This was a dry run: nothing was sent. Add --send to put it on edgenet. The cluster's faucet pays, no wallet needed.");
  out.write(L.join('\n') + '\n\n');
  return ok ? 0 : 1;
}

module.exports = { proveOnEdgenet };
