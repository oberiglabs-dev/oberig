'use strict';
// Prove: let Solana check one answer, from Intel's root key to the answer's last byte.
//
//   1. take a recent Solana blockhash
//   2. ask the enclave for an Intel TDX quote with that blockhash as the nonce
//   3. check the quote here first, the same checks every prompt gets (verify.js)
//   4. put the quote, Intel's certificates, the enclave's signature and the text it
//      signed into one v1 transaction (wire.js). No program of ours is involved.
//   5. have Solana run it, then run it once more with a single bit changed
//
// Steps 1 to 5 sign nothing, send nothing and cost nothing. send() is separate.
//
// The recorded sample brings what steps 1 and 2 gave on the day it was recorded (sample.json). Its
// blockhash has expired, so Solana can still run that proof, but nobody can send it.

const crypto = require('node:crypto');
const W = require('./wire.js');
const { b64url } = require('../quote.js');
const { explain, badSignature } = require('./rpc.js');

const jwk = (key) => crypto.createPublicKey({ key, format: 'jwk' });

/** Checks one signature with node:crypto, by Solana's rules, so nobody has to take a node's word for it. */
function verifyStep(s) {
  try {
    if (s.curve === 'Ed25519') return crypto.verify(null, s.msg, jwk({ kty: 'OKP', crv: 'Ed25519', x: b64url(s.key) }), s.sig);
    if (!W.equal(s.sig, W.lowS(s.sig))) return false; // OpenSSL takes both halves of s, Solana only the lower one
    const xy = W.decompress(s.key);
    const key = jwk({ kty: 'EC', crv: 'P-256', x: b64url(xy.subarray(0, 32)), y: b64url(xy.subarray(32)) });
    return crypto.verify('sha256', s.msg, { key, dsaEncoding: 'ieee-p1363' }, s.sig);
  } catch {
    return false;
  }
}

/** True when `id` is the fee payer's signature over exactly these bytes, so no node can have changed them. */
function isSigned(id, tx, bytes) {
  return W.b58encode(tx.signatures[0]) === id && verifyStep({ curve: 'Ed25519', key: W.b58decode(tx.keys[0], 32), sig: tx.signatures[0], msg: bytes.slice(...tx.message) });
}

/** {text, signature, signer, algo} of a receipt, as bytes. Throws when it cannot be proved. */
function readAnswer(a) {
  if (!a || !a.text || !a.signature || !a.signer) throw new Error('this receipt has no enclave signature to prove');
  if (a.algo && a.algo !== 'ed25519') throw new Error(`this answer was signed with ${a.algo}; proofs need Ed25519 (OBERIG_SIGNING_ALGO=ed25519)`);
  if (!W.readText(a.text)) throw new Error('the signed text is not "<model>:<request hash>:<answer hash>"');
  const answer = { text: a.text, signature: W.unhex(a.signature), signer: W.unhex(a.signer) };
  if (!verifyStep({ curve: 'Ed25519', key: answer.signer, sig: answer.signature, msg: W.utf8(a.text) })) throw new Error("the enclave's signature on this answer does not verify");
  return answer;
}

/** The one instruction that carries just the enclave's signature, ready to add to your own transaction. */
function attach(a) {
  const ix = W.answerInstruction(readAnswer(a));
  return { programId: ix.program, accounts: [], data: W.b64(ix.data), encoding: 'base64' };
}

/**
 * Builds the transaction for one answer. `attest(nonce)` returns verify.js's result for a
 * fresh quote. Without `payer` a funded system account stands in, which is all a dry run needs.
 * An answer with a `recorded` quote asks no enclave, and the blockhash that quote was made for
 * goes into the transaction. `current` takes a blockhash of now even then.
 */
async function prepare({ answer: raw, rpc, attest, payer = null, light = false, current = false }) {
  const started = Date.now();
  const answer = readAnswer(raw);
  const recorded = (!light && raw.recorded) || null;
  const [recent, stand] = await Promise.all([recorded && !current ? recorded : rpc.blockhash(), payer ? null : rpc.slotLeader()]);
  const from = payer || stand;
  let attestation = null;
  let tx;
  if (light) {
    const text = W.utf8(answer.text);
    tx = W.build({
      version: 'legacy', payer: from, blockhash: recent.blockhash,
      instructions: [W.ed25519({ key: answer.signer, sig: answer.signature, msg: { ix: 1, at: 0, length: text.length } }), W.memo(text)],
    });
  } else {
    let found = recorded;
    if (!recorded) {
      attestation = await attest(W.hex(W.b58decode(recent.blockhash, 32)));
      if (!attestation.ok) throw new Error(`the enclave check failed (${attestation.error || 'unknown reason'}), so there is nothing to prove`);
      const signer = W.hex(answer.signer);
      found = (attestation.evidence || []).find((e) => e.signer === signer);
      if (!found) throw new Error('the enclave has a new key since this answer was signed, so a fresh quote cannot vouch for it. Prove a newer answer, or use --light');
    }
    const quote = W.unhex(found.quote);
    if (W.hex(W.splitQuote(quote).qeAuth) !== W.INTEL.qeAuth) throw new Error('the quoting enclave used unexpected authentication data');
    tx = W.build({ payer: from, blockhash: recent.blockhash, instructions: W.chainInstructions({ quote, signature: answer.signature, text: answer.text }) });
  }
  // Read it back from the bytes and check it, exactly as a stranger would.
  const proof = W.readProof(tx.bytes);
  const wrong = proof.links.find((l) => !l.ok);
  const unsigned = proof.steps.find((s) => !verifyStep(s));
  if (unsigned) throw new Error(`the proof does not hold together: the signature over ${unsigned.what} does not match`);
  if (wrong) throw new Error(`the proof does not hold together: it is not true that ${wrong.label}`);
  if (!light && !proof.fresh && !(recorded && current)) throw new Error('the quote was not made for this blockhash');
  return { tx, proof, recorded: !!recorded, map: W.describe(tx.bytes), programs: W.parse(tx.bytes).instructions.map((i) => i.program), blockhash: recent.blockhash, slot: recent.slot, lastValidBlockHeight: recent.lastValidBlockHeight, payer: from, attestation, ms: Date.now() - started };
}

/** A copy of the transaction with one bit of one byte changed. */
function flip(bytes, at, bit = 0) {
  const out = Uint8Array.from(bytes);
  out[at] ^= 1 << bit;
  return out;
}

/**
 * Asks Solana about the transaction, and about the same one with one bit of the answer's hash
 * changed. `refused` is true only when the second one failed because of its signature. For a
 * recorded proof the node puts a recent blockhash in place of the expired one before it runs it.
 */
async function dryRun(p, rpc) {
  const at = p.map.find((s) => s.id === 'answer').end - 1;
  const how = { renew: p.recorded };
  const [real, changed] = await Promise.all([rpc.simulate(p.tx.bytes, how), rpc.simulate(flip(p.tx.bytes, at), how)]);
  const refused = badSignature(changed.err, p.programs);
  return { real: { ...real, text: explain(real.err, p.programs) }, changed: { ...changed, at, refused, text: explain(changed.err, p.programs) }, ok: !real.err && refused };
}

/**
 * Signs with the owner's key and sends. The same bytes are sent again until they land or their
 * blockhash expires, so nothing can land twice. `onId` gets their id before they leave, and every
 * result carries it.
 * -> {ok, id, explorer, slot, landed, reason}; `landed` without `ok` means: failed, and the fee was paid.
 */
async function send(p, { rpc, cluster, keypair, wait = (ms) => new Promise((r) => setTimeout(r, ms)), onId = () => {} }) {
  if (p.payer !== keypair.address) throw new Error('the transaction was built for another fee payer');
  if ((await rpc.genesis()) !== cluster.genesis) throw new Error(`this RPC is not on ${cluster.name}`);
  const signature = keypair.sign(p.tx.bytes.slice(...p.tx.message));
  const bytes = Uint8Array.from(p.tx.bytes);
  bytes.set(signature, p.tx.signatureAt);
  const id = W.b58encode(signature);
  const result = (ok, slot, reason = null) => ({ ok, id, explorer: cluster.explorer(id), slot, landed: slot !== null, reason });

  onId(id);
  try { await rpc.send(bytes); } catch (err) {
    const why = err.rpc && err.rpc.data && err.rpc.data.err;
    // A node that answers with an error has refused to pass it on. After a lost connection nobody knows, not even
    // when the next node refuses the copy it got: keep looking.
    if (err.rpc && err.first && why !== 'AlreadyProcessed') return result(false, null, why ? explain(why, p.programs) : err.message);
  }
  let silent = 0;
  let expired = false;
  let looks = 0; // since then: the node that answers here may be behind the one that gave the height
  for (let i = 1; ; i++) {
    await wait(500);
    const s = await rpc.status(id).catch(() => undefined);
    silent = s === undefined ? silent + 1 : 0;
    if (silent === 3 || i > 600) return result(false, null, 'the RPC stopped answering, so it may still have landed. Look it up before you send again');
    if (s && s.err) return result(false, s.slot, explain(s.err, p.programs));
    if (s && (s.confirmationStatus === 'finalized' || s.confirmationStatus === 'confirmed')) return result(true, s.slot);
    if (expired && s === null && ++looks > 20) return result(false, null, 'it did not land before its blockhash expired, so nothing was paid. Run the command again');
    if (i % 4 === 0 && !expired) {
      // A few blocks to spare: the node that answers for the status may be behind. Then it looks once more.
      expired = (await rpc.height().catch(() => 0)) > p.lastValidBlockHeight + 10;
      if (!expired) await rpc.send(bytes).catch(() => {});
    }
  }
}

/**
 * Everything a stranger can check about a proof from the transaction alone. A row is ok only
 * when its whole sentence is true, so nothing after a broken step counts.
 * landed: {err, time, id} for a transaction read from the chain, or null for bytes from a file.
 */
function check(bytes, landed = null) {
  const tx = W.parse(bytes);
  const proof = W.readProof(tx);
  const rows = [];
  const row = (label, ok, detail = '') => rows.push({ label, ok: !!ok, detail });
  if (landed) {
    row('this is the transaction you asked for', isSigned(landed.id, tx, bytes), 'the fee payer signed these exact bytes');
    row('Solana ran it without an error', landed.err === null, landed.err === undefined ? 'the node did not say' : landed.err ? explain(landed.err, tx.instructions.map((i) => i.program)) : 'the word of the RPC node, like the slot and the time');
  }
  let held = 0; // steps that hold, counted from the root key
  proof.steps.forEach((s, i) => {
    const wrong = proof.links.find((l) => l.step === i && !l.ok);
    const why = held < i ? 'it rests on a step that failed' : !verifyStep(s) ? 'the signature does not match' : wrong ? `it is not true that ${wrong.label}` : '';
    if (!why) held++;
    row(`${s.by} signed ${s.what}`, !why, why || `${s.curve}, ${s.msg.length.toLocaleString('en-US')} bytes`);
  });
  if (proof.kind === 'chain') {
    const when = (landed && landed.time) || Date.now();
    const inDate = proof.valid && when >= proof.valid.from && when <= proof.valid.to;
    row(`both certificates ${landed && landed.time ? 'were in date when it landed' : 'are in date now'}`, held > 1 && inDate, held > 1 ? '' : 'they are not proven');
  }
  return { ok: rows.every((r) => r.ok), rows, proof, tx };
}

module.exports = { readAnswer, attach, prepare, dryRun, send, check, flip, verifyStep, isSigned };
