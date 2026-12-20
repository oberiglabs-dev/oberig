'use strict';
// Anchor: put the Merkle root of a session's receipt hashes on Solana, in one Memo
// instruction. Later anyone can check that a receipt was there by that time.
//
//   memo   oberig:1:<receipts>:<root, 64 hex characters>
//
// Only receipt hashes go into the tree. Receipts are metadata (no prompt or answer text),
// and the chain only ever sees one 32-byte root per anchor. No program of ours, no account:
// an anchor costs the fee of one signature, 5,000 lamports.

const fs = require('node:fs');
const R = require('../receipt.js');
const M = require('./merkle.js');
const W = require('./wire.js');
const P = require('./prove.js');
const { explain } = require('./rpc.js');

const TREE = 'rfc6962-sha256';
const HEX64 = /^[0-9a-f]{64}$/;
const MEMO = /^oberig:1:([1-9]\d{0,8}):([0-9a-f]{64})$/;
const isHex64 = (s) => typeof s === 'string' && HEX64.test(s);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- receipts in, hashes out ----

const LISTED = ['hash', 'id', 'time', 'verdict', 'model', 'proof']; // what the gateway lists about a receipt

/**
 * Turns receipts (full receipt objects, {hash} objects or hex strings) into a list of
 * unique receipt hashes, keeping their order. Full receipts are hashed again from their
 * fields, so a receipt edited after it was sealed is refused.
 */
function receiptHashes(items) {
  const hashes = new Set();
  const bad = [];
  let list = items || [];
  // Receipts that carry their time are put oldest first, so a saved gateway state
  // (newest first) gives the same root as the gateway itself.
  if (list.length && list.every((it) => it && typeof it === 'object' && Number.isFinite(it.time))) {
    list = list.map((it, i) => [it, i]).sort((a, b) => a[0].time - b[0].time || a[1] - b[1]).map((x) => x[0]);
  }
  for (const it of list) {
    const h = String((it && typeof it === 'object' ? it.hash : it) || '').trim().toLowerCase();
    const edited = it && typeof it === 'object' && Object.keys(it).some((k) => !LISTED.includes(k)) && R.seal({ ...it }).hash !== h;
    if (edited) bad.push(String(it.id || h.slice(0, 4)));
    else if (!isHex64(h)) bad.push(h.slice(0, 12) || '(empty)');
    else hashes.add(h);
  }
  return { hashes: [...hashes], bad };
}

/** The text of a file. Windows PowerShell 5.1 writes '>' redirects as UTF-16LE with a byte order mark. */
function readTextFile(file) {
  const b = fs.readFileSync(file);
  return (b[0] === 0xff && b[1] === 0xfe ? b.toString('utf16le') : b.toString('utf8')).replace(/^\uFEFF/, '');
}

/** Files of Oberig 0.2.0 name a contract or an account. Their receipts and proofs are still good, their transaction is not one of Solana. */
const onSolana = (f) => (f.contract || f.account ? { ...f, network: null, tx: null, payer: null } : f);

/**
 * Reads a file given to --receipts or --proof. Accepts a JSON array of receipts or
 * hashes, the gateway state ({receipts: [...]}), one receipt, an anchor file written by
 * "oberig anchor --out", a proof file, JSON Lines, or one hash per line.
 */
function loadFile(file) {
  let text;
  try { text = readTextFile(file); } catch (err) { throw new Error(`cannot read ${file} (${err.code || err.message})`); }
  let j;
  try { j = JSON.parse(text); } catch { j = undefined; }
  if (j !== undefined) {
    if (Array.isArray(j)) return { kind: 'receipts', items: j };
    if (j && j.oberig === 'anchor' && Array.isArray(j.leaves)) return { kind: 'anchor', anchor: onSolana(j), items: j.leaves };
    if (j && j.oberig === 'proof') return { kind: 'proof', proof: onSolana(j), items: [] };
    if (j && Array.isArray(j.receipts)) return { kind: 'receipts', items: j.receipts };
    if (j && typeof j.hash === 'string') return { kind: 'receipts', items: [j] };
    throw new Error(`${file}: no receipts found (expected receipts, receipt hashes, an anchor file or a proof file)`);
  }
  const items = text.split(/\r?\n/).map((s) => s.trim()).filter(Boolean).map((line) => {
    if (!line.startsWith('{')) return line;
    try { return JSON.parse(line); } catch { throw new Error(`${file}: a line is not valid JSON`); }
  });
  return { kind: 'receipts', items };
}

/** Receipts and anchors from the running gateway, or null when none answers. */
async function fromGateway(port, fetch = globalThis.fetch) {
  try {
    const res = await fetch(`http://127.0.0.1:${port}/_oberig/receipts`, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(2500) });
    const j = res.ok ? await res.json() : null;
    return j && Array.isArray(j.receipts) ? j : null;
  } catch { return null; }
}

/** Tells the running gateway about a successful anchor, so its dashboard marks the receipts. */
async function tellGateway(port, anchor, fetch = globalThis.fetch) {
  try {
    const res = await fetch(`http://127.0.0.1:${port}/_oberig/anchored`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(anchor), signal: AbortSignal.timeout(2500),
    });
    return res.ok;
  } catch { return false; }
}

// ---- on chain ----

/** Every Oberig anchor in a transaction: [{count, root}]. */
function readAnchors(tx) {
  return tx.instructions.filter((ix) => W.isMemo(ix.program)).map((ix) => {
    try { return MEMO.exec(W.unutf8(ix.data)); } catch { return null; }
  }).filter(Boolean).map((m) => ({ count: Number(m[1]), root: m[2] }));
}

/**
 * Builds the transaction for one anchor and has Solana run it without sending it. Nothing is
 * signed. Without `payer` a funded system account stands in, which is all a dry run needs.
 */
async function plan({ rpc, hashes, payer = null }) {
  if (!hashes.length) throw new Error('no receipts to anchor');
  const root = M.root(hashes).toString('hex');
  const memo = `oberig:1:${hashes.length}:${root}`;
  const [recent, stand] = await Promise.all([rpc.blockhash(), payer ? null : rpc.slotLeader()]);
  const tx = W.build({ version: 'legacy', payer: payer || stand, blockhash: recent.blockhash, instructions: [W.memo(W.utf8(memo))] });
  const run = await rpc.simulate(tx.bytes);
  const programs = [W.PROGRAMS.memo];
  return {
    root, memo, count: hashes.length, hashes, tx, programs, payer: payer || stand, standIn: !payer, lastValidBlockHeight: recent.lastValidBlockHeight,
    ok: !run.err, reason: run.err ? explain(run.err, programs) : null, fee: run.fee, units: run.units, slot: run.slot,
  };
}

/** Signs and sends a plan, then reads the memo back from the chain. -> what prove.js send() returns, and `seen` */
async function send(p, { rpc, cluster, keypair, wait = sleep, onId }) {
  const sent = await P.send(p, { rpc, cluster, keypair, wait, onId });
  let seen = false;
  for (let i = 0; sent.ok && !seen && i < 6; i++) {
    if (i) await wait(500); // the node that confirmed it may not be the one that answers now
    const c = await check({ rpc, id: sent.id, root: p.root }).catch(() => null);
    seen = !!c && c.ok;
  }
  return { ...sent, seen };
}

/**
 * Reads an anchor from the chain: {ok, reason, payer, slot, time, count, anchors}. The payer
 * signed the memo, so the node is believed only about the slot, the time and the result.
 */
async function check({ rpc, id, root }) {
  const t = await rpc.transaction(id);
  if (!t) return { ok: false, reason: 'there is no such transaction', payer: null, slot: null, time: null, count: null, anchors: [] };
  const tx = W.parse(t.bytes);
  const anchors = readAnchors(tx);
  const hit = anchors.find((a) => a.root === root);
  const reason = !P.isSigned(id, tx, t.bytes) ? 'the node returned another transaction'
    : t.err !== null ? (t.err === undefined ? 'the node did not say how it ended' : `it failed: ${explain(t.err, tx.instructions.map((i) => i.program))}`)
      : !anchors.length ? 'there is no Oberig anchor in this transaction'
        : !hit ? `its memo holds another root: ${anchors[0].root}` : null;
  return { ok: !reason, reason, payer: tx.keys[0], slot: t.slot, time: t.time, count: hit ? hit.count : null, anchors };
}

// ---- files ----

/** A standalone proof that `receipt` is in the anchored tree of `leaves`. meta: {network, payer, tx} */
function proofFor(leaves, receipt, meta = {}) {
  const index = leaves.indexOf(receipt);
  if (index === -1) return null;
  const pr = M.proof(leaves, index);
  return {
    oberig: 'proof', v: 2, tree: TREE, network: meta.network || null, payer: meta.payer || null, root: M.root(leaves).toString('hex'),
    receipt, index: pr.index, size: pr.size, path: pr.path.map((b) => b.toString('hex')), tx: meta.tx || null,
  };
}

/** Root a proof file leads to, or null if it is malformed. */
function proofRoot(pr) {
  if (!pr || !isHex64(pr.receipt) || !Array.isArray(pr.path) || !pr.path.every(isHex64)) return null;
  const r = M.rootFromProof(Buffer.from(pr.receipt, 'hex'), { index: pr.index, size: pr.size, path: pr.path });
  return r ? r.toString('hex') : null;
}

/**
 * The file "oberig anchor --out" writes: every leaf, so any receipt's proof can be rebuilt later.
 * on: {tx, payer, slot} of the transaction that holds the root, or null after a dry run.
 */
function anchorFile(p, net, on = null) {
  return {
    oberig: 'anchor', v: 2, tree: TREE, network: net.id, payer: on ? on.payer : null, memo: p.memo, root: p.root, leaves: p.hashes,
    tx: on ? on.tx : null, explorer: on ? net.explorer(on.tx) : null, slot: on ? on.slot : null, time: new Date().toISOString(),
  };
}

module.exports = { TREE, isHex64, receiptHashes, readTextFile, loadFile, fromGateway, tellGateway, readAnchors, plan, send, check, proofFor, proofRoot, anchorFile };
