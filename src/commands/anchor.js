'use strict';
// oberig anchor: put the Merkle root of this session's receipts on Solana, in one memo.
// A dry run unless --send is given. With --check it reads an anchor back from the chain.

const fs = require('node:fs');
const path = require('node:path');
const ui = require('../ui.js');
const { COMMAND } = require('../config.js');
const M = require('../solana/merkle.js');
const A = require('../solana/anchor.js');
const { cluster, connect } = require('../solana/rpc.js');
const { keypairFromSecret } = require('../solana/keys.js');

const num = (n) => Number(n).toLocaleString('en-US');
const many = (n, word) => `${num(n)} ${word}${n === 1 ? '' : 's'}`;
const utc = (ms) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
const row = (key, val) => `  ${key.padEnd(11)}${val}`;
const writeJson = (file, obj) => fs.writeFileSync(file, JSON.stringify(obj, null, 2) + '\n');

async function anchor(args, deps = {}) {
  const { loadConfig, env = process.env, out = process.stdout, fetch = globalThis.fetch, wait } = deps;
  if (args.check !== undefined) return check(args, { loadConfig, env, out, fetch, wait });
  const k = ui.colors(ui.useColor(out, env));
  const net = cluster(args.network, env);
  const { port } = loadConfig();

  let items;
  let source;
  let anchors; // what is known to be on chain already
  if (args.receipts) {
    const f = A.loadFile(args.receipts);
    if (f.kind === 'proof') throw new Error('a proof file can be checked (--check), not anchored');
    items = f.items;
    anchors = f.anchor ? [f.anchor] : [];
    source = args.receipts;
  } else {
    const gw = await A.fromGateway(port, fetch);
    if (!gw) throw new Error(`no Oberig gateway answered on 127.0.0.1:${port}, and no --receipts file was given. Start the gateway (oberig start) or pass --receipts <file>`);
    items = gw.receipts;
    anchors = gw.anchors || [];
    source = `the running gateway (127.0.0.1:${port})`;
  }
  const { hashes, bad } = A.receiptHashes(items);
  if (bad.length) throw new Error(`${many(bad.length, 'receipt')} in ${source} cannot be used: the hash is not a receipt hash, or does not fit the receipt (${bad.slice(0, 3).join(', ')}). Nothing was anchored`);
  if (!hashes.length) throw new Error('no receipts to anchor yet. Each request through the gateway adds one');
  const root = M.root(hashes).toString('hex');
  const before = anchors.find((a) => a.root === root && a.network === net.id && a.tx);
  if (before && args.send) throw new Error(`these receipts are already anchored on ${net.name}, in ${before.tx}. Nothing was sent`);

  let keypair = null;
  if (args.send) {
    if (!env.SOLANA_PRIVATE_KEY) throw new Error('--send needs SOLANA_PRIVATE_KEY in the environment. Oberig never reads a key from a file and never stores one');
    keypair = keypairFromSecret(env.SOLANA_PRIVATE_KEY);
  }
  const rpc = connect(net, { fetch, wait });
  const p = await ui.during(out, env, 'asking Solana…', A.plan({ rpc, hashes, payer: keypair ? keypair.address : null }));

  const L = ['', `  ${k.bold('OBERIG · anchor')}${keypair ? '' : `  ${k.dim('dry run: nothing is signed, sent or paid')}`}`, ''];
  L.push(row('receipts', `${num(p.count)} from ${source}`), row('root', p.root), row('', k.dim('RFC 6962 Merkle tree (SHA-256) of the receipt hashes, oldest first')));
  L.push(row('memo', p.memo), row('network', net.name), row('payer', p.standIn ? 'a funded account stands in for yours in the dry run' : p.payer));
  if (p.fee) L.push(row('fee', `${num(p.fee)} lamports (${(p.fee / 1e9).toFixed(9).replace(/0+$/, '')} SOL)`));
  L.push('', p.ok ? `  ${k.gold('✓')} ${net.name} accepts it · slot ${num(p.slot)} · ${num(p.units)} compute units` : `  ${k.red('✗')} ${net.name} refuses it: ${p.reason}`);

  const sent = keypair && p.ok ? await ui.during(out, env, 'waiting for Solana to confirm it…', (keep) => A.send(p, { rpc, cluster: net, keypair, wait, onId: args.json ? undefined : (id) => keep(`  sending ${id}`) })) : null;
  const ok = keypair ? !!sent && sent.ok : p.ok;
  const told = !!sent && sent.ok && await A.tellGateway(port, { network: net.id, payer: p.payer, root: p.root, leaves: hashes, tx: sent.id, slot: sent.slot }, fetch);
  const on = sent && sent.ok ? { tx: sent.id, payer: p.payer, slot: sent.slot } : before || null;
  if (args.out && (ok || !keypair)) writeJson(args.out, A.anchorFile(p, net, on));

  if (args.json) {
    out.write(JSON.stringify({
      ok, dryRun: !keypair, network: net.id, receipts: p.count, root: p.root, memo: p.memo, payer: p.standIn ? null : p.payer, fee: p.fee, units: p.units, accepted: p.ok, reason: p.reason,
      sent: sent ? { signature: sent.id, ok: sent.ok, landed: sent.landed, slot: sent.slot, explorer: sent.explorer, readBack: sent.seen, reason: sent.reason } : null,
    }, null, 2) + '\n');
    return ok ? 0 : 1;
  }
  if (before) L.push('', `  These receipts are already anchored: ${COMMAND} anchor --check ${root} --tx ${before.tx}`);
  else if (!keypair) L.push('', '  Nothing was sent. Add --send to sign it with SOLANA_PRIVATE_KEY and put the root on chain.');
  else if (!sent) L.push('', '  Nothing was sent.');
  else if (sent.ok) {
    L.push(`  ${k.gold('✓')} anchored · slot ${num(sent.slot)} · ${many(p.count, 'receipt')}`, row('tx', sent.id), row('explorer', sent.explorer));
    L.push(sent.seen ? `  ${k.gold('✓')} the memo reads back from the chain` : `  ·  the memo does not read back yet. Try ${COMMAND} anchor --check ${p.root} --tx ${sent.id}`);
    if (told) L.push('', `  ${k.dim('The dashboard now marks these receipts as anchored.')}`);
    if (!args.out) L.push('', `  ${k.dim('Tip: --out <file> saves the leaves, so you can prove a receipt after the gateway stops.')}`);
  } else L.push(`  ${k.red('✗')} ${sent.landed ? `it landed and failed, and the fee was paid: ${sent.reason}` : sent.reason}`, row('tx', sent.id), row('explorer', sent.explorer));
  if (args.out && (ok || !keypair)) L.push(`  ${k.dim(`Root and leaves written to ${args.out}${on ? ': keep it to prove any receipt later.' : '.'}`)}`);
  out.write(L.join('\n') + '\n\n');
  return ok ? 0 : 1;
}

/**
 * What is known about a receipt hash or a root without asking the chain:
 * {root, receipt, proof, network, tx, note}. The tree comes from a proof file, a file of
 * receipts or the running gateway.
 */
async function locate(X, args, { port, fetch }) {
  const file = args.proof || args.receipts;
  const from = file ? path.basename(file) : null;
  const of = (hashes, meta, note) => {
    const root = M.root(hashes).toString('hex');
    if (X === root) return { root, receipt: null, proof: null, network: meta.network, tx: meta.tx, note };
    return { root, receipt: X, proof: A.proofFor(hashes, X, meta), network: meta.network, tx: meta.tx, note };
  };
  if (!file) {
    const gw = await A.fromGateway(port, fetch);
    const hit = gw && (gw.anchors || []).slice().reverse().find((a) => a.root === X || (a.leaves || []).includes(X));
    if (hit) return of(hit.leaves, hit, 'anchored earlier in this session');
    if (gw && gw.receipts.some((r) => r.hash === X) && !args.tx) throw new Error('this receipt is in the running session, but it has not been anchored yet. Run oberig anchor --send');
    return { root: X, receipt: null, proof: null, network: null, tx: null, note: null };
  }
  const f = A.loadFile(file);
  if (f.kind === 'proof') {
    const pr = f.proof;
    const root = A.proofRoot(pr);
    if (!root || !A.isHex64(pr.root)) throw new Error(`${file} is not a valid proof file`);
    if (X !== pr.receipt && X !== pr.root) throw new Error(`${file} is a proof for another receipt`);
    if (root !== pr.root) throw new Error(`the proof in ${file} does not lead to its root. It proves nothing`);
    return { root, receipt: pr.receipt, proof: pr, network: pr.network, tx: pr.tx, note: `proof from ${from}` };
  }
  const { hashes, bad } = A.receiptHashes(f.items);
  if (bad.length) throw new Error(`${file}: ${many(bad.length, 'receipt')} cannot be used (${bad.slice(0, 3).join(', ')})`);
  const meta = f.anchor || { network: null, payer: null, tx: args.tx || null };
  const root = hashes.length ? M.root(hashes).toString('hex') : null;
  if (f.anchor && root !== f.anchor.root) throw new Error(`${file} is damaged: its leaves do not give its root`);
  if (X !== root && !hashes.includes(X)) throw new Error(`this hash is neither the root nor a receipt in ${file}`);
  return of(hashes, meta, f.anchor ? `leaves from ${from}` : `root of all ${num(hashes.length)} receipts in ${from}`);
}

/** oberig anchor --check <receipt hash | root>: is this root in that memo, and who put it there when? */
async function check(args, { loadConfig, env, out, fetch, wait }) {
  const k = ui.colors(ui.useColor(out, env));
  const X = String(args.check === true ? '' : args.check).trim().toLowerCase();
  if (!A.isHex64(X)) throw new Error('usage: oberig anchor --check <receipt hash | root> [--tx <signature>] [--proof <file> | --receipts <file>]');
  const found = await locate(X, args, { port: loadConfig().port, fetch });
  const id = args.tx || found.tx;
  if (!id) throw new Error('which transaction holds the anchor? Pass --tx <signature>, or a file written by oberig anchor --send --out');
  if (!/^[1-9A-HJ-NP-Za-km-z]{64,90}$/.test(id)) throw new Error('--tx must be a Solana transaction signature');
  const net = cluster(args.network || found.network || 'mainnet', env);
  const c = await A.check({ rpc: connect(net, { fetch, wait }), id, root: found.root });
  const pr = found.proof && { ...found.proof, network: net.id, payer: c.payer, tx: id };
  if (c.ok && pr && c.count !== pr.size) Object.assign(c, { ok: false, reason: `its memo speaks of ${many(c.count, 'receipt')}, the proof of ${num(pr.size)}` });
  if (args.out && pr && c.ok) writeJson(args.out, pr);

  if (args.json) {
    out.write(JSON.stringify({ ok: c.ok, reason: c.reason, root: found.root, receipt: found.receipt, network: net.id, tx: id, explorer: net.explorer(id), payer: c.payer, slot: c.slot, time: c.time ? new Date(c.time).toISOString() : null, receipts: c.count, proof: pr }, null, 2) + '\n');
    return c.ok ? 0 : 1;
  }
  const L = ['', `  ${k.bold('OBERIG · anchor check')}`, ''];
  if (pr) L.push(row('receipt', pr.receipt), row('', `${k.gold('✓')} leaf ${num(pr.index + 1)} of ${num(pr.size)}: its proof (${pr.path.length} ${pr.path.length === 1 ? 'hash' : 'hashes'}) leads to the root`));
  L.push(row('root', found.root));
  if (found.note) L.push(row('', k.dim(found.note)));
  L.push(row('network', net.name), row('tx', id));
  if (c.payer) L.push(row('payer', c.payer));
  if (c.time) L.push(row('time', `${utc(c.time)} · slot ${num(c.slot)}`));
  L.push('');
  if (c.ok) L.push(`  ${k.gold('✓')} anchored: this root is in the memo, with ${many(c.count, 'receipt')}. The payer signed it`);
  else {
    L.push(`  ${k.red('✗')} not anchored there: ${c.reason}`);
    if (c.anchors.length && !pr) L.push(`  ${k.dim('If this is the hash of a receipt, add --proof or --receipts to show its place in the tree.')}`);
  }
  L.push('', `  ${k.dim('Read from the chain. Nothing was signed, sent or paid.')}`);
  if (args.out) L.push(`  ${k.dim(pr && c.ok ? `Proof written to ${args.out}. Anyone can check it with oberig anchor --check <receipt> --proof <file>.` : 'No proof written: --out saves one when the check of a receipt succeeds.')}`);
  out.write(L.join('\n') + '\n\n');
  return c.ok ? 0 : 1;
}

module.exports = { anchor };
