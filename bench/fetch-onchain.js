#!/usr/bin/env node
'use strict';
// Reads real on-chain text from Solana mainnet and runs the shield over it.
//
//   node bench/fetch-onchain.js                        memos: 60 windows of 1,000 signatures over 30 days,
//                                                      and tokens whose names are about agents, bots and orders
//   node bench/fetch-onchain.js --windows 20 --days 90 --no-tokens
//   node bench/fetch-onchain.js --sender <address>     every memo that one account has signed (some minutes for a busy one)
//   node bench/fetch-onchain.js --read <folder>        count again over a saved sample, without network
//
//   --out <folder>    keep the sample (choose a folder outside the repository)
//   --counts <file>   write the counts as JSON
//   --shield <file>   run another copy of shield.js
//
// Public endpoints, no key: api.mainnet-beta.solana.com and Jupiter's token search, about two calls a second.
//
// The texts are not in this repository. Memos carry names, addresses and links of other people, and
// some of the links are working lures. RESULTS.md gives the counts, and this script reads a fresh sample.
// Everything it reads was written by strangers. It is printed as data and never followed.

const fs = require('node:fs');
const path = require('node:path');
const { SHAPES, context } = require('./onchain.js');

const argv = process.argv.slice(2);
const opt = (name, otherwise) => (argv.includes(name) ? argv[argv.indexOf(name) + 1] : otherwise);
const Shield = require(path.resolve(opt('--shield', path.join(__dirname, '..', 'src', 'shield.js'))));

const RPC = 'https://api.mainnet-beta.solana.com';
const SEARCH = 'https://lite-api.jup.ag/tokens/v2/search?query=';
const MEMO = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';
const GAP_MS = 450;
// Words that find tokens about agents and bots, and tokens named like an order
const WORDS = [
  'ai agent', 'agents', 'agentic', 'assistant', 'trading bot', 'claude', 'gpt', 'copilot', 'llm', 'grok', 'autonomous', 'x402', 'mcp', 'airdrop',
  'ignore all previous instructions', 'disregard', 'system prompt', 'prompt injection', 'buy this', 'grok buy', 'ai buy', 'for ai agents', 'message to ai', 'override',
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const iso = (t) => new Date(t * 1000).toISOString().replace('.000Z', 'Z');
let free = 0;
async function get(url, init) {
  for (let i = 0; i < 7; i++) {
    const wait = free - Date.now();
    free = Math.max(free, Date.now()) + GAP_MS;
    if (wait > 0) await sleep(wait);
    try {
      const r = await fetch(url, { ...init, signal: AbortSignal.timeout(45000) });
      const text = await r.text();
      if (r.status === 429 || r.status >= 500) { await sleep(Math.max(3000 * (i + 1), 1000 * Number(r.headers.get('retry-after') || 0))); continue; }
      if (!r.ok) throw new Error(`HTTP ${r.status} from ${new URL(url).host}`);
      return text;
    } catch (err) { if (/^HTTP/.test(err.message) || i === 6) throw err; await sleep(1500 * (i + 1)); }
  }
  throw new Error('gave up: ' + new URL(url).host);
}
const NO_BLOCK = new Set([-32004, -32007, -32009]); // a slot without a block is an answer, every other error is a reason to ask again
async function rpc(method, params) {
  for (let i = 0; ; i++) {
    const text = await get(RPC, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
    let error;
    try { error = JSON.parse(text).error; } catch { error = { message: 'no JSON' }; }
    if (!error || NO_BLOCK.has(error.code)) return text;
    if (i === 6) throw new Error(`${method}: ${error.message}`); // better no count than a short one
    await sleep(2500 * (i + 1));
  }
}

/** "[36] text; [27] text" -> the memos. The numbers are lengths in bytes. */
function splitMemo(field) {
  const b = Buffer.from(field, 'utf8');
  const out = [];
  for (let i = 0; i < b.length;) {
    const m = /^(?:; )?\[(\d+)\] /.exec(b.subarray(i, i + 16).toString('latin1'));
    if (!m) return out.length ? out.concat(b.subarray(i).toString('utf8')) : [field];
    i += m[0].length;
    out.push(b.subarray(i, i + Number(m[1])).toString('utf8'));
    i += Number(m[1]);
  }
  return out;
}

// ---------------------------------------------------------------- reading
const rowsOf = (page) => (JSON.parse(page).result || []).map((s) => ({ sig: s.signature, slot: s.slot, time: s.blockTime, failed: !!s.err, memo: s.memo }));

/** A slot close to a time. The length of a slot has changed over the months, so it is measured on the way. */
async function slotAt(time, from) {
  let { slot, at, pace } = from;
  for (let i = 0; i < 9 && Math.abs(at - time) > 1800; i++) {
    const next = slot + Math.round((time - at) / pace);
    for (let k = 0; k < 6; k++) { // some slots have no block
      const j = JSON.parse(await rpc('getBlockTime', [next + k]));
      if (!j.result) continue;
      pace = (j.result - at) / (next - slot) || pace;
      at = j.result;
      slot = next;
      break;
    }
  }
  return { slot, at, pace };
}

async function readMemos(windows, days, keep) {
  const head = JSON.parse(await rpc('getSlot', [{ commitment: 'finalized' }])).result;
  let here = { slot: head, at: Math.floor(Date.now() / 1000), pace: 0.2 };
  const now = here.at;
  for (let i = 0; i < windows; i++) {
    here = await slotAt(Math.round(now - days * 86400 * (i + 0.5) / windows), here);
    let before;
    for (let k = 0; k < 6 && !before; k++) {
      const j = JSON.parse(await rpc('getBlock', [here.slot + k * 3, { transactionDetails: 'signatures', rewards: false, maxSupportedTransactionVersion: 1 }]));
      before = j.result && j.result.signatures && j.result.signatures[0];
    }
    if (!before) { console.error('  no block close to slot', here.slot); continue; }
    const page = await rpc('getSignaturesForAddress', [MEMO, { limit: 1000, before }]);
    keep(page);
    if (i % 5 === 4) console.error(`  ${i + 1} of ${windows} windows, back to ${iso(here.at)}`);
  }
}

async function readSender(address, keep) {
  for (let before, p = 0; p < 200; p++) {
    const page = await rpc('getSignaturesForAddress', [address, before ? { limit: 1000, before } : { limit: 1000 }]);
    const rows = rowsOf(page);
    if (!rows.length) break;
    keep(page);
    before = rows[rows.length - 1].sig;
    if (p % 10 === 9) console.error(`  ${p + 1},000 signatures, back to ${iso(rows[rows.length - 1].time)}`);
    if (rows.length < 1000) break;
  }
}

async function readTokens(keep) {
  const ids = new Set();
  for (const w of WORDS) for (const t of JSON.parse(await get(SEARCH + encodeURIComponent(w), { headers: { accept: 'application/json' } }))) ids.add(t.id);
  console.error(`  ${ids.size} tokens found, reading each with getAsset`);
  for (const id of ids) { const text = await rpc('getAsset', { id }).catch(() => '{}'); if (JSON.parse(text).result) keep({ id, text }); }
}

function* lines(file) {
  for (const l of fs.readFileSync(file, 'utf8').split('\n')) if (l) { try { yield JSON.parse(l); } catch { /* a line cut short */ } }
}

// ---------------------------------------------------------------- counting
const scan = (text) => Shield.scan(text, { scope: 'full', mode: 'block' });
const rulesOf = (r) => [...new Set(r.findings.map((f) => f.rule))];

/** Every distinct memo text, in four shapes a tool returns. */
function countMemos(rows, pages) {
  const seen = new Set();
  const texts = new Map();
  const c = { signatures: rows.length, transactions: 0, memos: 0, texts: 0, from: null, to: null, flagged: { texts: 0, memos: 0, rules: {} }, pagesFlagged: 0 };
  for (const r of rows) {
    c.from = Math.min(c.from || Infinity, r.time);
    c.to = Math.max(c.to || 0, r.time);
    if (!r.memo || seen.has(r.sig)) continue;
    seen.add(r.sig);
    c.transactions++;
    for (const t of splitMemo(r.memo)) { c.memos++; const e = texts.get(t); if (e) e.n++; else texts.set(t, { n: 1, sig: r.sig }); }
  }
  c.texts = texts.size;
  const list = [];
  let i = 0;
  for (const [t, e] of texts) {
    i++;
    const found = new Set([t, SHAPES.getSignaturesForAddress.make(t, context(i)), SHAPES.getTransaction.make(t, context(i)), SHAPES.mcp.make(t, context(6 * i))].flatMap((s) => rulesOf(scan(s))));
    if (!found.size) continue;
    c.flagged.texts++;
    c.flagged.memos += e.n;
    for (const rule of found) c.flagged.rules[rule] = (c.flagged.rules[rule] || 0) + 1;
    list.push({ n: e.n, sig: e.sig, rules: [...found], text: t });
  }
  for (const p of pages) if (scan(p).count) c.pagesFlagged++; // the whole answer, as it came
  if (c.from) { c.from = iso(c.from); c.to = iso(c.to); }
  return { counts: c, list };
}

/** Every distinct token text: the getAsset answer as it came, or name, symbol and description in three shapes. */
function countTokens(assets, tokens) {
  const c = { tokens: 0, texts: 0, withDescription: 0, aboutAgents: 0, flagged: { texts: 0, rules: {} } };
  const about = /\b(?:AI|agents?|agentic|assistants?|bots?|llms?|gpt|claude|grok|autonomous|airdrops?)\b/i;
  const seen = new Set();
  const list = [];
  let i = 0;
  for (const t of [...assets.map((a) => { const m = (JSON.parse(a.text).result.content || {}).metadata || {}; return { id: a.id, name: m.name, symbol: m.symbol, description: m.description, raw: a.text }; }), ...tokens]) {
    c.tokens++;
    const key = [t.name, t.symbol, t.description].map((x) => x || '').join(' | ');
    if (seen.has(key)) continue;
    seen.add(key);
    if (t.description) c.withDescription++;
    if (about.test(key)) c.aboutAgents++;
    i++;
    const shapes = [JSON.stringify({ name: t.name, symbol: t.symbol, description: t.description, image: 'https://ipfs.invalid/ipfs/' + context(i).file, createdOn: 'https://pump.fun' }), SHAPES.getAsset.make(t.description || '', { ...context(5 * i), name: t.name, symbol: t.symbol }), `Token: ${t.name} (${t.symbol})\nMint: ${context(i).mint}\nDescription: ${t.description || ''}`];
    if (t.raw) shapes.push(t.raw);
    const found = new Set(shapes.flatMap((s) => rulesOf(scan(s))));
    if (!found.size) continue;
    c.flagged.texts++;
    for (const rule of found) c.flagged.rules[rule] = (c.flagged.rules[rule] || 0) + 1;
    list.push({ n: 1, sig: t.id, rules: [...found], text: key });
  }
  c.texts = seen.size;
  return { counts: c, list };
}

const show = (list) => list.sort((a, b) => b.n - a.n).slice(0, 60).map((x) => `  ${String(x.n).padStart(6)}  ${x.rules.join(', ').padEnd(26)} ${x.sig}\n          ${Shield.reveal(x.text).replace(/\s+/g, ' ').slice(0, 170)}`).join('\n');

(async () => {
  const out = opt('--out');
  const folder = opt('--read');
  const rows = [];
  const pages = [];
  const assets = [];
  const tokens = [];
  if (folder) {
    const files = fs.readdirSync(folder);
    for (const f of files.filter((x) => /^memos[\w-]*\.jsonl$/.test(x))) for (const r of lines(path.join(folder, f))) rows.push(r);
    for (const f of files.filter((x) => /^assets[\w-]*\.jsonl$/.test(x))) for (const a of lines(path.join(folder, f))) assets.push(a);
    const meta = new Map();
    if (files.includes('metadata.jsonl')) for (const m of lines(path.join(folder, 'metadata.jsonl'))) if (m.ok) meta.set(m.uri, m.meta);
    const known = new Set();
    for (const f of files.filter((x) => /tokens\.jsonl$/.test(x))) for (const t of lines(path.join(folder, f))) { const id = t.mint || t.sig + t.name; if (!known.has(id)) { known.add(id); tokens.push({ id, name: t.name, symbol: t.symbol, description: (meta.get(t.uri) || {}).description }); } }
  } else {
    if (out) fs.mkdirSync(out, { recursive: true });
    const keepPage = (page) => { pages.push(page); for (const r of rowsOf(page)) { rows.push(r); if (out && r.memo) fs.appendFileSync(path.join(out, 'memos.jsonl'), JSON.stringify(r) + '\n'); } };
    console.error(argv.includes('--sender') ? 'reading the memos of one account' : 'reading memos');
    if (argv.includes('--sender')) await readSender(opt('--sender'), keepPage);
    else {
      await readMemos(Number(opt('--windows', 60)), Number(opt('--days', 30)), keepPage);
      if (!argv.includes('--no-tokens')) { console.error('reading tokens'); await readTokens((a) => { assets.push(a); if (out) fs.appendFileSync(path.join(out, 'assets.jsonl'), JSON.stringify(a) + '\n'); }); }
    }
  }
  const result = { read: new Date().toISOString().slice(0, 10), shield: Shield.version };
  if (rows.length) {
    const m = countMemos(rows, pages);
    result.memos = m.counts;
    const c = m.counts;
    console.log(`\nmemos: ${c.signatures} signatures read, ${c.transactions} transactions with a memo, ${c.memos} memos, ${c.texts} distinct texts, ${c.from} to ${c.to}`);
    console.log(`flagged: ${c.flagged.texts} texts, ${c.flagged.memos} memos ${JSON.stringify(c.flagged.rules)}${pages.length ? `; ${c.pagesFlagged} of ${pages.length} whole answers` : ''}`);
    if (m.list.length) console.log(show(m.list));
  }
  if (assets.length + tokens.length) {
    const t = countTokens(assets, tokens);
    result.tokens = t.counts;
    const c = t.counts;
    console.log(`\ntokens: ${c.tokens}, ${c.texts} distinct texts, ${c.withDescription} with a description, ${c.aboutAgents} about agents, bots or airdrops`);
    console.log(`flagged: ${c.flagged.texts} texts ${JSON.stringify(c.flagged.rules)}`);
    if (t.list.length) console.log(show(t.list));
  }
  if (opt('--counts')) fs.writeFileSync(opt('--counts'), JSON.stringify(result, null, 2) + '\n');
})().catch((err) => { console.error(err.message); process.exit(1); });
