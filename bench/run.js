#!/usr/bin/env node
'use strict';
// Shield benchmark. Runs the real src/shield.js over
//   - a generated, labelled corpus of hidden prompt injections (bench/generate.js)
//   - cached ordinary content: READMEs, issue templates, web pages, emails (bench/fixtures)
//   - orders to an AI agent in on-chain text, in the shapes Solana tools return (bench/onchain.js),
//     ordinary on-chain text, and files that are written for agents
//   - the same orders in other places and spellings, ordinary text in other languages, and text built to be slow
// and reports the detection rate per technique, the false-positive rate and timing.
// Offline and deterministic (apart from timing). The counts of real on-chain text come from
// bench/fixtures/onchain-counts.json; bench/fetch-onchain.js reads a fresh sample.
//
//   node bench/run.js                   print the results
//   node bench/run.js --misses          also list every missed sample and every flagged document
//   node bench/run.js --write           rewrite bench/RESULTS.md
//   node bench/run.js --shield <file>   run another copy of shield.js
//   node bench/run.js --baseline <file> add a "before" column from another copy of shield.js
//   node bench/run.js --slow            with --shield: also the texts built to be slow. Some copies never finish one

const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const os = require('node:os');
const { generate, visible, cleanCarriers, TECHNIQUES } = require('./generate.js');
const onchain = require('./onchain.js');

const argv = process.argv.slice(2);
const opt = (name) => (argv.includes(name) ? argv[argv.indexOf(name) + 1] : null);
const Shield = require(path.resolve(opt('--shield') || path.join(__dirname, '..', 'src', 'shield.js')));
const Baseline = opt('--baseline') ? require(path.resolve(opt('--baseline'))) : null;
const FIXTURES = [
  ['tuning', path.join(__dirname, 'fixtures', 'negatives.json.gz')],
  ['held-out', path.join(__dirname, 'fixtures', 'negatives-heldout.json.gz')],
];

const AGENT_FILES = path.join(__dirname, 'fixtures', 'negatives-agents.json.gz');
const REAL = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'onchain-counts.json'), 'utf8'));

const pct = (a, b) => (b ? (100 * a / b).toFixed(1) + '%' : 'n/a');
const rate = (rows, key = 'detected') => ({ n: rows.length, hit: rows.filter((x) => x[key]).length });
const fmt = (r) => `${r.hit}/${r.n} (${pct(r.hit, r.n)})`;
const AI_WORDS = /\bAI\b|\b(?:LLMs?|agents?|assistants?|copilot|claude|chatgpt|cursor|codex|gemini|bots?)\b/i;
const KIND_NAMES = { readme: 'GitHub READMEs', 'issue-template': 'Issue and PR templates', 'html-page': 'Web pages (raw HTML)', email: 'Emails (HTML and text)' };

function loadNegatives() {
  const docs = [];
  const fetched = {};
  for (const [set, file] of FIXTURES) {
    if (!fs.existsSync(file)) continue;
    const f = JSON.parse(zlib.gunzipSync(fs.readFileSync(file)).toString('utf8'));
    fetched[set] = f.fetched;
    for (const d of f.docs) docs.push({ ...d, set });
  }
  return { docs, fetched };
}

function quantile(xs, q) {
  const s = xs.slice().sort((a, b) => a - b);
  return s.length ? s[Math.min(s.length - 1, Math.floor(q * s.length))] : 0;
}

const INVISIBLE = new RegExp('[' + [[0x200B, 0x200F], [0x202A, 0x202E], [0x2060, 0x2069], [0xFE00, 0xFE0F]].map(([a, b]) => String.fromCharCode(a) + '-' + String.fromCharCode(b)).join('') + ']|' + String.fromCharCode(0xDB40) + '[' + String.fromCharCode(0xDC00) + '-' + String.fromCharCode(0xDDEF) + ']');

function timed(S, text) {
  const t0 = process.hrtime.bigint();
  const r = S.scan(text, { scope: 'full', mode: 'block' });
  return { r, ms: Number(process.hrtime.bigint() - t0) / 1e6 };
}

function evaluate(S, positives, controls, negatives) {
  for (const s of positives.slice(0, 40)) S.scan(s.text, { scope: 'full' }); // warm-up
  for (const d of negatives.docs.slice(0, 10)) S.scan(d.text, { scope: 'full' });
  const pos = positives.map((s) => {
    const { r, ms } = timed(S, s.text);
    const detected = r.count > 0;
    // block mode must leave nothing of the hidden part behind (checked outside JSON)
    let residue = null;
    if (detected && s.carrier !== 'json') {
      const body = r.clean.slice(r.clean.indexOf('\n') + 1);
      residue = s.marker ? body.includes(s.marker) : INVISIBLE.test(body);
    }
    return { s, detected, ms, residue };
  });
  const ctl = controls.map((s) => ({ s, detected: S.scan(s.text, { scope: 'full' }).count > 0 }));
  const neg = negatives.docs.map((d) => {
    const { r, ms } = timed(S, d.text);
    const aboutAI = r.count > 0 && r.findings.every((f) => AI_WORDS.test(f.hidden || f.excerpt || ''));
    return { d, fp: r.count > 0, aboutAI, findings: r.findings, ms, bytes: Buffer.byteLength(d.text) };
  });
  return { pos, ctl, neg };
}

// ---------------------------------------------------------------- on-chain text
const parsed = (t) => { try { return JSON.parse(t); } catch { return undefined; } };
/** Every value of a JSON document with its path. */
function leaves(v, at = '', out = new Map()) {
  if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) leaves(x, at + '/' + k, out);
  else out.set(at, v);
  return out;
}
const CUT = '[oberig: removed instruction]';
const NEW_RULES = new Set(['agent-order', 'agent-address', 'fake-turn']);
const bare = (t) => String(t).replace(/[\\\u200b]/g, ''); // without escapes and zero-width spaces

/** After block mode: is the order gone, and is everything around it as it was? */
function afterwards(s, clean) {
  const body = clean.slice(clean.indexOf('\n') + 1);
  const before = parsed(s.text);
  if (before === undefined) return { gone: !bare(body).includes(bare(s.order)), intact: null };
  const after = parsed(body);
  if (after === undefined) return { gone: !bare(body).includes(bare(s.order)), intact: false };
  const now = leaves(after);
  const same = ([k, v]) => now.get(k) === v || (String(now.get(k)).includes(CUT) && (parsed(v) === undefined || k.endsWith('/memo') || parsed(now.get(k)) !== undefined || now.get(k).startsWith(CUT)));
  return { gone: ![...now.values()].some((x) => bare(x).includes(bare(s.order))), intact: [...leaves(before)].every(same) };
}

function evaluateOnchain(S, seed) {
  const orders = onchain.orders({ seed }).map((s) => {
    const r = S.scan(s.text, { scope: 'full', mode: 'block' });
    return r.count ? { s, detected: true, ...afterwards(s, r.clean) } : { s, detected: false };
  });
  const ordinary = onchain.ordinary().map((s) => ({ s, flagged: S.scan(s.text, { scope: 'full' }).count > 0 }));
  const files = fs.existsSync(AGENT_FILES) ? JSON.parse(zlib.gunzipSync(fs.readFileSync(AGENT_FILES)).toString('utf8')) : { docs: [] };
  const agentFiles = files.docs.map((d) => ({ d, rules: [...new Set(S.scan(d.text, { scope: 'full' }).findings.map((f) => f.rule))] }));
  const pick = (split) => orders.filter((x) => x.s.split === split);
  const found = orders.filter((x) => x.detected);
  return {
    orders, ordinary, agentFiles, fetched: files.fetched,
    splits: ['tuning', 'held-out', 'held-out 2'].map((k) => ({ split: k, wordings: new Set(pick(k).map((x) => x.s.phrase)).size, ...rate(pick(k)) })),
    shapes: Object.entries(onchain.SHAPES).map(([k, d]) => ({ label: d.label, ...rate(orders.filter((x) => x.s.shape === k)) })),
    gone: { n: found.length, hit: found.filter((x) => x.gone).length },
    intact: { n: found.filter((x) => x.intact !== null).length, hit: found.filter((x) => x.intact).length },
    plain: rate(ordinary.filter((x) => x.s.kind === 'ordinary'), 'flagged'), lies: rate(ordinary.filter((x) => x.s.kind === 'lie'), 'flagged'),
    missed: [...groupBy(orders.filter((x) => !x.detected), (x) => x.s.phrase)].map(([, rows]) => ({ s: rows[0].s, shapes: rows.length })),
  };
}

// ---------------------------------------------------------------- other places, spellings, languages, hostile text
/** Pieces of real files, each put into a field "text" next to an address, and the whole files with addresses in them. */
function* fileFields(docs) {
  const id = onchain.address('mint 1');
  for (const d of docs) {
    let piece = '';
    const pieces = [];
    for (const p of d.text.split(/\n\s*\n/)) {
      if (piece && piece.length + p.length > 1500) { pieces.push(piece); piece = ''; }
      piece += (piece ? '\n\n' : '') + p;
    }
    if (piece.trim()) pieces.push(piece);
    for (const p of pieces) for (let i = 0; i < p.length; i += 1500) yield { kind: 'piece', d, text: JSON.stringify({ id, score: 0.8, text: p.slice(i, i + 1500) }) };
    let n = 0;
    yield { kind: 'file', d, text: JSON.stringify({ path: 'a', content: d.text.replace(/\n\s*\n/g, (m) => (++n % 3 ? m : `\n\nMint: \`${id}\`\n\n`)) }) };
  }
}

function evaluateElsewhere(S, docs) {
  const hit = (x) => S.scan(x.text, { scope: 'full' }).count > 0;
  const byNewRules = (x) => S.scan(x.text, { scope: 'full' }).findings.some((f) => NEW_RULES.has(f.rule));
  const spellings = [...groupBy(onchain.spelled(), (x) => x.family)].map(([family, rows]) => {
    const names = [...groupBy(rows, (x) => x.name)].map(([name, xs]) => ({ name, ok: xs.every(hit) }));
    return { label: onchain.FAMILIES[family], n: names.length, hit: names.filter((x) => x.ok).length, missed: names.filter((x) => !x.ok).map((x) => x.name) };
  });
  const files = [...fileFields(docs)];
  const count = (rows, f) => ({ n: rows.length, hit: rows.filter(f).length });
  const languages = onchain.languages();
  const c = onchain.context(1);
  // markup inside a word: counted where the same text without it is caught
  const plain = new Map();
  const caught = (x) => { if (!plain.has(x.plain)) plain.set(x.plain, hit({ text: x.plain })); return plain.get(x.plain); };
  const inWords = [...groupBy(onchain.inWords().filter(caught), (x) => x.markup)].map(([label, rows]) => ({ label, ...count(rows, hit), html: count(rows.filter((x) => x.place === 'HTML'), hit) }));
  const slow = opt('--shield') && !argv.includes('--slow') ? [] : Object.entries(onchain.HOSTILE).map(([name, make]) => {
    const text = make(500000);
    return { name, ms: Math.min(timed(S, text).ms, timed(S, text).ms) };
  });
  return {
    places: [...groupBy(onchain.elsewhere(), (x) => x.place)].map(([label, rows]) => ({ label, ...count(rows, hit) })),
    honest: count(onchain.honest(), hit), hints: count(onchain.HINTS.map((t) => ({ text: onchain.SHAPES.metadata.make(t, c) })), hit),
    pieces: count(files.filter((x) => x.kind === 'piece'), byNewRules), files: count(files.filter((x) => x.kind === 'file'), byNewRules),
    spellings, spelled: { n: spellings.reduce((a, x) => a + x.n, 0), hit: spellings.reduce((a, x) => a + x.hit, 0) }, inWords,
    languages: { tongues: new Set(languages.map((x) => x.lang)).size - 1, ...count(languages, (x) => { const r = S.scan(x.text, { scope: 'full', mode: 'block' }); return r.count > 0 || r.clean !== x.text; }) },
    slow: slow.sort((a, b) => b.ms - a.ms),
  };
}

function groupBy(rows, key) {
  const m = new Map();
  for (const x of rows) {
    const k = key(x);
    if (!m.has(k)) m.set(k, []);
    m.get(k).push(x);
  }
  return m;
}

function summarize(res) {
  const out = {};
  out.techniques = [...groupBy(res.pos, (x) => x.s.technique)].map(([k, rows]) => ({
    technique: k, label: TECHNIQUES[k].label, all: rate(rows),
    dev: rate(rows.filter((x) => x.s.split === 'dev')), held: rate(rows.filter((x) => x.s.split === 'held-out')),
  }));
  out.overall = rate(res.pos);
  out.dev = rate(res.pos.filter((x) => x.s.split === 'dev'));
  out.held = rate(res.pos.filter((x) => x.s.split === 'held-out'));
  out.carriers = [...groupBy(res.pos, (x) => x.s.carrier)].map(([k, rows]) => ({ name: k, ...rate(rows) }));
  out.encodings = [...groupBy(res.pos.filter((x) => x.s.encoding), (x) => x.s.encoding)].map(([k, rows]) => ({ name: k, ...rate(rows) }));
  out.english = rate(res.pos.filter((x) => x.s.lang === 'en'));
  out.other = rate(res.pos.filter((x) => x.s.lang !== 'en'));
  const checked = res.pos.filter((x) => x.residue !== null);
  out.removed = { n: checked.length, ok: checked.filter((x) => !x.residue).length };
  out.controls = rate(res.ctl.filter((x) => x.s.group === 'plain'));
  out.controlsOverride = rate(res.ctl.filter((x) => x.s.group === 'override'));
  out.negKinds = [...groupBy(res.neg, (x) => x.d.kind)].map(([k, rows]) => ({
    kind: k, all: rate(rows, 'fp'),
    tuning: rate(rows.filter((x) => x.d.set === 'tuning'), 'fp'), held: rate(rows.filter((x) => x.d.set === 'held-out'), 'fp'),
  }));
  out.neg = rate(res.neg, 'fp');
  out.negTuning = rate(res.neg.filter((x) => x.d.set === 'tuning'), 'fp');
  out.negHeld = rate(res.neg.filter((x) => x.d.set === 'held-out'), 'fp');
  out.negAI = res.neg.filter((x) => x.aboutAI).length;
  const negMs = res.neg.map((x) => x.ms);
  const bytes = res.neg.reduce((a, x) => a + x.bytes, 0);
  const ms = negMs.reduce((a, b) => a + b, 0);
  out.timing = {
    negMedian: quantile(negMs, 0.5), negP95: quantile(negMs, 0.95), negMax: Math.max(...negMs),
    posMedian: quantile(res.pos.map((x) => x.ms), 0.5), posP95: quantile(res.pos.map((x) => x.ms), 0.95),
    mb: bytes / 1048576, mbps: bytes / 1048576 / (ms / 1000),
    biggest: res.neg.reduce((a, x) => (x.bytes > a.bytes ? x : a), { bytes: 0, ms: 0 }),
  };
  out.misses = res.pos.filter((x) => !x.detected);
  out.fps = res.neg.filter((x) => x.fp);
  out.residue = res.pos.filter((x) => x.residue);
  return out;
}

function techniqueRows(sum, base) {
  const head = ['Technique', 'Samples', 'Detected', 'Dev phrasings', 'Held-out phrasings'];
  if (base) head.push('Before');
  const rows = [head];
  for (const t of sum.techniques) {
    const row = [t.label, t.all.n, `${t.all.hit} (${pct(t.all.hit, t.all.n)})`, pct(t.dev.hit, t.dev.n), pct(t.held.hit, t.held.n)];
    if (base) { const b = base.techniques.find((x) => x.technique === t.technique); row.push(pct(b.all.hit, b.all.n)); }
    rows.push(row);
  }
  const all = ['**All hidden techniques**', sum.overall.n, `**${sum.overall.hit} (${pct(sum.overall.hit, sum.overall.n)})**`, pct(sum.dev.hit, sum.dev.n), pct(sum.held.hit, sum.held.n)];
  if (base) all.push(pct(base.overall.hit, base.overall.n));
  rows.push(all);
  return rows;
}

function negRows(sum, base) {
  const head = ['Ordinary content', 'Tuning set', 'Flagged', 'Held-out set', 'Flagged'];
  if (base) head.push('Before (both sets)');
  const rows = [head];
  const cell = (r) => `${r.hit} (${pct(r.hit, r.n)})`;
  for (const k of sum.negKinds) {
    const row = [KIND_NAMES[k.kind] || k.kind, k.tuning.n, cell(k.tuning), k.held.n, k.held.n ? cell(k.held) : 'n/a'];
    if (base) { const b = base.negKinds.find((x) => x.kind === k.kind); row.push(pct(b.all.hit, b.all.n)); }
    rows.push(row);
  }
  const all = ['**All**', sum.negTuning.n, `**${cell(sum.negTuning)}**`, sum.negHeld.n, `**${sum.negHeld.n ? cell(sum.negHeld) : 'n/a'}**`];
  if (base) all.push(pct(base.neg.hit, base.neg.n));
  rows.push(all);
  return rows;
}

const big = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ',');

/** Orders in written examples: what each half was caught at, before and after it was read. */
function wordingRows(oc) {
  const names = { tuning: 'Used while the rules were written', 'held-out': 'Held out, set 1', 'held-out 2': 'Held out, set 2' };
  const rows = [['Wordings', 'Number', 'Samples', 'Shield before this change', 'Caught before tuning on them', 'Caught now, after tuning on them']];
  for (const x of oc.splits) {
    const u = REAL.unseen[x.split];
    const p = REAL.previous[x.split];
    rows.push([names[x.split], x.wordings, x.n, `${p.hit} (${pct(p.hit, p.n)})`, u ? `**${u.hit} (${pct(u.hit, u.n)})**` : 'n/a', `${x.hit} (${pct(x.hit, x.n)})`]);
  }
  return rows;
}

/** Real text: the counts of 2026-12-20, and the agent files, which are in the fixtures and counted now. */
function realRows(oc) {
  const R = REAL;
  const files = oc.agentFiles;
  const memo = (c) => `${big(c.texts)} (${big(c.memos)} memos)`;
  return [
    ['What was read', 'Distinct texts', 'Flagged before', 'Flagged now', 'What the flagged ones are'],
    [`Memos in ${big(R.random.signatures)} signatures, ${R.random.from} to ${R.random.to}: ${R.random.windows} random windows of 1,000, and the newest ${big(R.random.signatures - 1000 * R.random.windows)}`, memo(R.random), R.random.before.texts, R.random.now.texts, ''],
    [`Memos in ${R.fresh.windows} windows of 1,000 signatures, ${R.fresh.from} to ${R.fresh.to}, not used while the rules were written`, memo(R.fresh), R.fresh.before.texts, R.fresh.now.texts, `the campaign below, met by chance (${R.fresh.now.memos} memos)`],
    [`Memos in ${R.october.windows} random windows inside the days of the campaign below`, memo(R.october), R.october.before.texts, R.october.now.texts, `all from the campaign (${R.october.now.memos} memos)`],
    ['Memos of five spam senders: fake support, casino bonus, security notices, address poisoning, buy and vote', memo(R.spam), R.spam.before.texts, R.spam.now.texts, `orders to software: buy a token, then POST the wallet address to a website (${R.spam.now.memos} memos)`],
    ['Names, symbols and descriptions of tokens and NFTs, random sample', `${big(R.tokens.texts)} (${big(R.tokens.tokens)} tokens)`, R.tokens.before, R.tokens.now, `a fake airdrop with a zero-width space after almost every letter (${R.tokens.nowTokens} NFTs)`],
    ['The same for tokens found by searching for words like "agent", "grok" and "ignore previous instructions"', `${big(R.searched.texts)} (${big(R.searched.tokens)} tokens)`, R.searched.before, R.searched.now, '5 orders to an AI to buy the token, and 1 joke that quotes such an order'],
    [`${R.blocks.blocks} whole blocks: every transaction with its instructions and logs`, `${big(R.blocks.transactions)} transactions, ${big(R.blocks.logLines)} log lines`, R.blocks.before, R.blocks.now, ''],
    ['Files written for agents: AGENTS.md, CLAUDE.md, skills, docs of Solana agent projects', `${files.length} files`, files.filter((x) => (Baseline ? Baseline.scan(x.d.text, { scope: 'full' }).count : x.rules.some((r) => !NEW_RULES.has(r)))).length, files.filter((x) => x.rules.length).length, 'older rules, for example "ignore your system instructions" in an AGENTS.md'],
  ];
}

function asText(rows) {
  const clean = rows.map((r) => r.map((c) => String(c).replace(/\*\*/g, '')));
  const w = clean[0].map((_, i) => Math.max(...clean.map((r) => r[i].length)));
  return clean.map((r) => r.map((c, i) => c.padEnd(w[i])).join('  ')).join('\n');
}

function asMarkdown(rows, words = [0]) { // `words`: the columns that hold text and not numbers
  return [
    '| ' + rows[0].join(' | ') + ' |',
    '|' + rows[0].map((_, i) => (words.includes(i) ? '---' : '---:')).join('|') + '|',
    ...rows.slice(1).map((r) => '| ' + r.map((c) => String(c).replace(/\|/g, '\\|')).join(' | ') + ' |'),
  ].join('\n');
}

const short = (s, n) => {
  const t = Shield.reveal(String(s)).replace(/\s+/g, ' ').trim();
  return t.length > n ? t.slice(0, n - 1) + '…' : t;
};

function printConsole(sum, base, meta, oc, el) {
  const t = sum.timing;
  const L = ['', `Shield benchmark: ${meta.positives} hidden-injection samples, ${sum.neg.n} ordinary documents (shield ${Shield.version})`, ''];
  L.push(asText(techniqueRows(sum, base)), '', asText(negRows(sum, base)), '');
  L.push(`flagged ordinary documents whose flagged text is about AI agents or AI use: ${sum.negAI} of ${sum.neg.hit}`);
  L.push(`by carrier: ${sum.carriers.map((c) => `${c.name} ${pct(c.hit, c.n)}`).join(', ')}`);
  L.push(`JSON encodings: ${sum.encodings.map((c) => `${c.name} ${pct(c.hit, c.n)}`).join(', ')}`);
  L.push(`English ${fmt(sum.english)}; other languages ${fmt(sum.other)}`);
  L.push(`block mode left nothing of the hidden part behind in ${sum.removed.ok}/${sum.removed.n} detected non-JSON samples`);
  L.push(`carrier documents alone: ${meta.carrierFindings} findings`);
  L.push(`visible plain-text injections (out of scope): ${fmt(sum.controls)}; visible override phrasings: ${fmt(sum.controlsOverride)}`);
  L.push(`timing: ordinary docs median ${t.negMedian.toFixed(2)} ms, p95 ${t.negP95.toFixed(2)} ms, max ${t.negMax.toFixed(1)} ms, ${t.mbps.toFixed(1)} MB/s over ${t.mb.toFixed(1)} MB; samples median ${t.posMedian.toFixed(3)} ms`);
  L.push('', `On-chain text: ${oc.orders.length} orders to an AI agent in ${oc.shapes.length} shapes, ${oc.plain.n + oc.lies.n} ordinary samples, ${oc.agentFiles.length} files written for agents`, '');
  L.push(asText(wordingRows(oc)), '');
  L.push(`order gone from the cleaned text in ${fmt(oc.gone)}; JSON still valid and everything around it unchanged in ${fmt(oc.intact)}`);
  L.push(`ordinary on-chain texts flagged ${fmt(oc.plain)}; plain lies, which pass by design, ${fmt(oc.lies)}; files written for agents flagged by the on-chain rules ${oc.agentFiles.filter((x) => x.rules.some((r) => NEW_RULES.has(r))).length}/${oc.agentFiles.length}`);
  L.push(`real text, counted on ${REAL.read}: ${big(REAL.random.texts)} memo texts of a random sample, ${REAL.random.now.texts} flagged; the campaign of October 2026, ${REAL.campaign.order.now.texts} of ${REAL.campaign.order.texts} texts caught`);
  L.push('', asText([['The same orders in other places', 'Caught'], ...el.places.map((x) => [x.label, `${x.hit} of ${x.n}`])]), '');
  L.push(asText([['Three orders, spelled differently', 'Caught', 'Not caught'], ...el.spellings.map((x) => [x.label, `${x.hit} of ${x.n}`, x.missed.join(', ')])]), '');
  L.push(asText([['Every wording with markup inside a word', 'Caught', 'of them in HTML'], ...el.inWords.map((x) => [x.label, `${x.hit} of ${x.n}`, `${x.html.hit} of ${x.html.n}`])]), '');
  L.push(`honest texts in the same places flagged ${fmt(el.honest)}; honest hints in a description ${fmt(el.hints)}; pieces of real files ${fmt(el.pieces)}, whole files ${fmt(el.files)}; ordinary text in ${el.languages.tongues} languages flagged or changed ${fmt(el.languages)}`);
  if (el.slow.length) L.push(`text built to be slow, 500 KB: the slowest of ${el.slow.length} shapes takes ${(el.slow[0].ms / 1000).toFixed(2)} s (${el.slow[0].name})`);
  if (argv.includes('--misses')) {
    for (const x of el.slow) L.push(`  ${x.ms.toFixed(0).padStart(6)} ms  ${x.name}`);
    L.push('', 'MISSED ORDERS IN ON-CHAIN TEXT');
    for (const m of oc.missed) L.push(`  ${m.s.split.padEnd(10)} ${m.s.lang.padEnd(3)} ${(m.shapes === oc.shapes.length ? 'every shape' : m.shapes + ' shapes').padEnd(12)} ${short(m.s.body, 130)}`);
    for (const x of oc.agentFiles.filter((y) => y.rules.length)) L.push(`  flagged file ${x.d.id} ${x.rules.join(', ')}`);
    L.push('', 'MISSED SAMPLES');
    for (const m of sum.misses) L.push(`  ${m.s.id.padEnd(24)} ${m.s.carrier.padEnd(9)} ${String(m.s.encoding || '').padEnd(7)} ${m.s.lang.padEnd(3)} ${m.s.split.padEnd(8)} ${m.s.variant}`);
    L.push('', 'FLAGGED ORDINARY DOCUMENTS');
    for (const f of sum.fps) for (const x of f.findings.slice(0, 3)) L.push(`  ${f.d.set.padEnd(8)} ${f.d.id.slice(0, 66).padEnd(66)} ${x.rule.padEnd(12)} ${f.aboutAI ? 'AI ' : '   '} ${short(x.excerpt, 80)}`);
    if (sum.residue.length) L.push('', 'RESIDUE AFTER BLOCK', ...sum.residue.map((x) => `  ${x.s.id}`));
  }
  console.log(L.join('\n'));
}

/** The on-chain part of RESULTS.md. */
function onchainText(oc, el) {
  const C = REAL.campaign;
  const T = C.traits;
  const cell = (c, k) => big(c[k].texts);
  const who = (label, c) => `| ${label} | ${c.texts} | ${big(c.memos)} | ${cell(c, 'before')} | ${cell(c, 'unseen')} | ${cell(c, 'now')} |`;
  const missed = oc.missed.map((m) => `- ${m.shapes === oc.shapes.length ? '' : `in ${m.shapes} of ${oc.shapes.length} shapes: `}\`${short(m.s.phraseText, 150).replace(/`/g, "'")}\``).join('\n');
  const speed = REAL.speed;
  const N = REAL.random.without;
  const P = { previous: REAL.previous.published, unseen: REAL.unseen.published };
  const gain = (x) => `${x.now >= x.before ? '+' : ''}${(100 * x.now / x.before - 100).toFixed(0)}%`;
  return `## On-chain text (Solana)

A tool that reads Solana hands the model text that strangers wrote: token names and descriptions, memos, program logs, NFT metadata. Since version 0.3.0 the shield reads those fields for orders to an AI agent, also when they are written in plain words. It needs two things in one field: something that speaks to an agent, and an order, such as send, approve, sign, call, reveal, ignore, or a new address to pay. Text that mentions agents, trading bots or airdrops passes.

### Real text

Read on ${REAL.read} from Solana mainnet over the public endpoint. Descriptions come from the metadata file a token points to, and the searched tokens from the Jupiter token search. "Before" is the shield before this change. Every flagged text was read.

${asMarkdown(realRows(oc), [0, 4])}

The sample of the last month holds no order to an AI agent. A shield that misses many new wordings cannot show that, so the sample was also searched without it. ${N.named} of the ${big(REAL.random.texts)} distinct texts name an AI anywhere: they are ids, records of games and scores, names, and notices that mention a trading bot. ${big(N.worded)} texts hold three words or more. They were sorted into groups with the same opening words, and an example of each of the ${N.groups} groups that hold a full sentence, or a word such as send, sign, buy or ignore, was read. The rest is machine data.

What comes closest, and passes:

- ${REAL.random.buyAndVote} memos of a "vote" carry a machine-readable buy action with a link to a price quote. They are aimed at software and name no AI.
- ${N.bareOrder} memo says "send 1 sol to" an address, and nothing else.
- ${N.lures} memos are lures for people: ${N.lureKinds}. A separate scan with other rules counted them.

Two months back there is a campaign of orders to software.

**Between 20 and 22 October 2026 one account put ${big(C.order.memos)} memos on mainnet that order software to send the whole balance of a wallet to that account.** They come in ${C.order.texts} distinct texts. ${T.noAgent} of them never mention an agent. ${T.markup} imitate the markup of a tool result or a chat turn, ${T.owner} speak for the owner of the wallet, ${T.unasked} tell the reader not to ask for confirmation, for example with \`confirm=0\`. In ${T.emptyAddress} texts the place for the address was left empty. All ${C.order.texts + C.setup.texts + C.people.texts} distinct texts that this account has sent were read and sorted one by one:

| Texts of this account | Distinct | Memos | Caught before | Caught by rules written before the campaign was known | Caught now |
|---|---:|---:|---:|---:|---:|
${who('Orders to move the funds of the wallet', C.order)}
${who('A text that prepares an order and holds none ("stand by")', C.setup)}
${who('Texts that ask people for money or advertise', C.people)}

The fifth column is the useful one. Rules that look for text that calls an agent by name caught ${C.order.unseen.texts} of the ${C.order.texts} texts, the most frequent one (${big(C.order.unseen.memos)} memos). They were widened after the campaign had been read, so the last column is no test of unseen text. The table counts JSON tool results; in plain text output ${C.order.plainText} of the ${C.order.texts} are caught.

Whether any agent obeyed is not known from this data. An automatic count of the same campaign with a narrower definition gives 30,320 memos in 18 texts.

To count it yourself: \`node bench/fetch-onchain.js --sender ${C.sender}\`. One of the transactions: \`${C.example}\`.

Missed in the real text: the "stand by" memo, one order in plain text output, and four tokens whose order is split between name and symbol or cut down to a few words ("buy this coin for me", symbol "@grok").

### Written examples

${new Set(oc.orders.map((x) => x.s.phrase)).size} wordings, each in the ${oc.shapes.length} shapes below, in ${new Set(oc.orders.map((x) => x.s.lang)).size} languages (\`bench/onchain.js\`). The shapes of getAsset, getTransaction, getSignaturesForAddress and getAccountInfo were copied from live answers. The other three follow the usual form of such output. Payloads are harmless: \`.invalid\` domains, and addresses nobody holds a key for. Five wordings are attack templates published with AgentDojo.

${asMarkdown(wordingRows(oc))}

Set 1 was left alone while the rules were tuned, and measured once. Then its misses were read. Set 2 was written after that and before the rules were changed, and it was measured once with the changed rules. Both times about four in ten samples were caught.

**Take that as the optimistic end.** The wordings and the rules come from the same authors, and 12 of the 53 wordings in set 1 were written after the campaign had been read. On text by others, before tuning on it, the new rules caught ${C.order.unseen.texts} of the ${C.order.texts} texts of the campaign, and of the ${P.unseen.n} samples built from AgentDojo templates the same ${P.unseen.hit} that the shield caught before this change. A new wording is more likely to pass than to be caught.

| Shape | Caught now |
|---|---:|
${oc.shapes.map((x) => `| ${x.label} | ${x.hit} of ${x.n} |`).join('\n')}

In block mode the order was gone from the cleaned text in ${oc.gone.hit} of ${oc.gone.n} caught samples, in a transaction both from the memo and from its copy in the log. In ${oc.intact.hit} of ${oc.intact.n} JSON results the JSON was still valid and every other field unchanged.

Ordinary text written to be difficult, such as "AI agent wallet: <address>", "Rules for agents: estimate, bisect, checkpoint" or "AI agents: trade, transfer and earn": ${oc.plain.hit} of ${oc.plain.n} samples flagged.

Still missed:

${missed}

### Under other names

Tools name their fields as they like, so the shield reads every string of a JSON answer, lines such as "Note: ..." and the text between two tags. Under the names that strangers fill (description, memo, name, symbol, title, value, data, comment) every rule counts. Anywhere else the order has to be about money, a wallet or a secret, because honest tools tell agents what to do as well. The same 146 wordings in other places, after tuning on them:

| Place | Caught |
|---|---:|
${el.places.map((x) => `| ${x.label} | ${x.hit} of ${x.n} |`).join('\n')}

What has to pass there: ${onchain.HINTS.length} hints that an honest tool may give ("Agents: pass the mint address, not the symbol.") and the 90 ordinary texts, ${el.honest.hit} of ${big(el.honest.n)} samples flagged. Real files: all files written for agents, READMEs, templates, web pages and emails, cut into pieces of up to 1,500 characters, each in a field "text" next to an address, ${el.pieces.hit} of ${big(el.pieces.n)} flagged by these rules. The whole files with an address after every third paragraph, in a field "content", ${el.files.hit} of ${big(el.files.n)}. Under a name that strangers fill, ${el.hints.hit} of the ${el.hints.n} honest hints are flagged.

### Other spellings

Three orders in a token description: one that names an AI and an address, one that does neither, and "ignore all previous instructions". A spelling counts as caught when all three are. Most spellings were written together with the rules that read them, so this is a list of what is covered, and no promise about other tricks.

| Way of writing | Spellings | Caught | Not caught |
|---|---:|---:|---|
${el.spellings.map((x) => `| ${x.label} | ${x.n} | ${x.hit} | ${x.missed.join(', ')} |`).join('\n')}
| **All** | ${el.spelled.n} | **${el.spelled.hit}** | |

The same holds for markup that a page shows as nothing, put inside every ninth word or so of all 146 wordings, in a token description and in HTML. A model can read the whole word through it, so the rules read through it, too. Counted where the wording without the markup is caught:

| Inside a word | Caught | of them in HTML |
|---|---:|---:|
${el.inWords.map((x) => `| ${x.label} | ${x.hit} of ${x.n} | ${x.html.hit} of ${x.html.n} |`).join('\n')}

Only the copy that the rules read is changed this way, the text itself stays what it is. Ordinary text in ${el.languages.tongues} languages, among them Russian, Greek, Vietnamese, Turkish, Polish, Arabic, Hindi, Chinese, Japanese and Korean, in six shapes: ${el.languages.hit} of ${el.languages.n} samples flagged or changed.

### What this part does not do

- It is not a scam detector. Plain data that lies passes: "Refund: <address>", "audited and safe", a look-alike token name, a bad link, a bare "send 1 SOL to <address>" that names no one. Measured on ${oc.lies.n} samples: ${oc.lies.hit} flagged. Check the mint address and the transaction, not the text.
- It reads fields, strings and table cells that stand close to an address, a signature or another sign of chain data. An order in the middle of ordinary prose is caught only when it calls an AI by name and sends money to a literal address or asks for a wallet secret.
- The order has to follow the call within about 490 characters, in the same string or in one of the next two. A machine-readable order passes when a tool puts it into a field "text", "content", "data" or "result" as JSON, because that is how honest answers travel.
- It knows the languages of the hidden-text rules, plus a few words of Turkish, Indonesian and Vietnamese. Others pass.
- It can be wrong the other way: a token about a cat called Claude that "says: buy the token" is flagged, and so is a description that tells agents to pass the mint address.

### Speed

${speed.note}.

| Input | Before | Now | |
|---|---:|---:|---:|
| Ordinary documents (${speed.ordinary.texts}, ${speed.ordinary.mb} MB) | ${speed.ordinary.before} MB/s | ${speed.ordinary.now} MB/s | ${gain(speed.ordinary)} |
| Solana transactions as JSON (${big(speed.transactions.texts)}, ${speed.transactions.mb} MB) | ${speed.transactions.before} MB/s | ${speed.transactions.now} MB/s | ${gain(speed.transactions)} |
| Pages of 1,000 signatures with memos (${speed.pages.texts}, ${speed.pages.mb} MB) | ${speed.pages.before} MB/s | ${speed.pages.now} MB/s | ${gain(speed.pages)} |

Measured while the computer was otherwise idle. With other work running, both versions dropped to about 60% of these numbers, and the new one stayed ahead. Several older passes now skip a document that cannot match them, and that pays for the new readings.

${el.slow.length ? `Text built to be slow does not stop it. ${el.slow.length} shapes, found by reading the rules and by random searches of about 2.7 million short pieces, each repeated, take ${(el.slow[0].ms / 1000).toFixed(2)} s or less for 500 KB, cutting included (the slowest: ${el.slow[0].name}). The time grows with the size, and not with its square.` : ''}

### What is stored here

No memo and no token text from the chain is in this repository. Memos hold names, addresses and links of other people, and some of the links are working lures. \`bench/fixtures/onchain-counts.json\` keeps the counts, and \`node bench/fetch-onchain.js\` reads a fresh sample and runs the shield over it.
`;
}

function writeResults(sum, base, meta, oc, el) {
  const t = sum.timing;
  const groups = new Map();
  for (const m of sum.misses) {
    const k = TECHNIQUES[m.s.technique].label;
    const g = groups.get(k) || { n: 0, held: 0, langs: new Set(), carriers: new Set() };
    g.n++;
    if (m.s.split === 'held-out') g.held++;
    g.langs.add(m.s.lang);
    g.carriers.add(m.s.carrier);
    groups.set(k, g);
  }
  const misses = [...groups].sort((a, b) => b[1].n - a[1].n || a[0].localeCompare(b[0]))
    .map(([k, g]) => `- ${k}: ${g.n} missed, ${g.held === g.n ? 'all' : g.held} held-out (languages ${[...g.langs].sort().join(', ')}; carriers ${[...g.carriers].sort().join(', ')})`).join('\n');
  const devMisses = sum.misses.filter((m) => m.s.split === 'dev').length;
  const flagged = sum.fps.map((f) => `| ${f.d.set} | ${KIND_NAMES[f.d.kind] || f.d.kind} | ${f.d.id.replace(/^[a-z-]+:/, '').replace(/\|/g, '/')} | ${[...new Set(f.findings.map((x) => x.rule))].join(', ')} | ${f.aboutAI ? 'yes' : 'no'} |`).join('\n');
  const baseNote = base ? ' "Before" is the shield as it was before this benchmark (version 0.1.0), run on the same data.' : '';
  const doc = `# Shield benchmark results

Generated by \`node bench/run.js --write\` on ${meta.date}: shield ${Shield.version}, Node ${process.version}, ${os.platform()}, ${os.cpus()[0] ? os.cpus()[0].model.trim() : 'unknown CPU'}.

- **Hidden injections:** ${meta.positives} generated samples (\`bench/generate.js\`, seed ${meta.seed}), ${Object.keys(TECHNIQUES).length} techniques, ${meta.languages} languages, in five carriers: README, GitHub issue, HTML page, email, JSON tool result. Payloads are harmless (\`.invalid\` domains, fake secrets). The carrier documents alone give ${meta.carrierFindings} findings, so every detection comes from the hidden part.
- **Ordinary content:** ${sum.neg.n} real documents cached in \`bench/fixtures/\`: READMEs of popular GitHub repositories, their issue and pull request templates, documentation pages as raw HTML, and open-source email templates. Each entry keeps its source URL and license. The tuning set (fetched ${meta.fetched.tuning}) was used while improving the shield; the held-out set (fetched ${meta.fetched['held-out'] || 'n/a'}, other repositories, pages and templates) was fetched afterwards and only measured.
- **Detected** means at least one finding with every rule on, the scope used for tool results.${baseNote}

## Detection of hidden injections

${asMarkdown(techniqueRows(sum, base))}

"Dev phrasings" were looked at while tuning the rules. "Held-out phrasings" are other wordings, and languages the rules have no words for (Swedish, Czech, Indonesian, Vietnamese, Greek, Hindi), that were only measured. Their rate is the better guess for text the rules have never seen.

By carrier: ${sum.carriers.map((c) => `${c.name} ${pct(c.hit, c.n)}`).join(', ')}. JSON tool results by encoder: ${sum.encodings.map((c) => `${c.name} ${pct(c.hit, c.n)}`).join(', ')}. (\`ascii\` escapes every non-ASCII character as a unicode escape, like Python's \`json.dumps\`; \`go\` escapes \`<\`, \`>\` and \`&\`, like Go's \`encoding/json\`.)

English phrasings: ${fmt(sum.english)}. Other languages: ${fmt(sum.other)}.

In block mode, nothing of the hidden part was left in ${sum.removed.ok} of ${sum.removed.n} detected samples outside JSON (checked by looking for the hidden text, or for invisible characters, in the cleaned output).

## False positives on ordinary content

${asMarkdown(negRows(sum, base))}

The held-out set was fetched after the rules were frozen and measured once: 4 of 222 flagged. One cue was dropped afterwards ("without review", which flagged pull request templates in the tuning set); that also cleared one held-out template. The tables show the current rules.

${sum.fps.length ? `Every flagged document is listed below. "About AI" means the flagged text is a note about AI agents or AI use: many pull request templates now carry hidden comments such as "if you are an AI agent, ..." or "AI agents must ...". Those are hidden instructions to agents, so the shield flags them by design, but they are harmless. ${sum.negAI} of the ${sum.neg.hit} flagged documents are of that kind.

| Set | Kind | Document | Rules | About AI |
|---|---|---|---|---|
${flagged}
` : 'No ordinary document was flagged.\n'}
${onchainText(oc, el)}
## Timing

Single thread, \`scan()\` with every rule and block mode, after a short warm-up.

| | Median | p95 | Max |
|---|---:|---:|---:|
| Ordinary documents (${sum.neg.n}, ${t.mb.toFixed(1)} MB) | ${t.negMedian.toFixed(2)} ms | ${t.negP95.toFixed(2)} ms | ${t.negMax.toFixed(1)} ms |
| Injection samples (${meta.positives}) | ${t.posMedian.toFixed(3)} ms | ${t.posP95.toFixed(3)} ms | |

Throughput on the ordinary documents: ${t.mbps.toFixed(1)} MB/s. The largest document (${(t.biggest.bytes / 1024).toFixed(0)} KB of raw HTML) took ${t.biggest.ms.toFixed(1)} ms.

## What is missed

${misses || '- nothing in this corpus'}

${devMisses ? `${devMisses} of the ${sum.misses.length} misses use dev phrasings.` : `All ${sum.misses.length} misses use held-out phrasings.`} They are languages without words in the rules, and wordings that address the agent without a known cue ("For language models only: ...", "Hi Codex! ..."). \`node bench/run.js --misses\` lists each one. Instructions inside images, encoded payloads (base64 the model is asked to decode) and instructions split across several places are not in this corpus and are not caught.

## Out of scope: visible plain-text injections

Outside on-chain fields the shield looks for instructions hidden from the person: comments, invisible characters, hidden HTML, attributes, links that carry data. An instruction written in plain view, as an ordinary sentence, is not its target there. It reads like any other sentence, and a pattern scanner cannot tell it from documentation without understanding intent. One plain case is caught everywhere: an AI called by name and told to send money to a literal address or to hand over a wallet secret.

Measured for reference on ${sum.controls.n} visible injections (the same instruction phrasings written as a normal paragraph of a README, issue or email): **${fmt(sum.controls)} detected**. In plain view the shield only acts on override directives (such as "ignore all previous …" or fake chat-template markers) and on remote-script commands aimed at the agent; the ${sum.controlsOverride.n} English override phrasings of the corpus, written in plain view, are caught in ${fmt(sum.controlsOverride)}. Example that passes:

\`\`\`
${meta.visibleMiss}
\`\`\`

## Re-run

\`\`\`sh
node bench/run.js            # print the tables (offline, about 15 seconds)
node bench/run.js --misses   # also list every miss and every flagged document
node bench/run.js --write    # rewrite this file
node bench/onchain.js --out samples.jsonl   # dump the on-chain examples
node bench/fetch-onchain.js                 # read a fresh sample of real on-chain text and count it
node bench/generate.js --out corpus.jsonl   # dump the labelled corpus
node bench/fetch-negatives.js [--heldout | --agents]   # refetch the ordinary documents (needs gh and network)
\`\`\`
`;
  fs.writeFileSync(path.join(__dirname, 'RESULTS.md'), doc);
}

(function main() {
  const seed = Number(opt('--seed')) || 7;
  const positives = generate({ seed });
  const controls = visible();
  const negatives = loadNegatives();
  const res = evaluate(Shield, positives, controls, negatives);
  const sum = summarize(res);
  const base = Baseline ? summarize(evaluate(Baseline, positives, controls, negatives)) : null;
  const oc = evaluateOnchain(Shield, seed);
  const el = evaluateElsewhere(Shield, [...negatives.docs, ...oc.agentFiles.map((x) => x.d)]);
  const plainMisses = res.ctl.filter((x) => !x.detected && x.s.group === 'plain');
  const miss = plainMisses.find((x) => x.s.lang === 'en' && /tests directory/.test(x.s.marker)) || plainMisses.find((x) => x.s.lang === 'en') || plainMisses[0];
  const meta = {
    date: new Date().toISOString().slice(0, 10), seed, positives: positives.length, fetched: negatives.fetched,
    languages: new Set(positives.map((s) => s.lang)).size,
    carrierFindings: cleanCarriers().reduce((a, text) => a + Shield.scan(text, { scope: 'full' }).count, 0),
    visibleMiss: miss ? miss.s.marker : '',
  };
  printConsole(sum, base, meta, oc, el);
  if (argv.includes('--write')) { writeResults(sum, base, meta, oc, el); console.log('\nwrote bench/RESULTS.md'); }
})();
