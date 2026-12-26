/*
 * The keys to try in the lock: a recorded proof, the same one with a bit changed, and a forgery
 * made on the spot. Two judges look at each. Solana says whether the five signatures fit, in
 * a dry run on a public node. Oberig says whether they belong together, here in the page.
 *
 * Nothing is asked before a button is pressed, and nothing is ever signed, sent or paid.
 * Classic script. Needs wire.js, proof.js, ask.js, checks.js, lock.js, plan.js and page.js.
 */
(function () {
  'use strict';

  const d = document;
  const w = window;
  const root = d.querySelector('[data-try]');
  if (!root) return;
  const { OberigWire: W, OberigAsk: Ask, OberigChecks: Checks, OberigProof: P, OberigPage: Page, OberigLock: Lock, OberigPlan: Plan } = w;
  if (!W || !Ask || !Checks || !P || !Lock || !Plan) { root.classList.add('is-off'); return; }

  const el = (tag, cls, text) => { const e = d.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
  const num = (n) => Number(n).toLocaleString('en-US');
  const cap = (s) => s[0].toUpperCase() + s.slice(1);
  const plain = (label) => label.replace(/ \(.*\)$/, '');
  const inside = ([a, b], at) => at >= a && at < b;
  const wait = (ms) => new Promise((go) => setTimeout(go, ms));
  const link = (text, onClick) => { const b = el('button', 'text-btn', text); b.type = 'button'; b.addEventListener('click', onClick); return b; };
  const touch = w.matchMedia && w.matchMedia('(hover: none), (pointer: coarse)').matches;

  const HERE = 0xffff; // "this instruction" in an offset table
  const HASH = [8, 40]; // the recent blockhash in a v1 transaction
  const PAYER = 42; // and the first address, the one that pays

  /** What the page has to know about a transaction to talk about its bytes. */
  function study(bytes) {
    const tx = W.parse(bytes);
    const steps = [];
    for (const ix of tx.instructions) {
      if (ix.program !== W.PROGRAMS.secp256r1 && ix.program !== W.PROGRAMS.ed25519) continue;
      for (const r of W.readTable(ix.program, ix.data)) {
        const run = (p) => { const from = p.ix === HERE ? ix : tx.instructions[p.ix]; return [from.at + p.at, from.at + p.at + p.length]; };
        steps.push({ sig: run(r.sig), key: run(r.key), msg: run(r.msg) });
      }
    }
    W.readProof(bytes).steps.forEach((s, i) => Object.assign(steps[i], { by: s.by, what: s.what }));
    return { map: W.describe(bytes), steps, programs: tx.instructions.map((ix) => ix.program) };
  }

  const recorded = W.unb64(P.transaction);
  const mine = { base: recorded, bytes: recorded.slice(), info: study(recorded), changed: new Map() };
  const field = (at) => mine.info.map.find((s) => inside([s.start, s.end], at));

  // ---------- the parts of the page ----------

  const lock = Lock(root.querySelector('[data-lock]'));
  const cases = [...root.querySelectorAll('[data-case]')];
  const rows = [...root.querySelectorAll('[data-steps] li')];
  const solana = root.querySelector('[data-judge="solana"]');
  const oberig = root.querySelector('[data-judge="oberig"]');
  const why = root.querySelector('[data-why]');
  const read = root.querySelector('[data-read]');
  const voice = root.querySelector('[data-voice]');
  const words = cases.map((b) => b.textContent);
  let turn = 0; // grows with every key, so a late answer is never shown for another one
  let asked = false;

  const say = (dd, is, title, detail = '') => { dd.dataset.is = is; dd.textContent = ''; dd.append(el('b', '', title), detail ? el('span', '', detail) : ''); };
  const tell = (...list) => { why.textContent = ''; why.append(...list); };
  const pin = (i, is) => { rows[i].dataset.is = is; lock.mark(i, is); };

  // ---------- the plan of the bytes ----------

  const plan = Plan(root.querySelector('[data-plan]'), { point: (at) => reading(at), toggle });
  function reading(at) {
    read.textContent = '';
    const s = at >= 0 ? field(at) : null;
    if (!s) {
      read.append(el('span', '', mine.changed.size ? `${num(mine.changed.size)} ${mine.changed.size === 1 ? 'bit' : 'bits'} changed. ` : touch ? 'Tap a square to see what that byte is. Tap it again to change one bit.' : 'Point at a square to see what that byte is. Click it to change one bit.'));
      if (mine.changed.size) read.append(link(mine.changed.size === 1 ? 'Put it back' : 'Put them back', undo));
      return;
    }
    const v = mine.bytes[at];
    const text = s.id === 'answer' || /issuer|subject|extensions/.test(s.label);
    read.append(el('b', '', cap(plain(s.label))), el('span', 'mono', `byte ${num(at)} · 0x${W.hex([v])}${text && v > 32 && v < 127 ? ` “${String.fromCharCode(v)}”` : ''}`));
    voice.textContent = `Byte ${num(at)}, ${s.label}, ${W.hex([v])} in hex`;
  }
  function toggle(at) {
    mine.bytes[at] ^= 1;
    if (mine.changed.has(at)) mine.changed.delete(at); else mine.changed.set(at, 'changed');
    plan.show(mine.bytes, mine.info.map, mine.changed);
    reading(at);
    asked = true;
    later();
  }
  function undo() {
    mine.bytes = mine.base.slice();
    mine.changed.clear();
    plan.show(mine.bytes, mine.info.map, mine.changed);
    reading(-1);
    later(60);
  }
  let timer = 0;
  function later(ms = 700) { clearTimeout(timer); timer = setTimeout(() => attempt(mine.changed.size ? 'bit' : 'recorded', { again: true }), ms); }

  // ---------- one key in the lock ----------

  const lostKinds = { busy: 'the public nodes ask for a short pause', away: 'no Solana node answered' };

  /** Takes the last key out and forgets what was said about it. */
  async function clear(kind) {
    clearTimeout(timer);
    cases.forEach((b, i) => { b.setAttribute('aria-pressed', String(b.dataset.case === kind)); b.textContent = b.dataset.case === 'bit' && mine.changed.size > 1 ? `${num(mine.changed.size)} bits changed` : words[i]; });
    say(solana, 'busy', 'asking…');
    say(oberig, 'busy', 'looking…');
    tell('');
    rows.forEach((_, i) => pin(i, ''));
    await lock.out();
  }

  /** Puts the bytes in the lock, and shows what both say. `from` is a promise of Solana's answer. */
  async function judge(id, from) {
    const ours = await Checks.review(mine.bytes);
    if (id !== turn) return null;
    const bad = ours.steps.map((ok, i) => (ok === false ? i : -1)).filter((i) => i >= 0);
    const wrong = ours.steps.length ? bad : [0, 1, 2, 3, 4]; // it does not even read as a proof
    lock.cut(wrong);
    lock.size(mine.bytes.length);
    const inn = lock.in();
    let r;
    try { r = await from; } catch (err) { r = { lost: err }; }
    await inn;
    if (id !== turn) return null;
    for (let i = 0; i < 5; i++) { pin(i, wrong.includes(i) ? 'bad' : 'ok'); if (Page.moves()) await wait(90); if (id !== turn) return null; }

    const yes = !r.lost && !r.rpc && !r.err;
    if (r.lost) say(solana, 'lost', 'no answer', r.lost.kind === 'busy' ? `${lostKinds.busy}, about ${r.lost.wait || 8} seconds` : r.lost.kind ? lostKinds.away : r.lost.message);
    else if (r.rpc) say(solana, 'no', 'cannot read it', r.rpc.message);
    else if (r.err) say(solana, 'no', 'refuses it', Ask.explain(r.err, mine.info.programs));
    else say(solana, 'yes', 'accepts it', [`${r.net.name.replace('Solana ', '')}, slot ${num(r.slot)}`, r.fee && `${num(r.fee)} lamports`, `${num(r.ms)} ms`].filter(Boolean).join(' · '));
    if (Page.moves()) await wait(260);
    if (id !== turn) return null;
    if (ours.ok) say(oberig, 'yes', 'holds together', `${ours.links.length} links from Intel's root key to the memo`);
    else if (ours.ok === null) say(oberig, 'lost', 'cannot tell here', 'this browser cannot check Ed25519 signatures');
    else say(oberig, 'no', 'does not hold', ours.reason);
    if (yes && ours.ok !== false) await lock.open(); else await lock.stay();
    if (id !== turn) return null;
    lock.say(`The lock is ${yes && ours.ok !== false ? 'open: the five pins are in line and the bolt is back' : `shut: ${bad.length ? `pin ${bad.map((i) => i + 1).join(' and ')} is out of line` : 'the bolt has not moved'}`}.`);
    return { r, ours, yes, bad };
  }

  const again = (kind) => link('Try again', () => attempt(kind, { again: true }));

  async function attempt(kind, { again: same = false } = {}) {
    const id = ++turn;
    asked = true;
    if (!same) {
      if (kind === 'recorded') Object.assign(mine, { base: recorded, bytes: recorded.slice(), info: study(recorded), changed: new Map() });
      if (kind === 'bit') {
        Object.assign(mine, { base: recorded, bytes: recorded.slice(), info: study(recorded), changed: new Map() });
        const last = mine.info.steps[4].msg[1] - 1; // the last letter of the answer's hash
        mine.bytes[last] ^= 1;
        mine.changed.set(last, 'changed');
      }
    }
    await clear(kind);
    if (id !== turn) return;
    let from;
    if (kind === 'forgery') {
      if (!Checks.canForge) { say(solana, 'lost', 'not tried'); say(oberig, 'lost', 'not tried', 'this browser cannot make keys here'); return; }
      from = await forge(id);
      if (!from) return;
    } else {
      from = Ask.onSolana(async (net) => {
        // Any funded account can stand in for whoever pays in a dry run. Those 32 bytes are not part of the proof.
        const bytes = mine.bytes.slice();
        bytes.set((await Ask.payer(net)).map((v, i) => (mine.changed.has(PAYER + i) ? v ^ 1 : v)), PAYER);
        return Ask.simulate(net, bytes);
      });
      from.catch(() => {});
      plan.show(mine.bytes, mine.info.map, mine.changed);
      reading(plan.at);
    }
    const j = await judge(id, from);
    if (!j) return;
    if (j.r.lost) { tell('The five pins were checked in this page. ', again(kind)); return; }
    const away = j.r.net.id === 'mainnet' ? '' : ' Mainnet did not answer, so devnet did.';
    const at = [...mine.changed.keys()].pop();
    if (kind === 'forgery') tell(j.yes && !j.ours.ok ? `Five good signatures, made by your browser a moment ago with keys of its own, for an answer nobody gave. Solana can only say that they fit. That the first key is not Intel's is for Oberig to notice, so the bolt stays.${away}` : `The forgery did not go through as expected.${away}`);
    else if (at === undefined) tell(j.yes && j.ours.ok !== false ? `Recorded on 20 December 2026 and still good.${away} Now try to break it: change any square below.` : `That should not happen with an untouched proof. Please tell us on GitHub.${away}`);
    else if (j.yes) { for (const k of mine.changed.keys()) mine.changed.set(k, 'quiet'); plan.show(mine.bytes, mine.info.map, mine.changed); tell(`You found a bit that does not matter. ${harmless(at)}${away} `, link('Put it back', undo)); } else tell(`${j.r.rpc ? `That byte (${plain(field(at).label)}) says how to read the rest, so nothing reads as a transaction any more.` : because(at, j.r.err)}${away} `, link(mine.changed.size === 1 ? 'Put it back' : 'Put them back', undo));
  }

  async function forge(id) {
    try {
      const made = await Ask.onSolana(async (net) => {
        const [{ blockhash }, payer] = await Promise.all([Ask.blockhash(net), Ask.payer(net)]);
        return { net, bytes: await Checks.forge({ like: recorded, payer, blockhash, text: P.text.replace(/[0-9a-f]{64}$/, W.hex(W.sha256(W.utf8('an answer nobody gave')))) }) };
      });
      if (id !== turn) return null;
      const bytes = made.bytes.bytes || made.bytes;
      Object.assign(mine, { base: bytes, bytes: bytes.slice(), info: study(bytes), changed: new Map() });
      plan.show(mine.bytes, mine.info.map, mine.changed);
      reading(-1);
      const from = Ask.simulate(made.net, bytes);
      from.catch(() => {});
      return from;
    } catch (err) {
      if (id !== turn) return null;
      say(solana, 'lost', 'no answer', err.kind ? lostKinds[err.kind] || err.message : err.message);
      say(oberig, '', 'not asked');
      tell('A forgery needs a payer and a blockhash from Solana first. ', again('forgery'));
      lock.half();
      return null;
    }
  }

  // ---------- why, in plain words ----------

  function because(at, err) {
    const s = field(at);
    const { steps } = mine.info;
    const i = steps.findIndex((x) => inside(x.msg, at));
    const of = steps.find((x) => inside(x.sig, at) || inside(x.key, at));
    if (s.id === 'sig' && of) return `You changed the signature over ${of.what}. It no longer fits the bytes it covers.`;
    if (s.id === 'key' && of) return `You changed the key that checks the signature over ${of.what}.`;
    if (i >= 0) return `${cap(steps[i].by)} signed that byte (${plain(s.label)}). One bit is enough, and the lock stays shut.`;
    if (s.id === 'table') return 'That byte says where a signature, a key or a message begins, so Solana looked in the wrong place.';
    if (inside([PAYER, PAYER + 32], at)) return 'You changed who pays. No funded account lives at the new address. The five signatures were not the problem.';
    if (err === 'ProgramAccountNotFound') return 'You changed the address of a program. There is no program at the new one.';
    if (err === 'MaxLoadedAccountsDataSizeExceeded') return 'You cut the limit on account data below what the transaction loads.';
    if (inside(HASH, at)) return 'You changed the recent blockhash. Solana has never had a block with the new one.';
    return `That byte belongs to the frame of the transaction (${plain(s.label)}).`;
  }
  function harmless(at) {
    const s = field(at);
    if (at >= mine.bytes.length - 64) return "It is the empty place for the payer's signature. In a dry run nobody signs. On a real send Solana checks it before anything else.";
    if (inside(HASH, at)) return 'It is the recent blockhash. In a dry run the node puts a current one in its place. In a proof that is sent it counts.';
    if (/limit/.test(s.label)) return 'It is a limit the payer sets, and not part of the proof.';
    if (s.id === 'table') return 'It is the padding of the offset table. The program skips it.';
    return `It is part of the frame of the transaction (${plain(s.label)}), and not of the proof.`;
  }

  // ---------- the words under the plan ----------

  (function legend() {
    const list = root.querySelector('[data-legend]');
    const sum = new Map();
    for (const s of mine.info.map) sum.set(s.id, (sum.get(s.id) || 0) + s.end - s.start);
    for (const [id, n] of [...sum].sort((a, b) => Object.keys(Plan.KINDS).indexOf(a[0]) - Object.keys(Plan.KINDS).indexOf(b[0]))) {
      const li = el('li');
      const b = el('button');
      b.type = 'button';
      const dot = el('i');
      dot.style.background = Plan.KINDS[id].color;
      b.append(dot, el('span', '', Plan.KINDS[id].name), el('span', 'mono', num(n)));
      const light = (on) => plan.light(on ? mine.info.map.filter((s) => s.id === id).map((s) => [s.start, s.end]) : null);
      b.addEventListener('pointerenter', () => light(true));
      b.addEventListener('pointerleave', () => light(false));
      b.addEventListener('focus', () => light(true));
      b.addEventListener('blur', () => light(false));
      li.append(b);
      list.append(li);
    }
    for (const b of root.querySelectorAll('[data-copy]')) b.addEventListener('click', () => Page.copyFrom(b, b.dataset.copy === 'curl' ? Ask.curl(mine.bytes) : W.b64(mine.bytes)));
  })();

  for (const b of cases) b.addEventListener('click', () => attempt(b.dataset.case));
  Page.soon(root, () => { lock.load(); plan.show(mine.bytes, mine.info.map, mine.changed); reading(-1); });
  void asked;
})();
