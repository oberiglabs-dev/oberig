/*
 * The plan: every byte of a transaction as a small square, in reading order. Its colour says what
 * the byte is (wire.js describe). Point at one to read it, press it to change its lowest bit.
 *
 * Classic script: window.OberigPlan(root, {point(at), toggle(at)}). Colours and names: OberigPlan.KINDS.
 */
(function () {
  'use strict';

  const d = document;
  const KINDS = {
    sig: { color: '#1c2546', name: 'signatures' },
    key: { color: '#3d6cb0', name: 'keys that check them' },
    link: { color: '#7ba2d8', name: 'keys one step vouches for' },
    ca: { color: '#b4bdd2', name: "Intel's platform certificate" },
    pck: { color: '#ccd3e2', name: "this machine's certificate" },
    qe: { color: '#8f99b3', name: "Intel's quoting enclave" },
    quote: { color: '#6b7694', name: 'the TDX quote' },
    signer: { color: '#2a55a0', name: "the enclave's own key" },
    nonce: { color: '#a9c2e6', name: 'a Solana blockhash' },
    answer: { color: '#a4a9d6', name: 'what the enclave signed' },
    table: { color: '#c9d1e0', name: 'where to find each signature' },
    frame: { color: '#d3dae7', name: 'the transaction itself' },
    memo: { color: '#a4a9d6', name: 'memo' },
    other: { color: '#c9d1e0', name: 'other instructions' },
    unused: { color: '#e3e7f0', name: 'not used' },
  };
  const rgb = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
  const shades = Object.fromEntries(Object.entries(KINDS).map(([id, k]) => [id, [0, 1, 2, 3].map((n) => `rgb(${rgb(k.color).map((v) => Math.round(v + (255 - v) * (0.24 - n * 0.08))).join(',')})`)]));

  function plan(root, on) {
    const cv = root.appendChild(d.createElement('canvas'));
    const c = cv.getContext('2d');
    let bytes = new Uint8Array(0), map = [], kind = [], marks = new Map(), lit = null;
    let cols = 128, cell = 8, r = 1, here = -1, width = 0, queued = false;

    // Squares keep to whole pixels, and together they fill the width.
    const at = (n) => Math.round(n * cell);
    const spot = (i, gap) => { const x = i % cols, y = Math.floor(i / cols); return [at(x), at(y), at(x + 1) - at(x) - gap, at(y + 1) - at(y) - gap]; };

    function paint() {
      queued = false;
      const w = root.clientWidth;
      if (!w) return;
      r = Math.min(3, window.devicePixelRatio || 1);
      cols = w >= 900 ? 128 : 64;
      cell = Math.max(3, (w * r) / cols);
      const rows = Math.max(1, Math.ceil(bytes.length / cols));
      width = w;
      cv.width = at(cols);
      cv.height = at(rows);
      cv.style.width = `${cv.width / r}px`;
      const gap = Math.max(1, Math.round(cell * 0.14));
      const field = here >= 0 && !lit ? map.find((s) => here >= s.start && here < s.end) : null;
      const on1 = (i) => (lit ? lit.some(([a, b]) => i >= a && i < b) : !field || (i >= field.start && i < field.end));
      for (let i = 0; i < bytes.length; i++) {
        c.globalAlpha = on1(i) ? 1 : 0.34;
        c.fillStyle = shades[kind[i]][bytes[i] >> 6];
        const [x, y, wide, high] = spot(i, gap);
        c.fillRect(x, y, wide, high);
      }
      c.globalAlpha = 1;
      const box = (i, color, line) => { c.strokeStyle = color; c.lineWidth = line; const o = line / 2; const [x, y, wide, high] = spot(i, gap); c.strokeRect(x - o, y - o, wide + line, high + line); };
      for (const [i, say] of marks) { c.fillStyle = say === 'quiet' ? '#3d6cb0' : '#1c2546'; const [x, y, wide, high] = spot(i, gap); c.fillRect(x - gap, y - gap, wide + 2 * gap, high + 2 * gap); c.fillStyle = '#fff'; const q = Math.max(2, Math.round(cell * 0.3)); c.fillRect(x + Math.round((wide - q) / 2), y + Math.round((high - q) / 2), q, q); }
      if (here >= 0) { box(here, '#fff', 4 * r); box(here, '#1c2546', 2 * r); }
    }
    const wake = () => { if (!queued) { queued = true; requestAnimationFrame(paint); } };
    const hit = (e) => { const b = cv.getBoundingClientRect(); const x = Math.floor(((e.clientX - b.left) * r) / cell), y = Math.floor(((e.clientY - b.top) * r) / cell); const i = y * cols + x; return x < 0 || x >= cols || i < 0 || i >= bytes.length ? -1 : i; };
    const go = (i) => { if (i === here) return; here = i; on.point(i); wake(); };

    root.addEventListener('pointermove', (e) => { if (e.pointerType === 'mouse') go(hit(e)); });
    root.addEventListener('pointerleave', (e) => { if (e.pointerType === 'mouse') go(-1); });
    root.addEventListener('click', (e) => { const i = hit(e); if (i < 0) return; const again = i === here; go(i); if (again || (e.pointerType || 'mouse') === 'mouse') on.toggle(i); });
    root.addEventListener('blur', () => go(-1));
    root.addEventListener('keydown', (e) => {
      const n = bytes.length;
      if (!n) return;
      const i = Math.max(0, here);
      const f = map.findIndex((s) => i >= s.start && i < s.end);
      const to = { ArrowRight: i + (here < 0 ? 0 : 1), ArrowLeft: i - 1, ArrowDown: i + cols, ArrowUp: i - cols, Home: 0, End: n - 1, PageDown: map[Math.min(map.length - 1, f + 1)].start, PageUp: map[Math.max(0, f - 1)].start }[e.key];
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); if (here >= 0) on.toggle(here); return; }
      if (e.key === 'Escape') { go(-1); return; }
      if (to === undefined) return;
      e.preventDefault();
      go(Math.max(0, Math.min(n - 1, to)));
    });
    if (window.ResizeObserver) new ResizeObserver(() => { if (root.clientWidth !== width) wake(); }).observe(root); else window.addEventListener('resize', wake);

    return {
      get at() { return here; },
      show(b, m, changed = new Map()) { bytes = b; map = m; marks = changed; kind = []; for (const s of m) for (let i = s.start; i < s.end; i++) kind[i] = s.id; wake(); },
      light(runs) { lit = runs; wake(); },
      wake,
    };
  }
  plan.KINDS = KINDS;
  window.OberigPlan = plan;
})();
