/*
 * Oberig cloth: a Solana transaction as embroidery.
 *
 * A v1 transaction holds up to 4,096 bytes, which is a square of 64 by 64. Here every
 * byte is one cross-stitch, left to right and top to bottom: the thread says what the
 * byte is (wire.js describe), its shade is the byte's value, and bytes that are not
 * there stay bare cloth. Nothing is drawn that is not in the transaction.
 *
 * Pure and deterministic. No dependencies, no Node APIs (UMD: window.OberigCloth).
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.OberigCloth = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const SIDE = 64;

  // Thread per kind of byte, with the words for the legend.
  const THREADS = {
    ca: { color: '#e5412f', name: "Intel's platform certificate" },
    pck: { color: '#c22f25', name: "this machine's certificate" },
    qe: { color: '#8e2f4a', name: "Intel's quoting enclave" },
    quote: { color: '#e8b04a', name: 'the TDX quote' },
    answer: { color: '#f1eadb', name: 'what the enclave signed' },
    sig: { color: '#9945ff', name: 'signatures' },
    key: { color: '#c79bff', name: 'keys that check them' },
    link: { color: '#ffd98a', name: 'keys one step vouches for' },
    signer: { color: '#14f195', name: "the enclave's own key" },
    nonce: { color: '#14f195', name: 'a Solana blockhash' },
    table: { color: '#7d7466', name: 'where to find each signature' },
    frame: { color: '#5d564b', name: 'the transaction itself' },
    memo: { color: '#f1eadb', name: 'memo' },
    other: { color: '#4f8f86', name: 'other instructions' },
    unused: { color: '#3a352e', name: 'not used' },
  };
  const CLOTH = { bg: '#14110e', hole: '#2a251f' };

  const rgb = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
  const mix = (a, b, t) => a.map((x, i) => Math.round(x + (b[i] - x) * t));
  const css = (c) => '#' + c.map((x) => x.toString(16).padStart(2, '0')).join('');
  const DARK = rgb(CLOTH.bg);
  /** Thread colour for a byte: 0 is a dark thread, 255 the full colour. Eight shades. */
  const shade = (id, value) => mix(DARK, rgb((THREADS[id] || THREADS.other).color), 0.5 + 0.5 * (value >> 5) / 7);

  /** One entry per stitch: {at, x, y, value, id, label, start, end, color}. */
  function stitches(bytes, map) {
    const out = [];
    for (const s of map) for (let at = s.start; at < s.end; at++) {
      out.push({ at, x: at % SIDE, y: Math.floor(at / SIDE), value: bytes[at], id: s.id, label: s.label, start: s.start, end: s.end, color: css(shade(s.id, bytes[at])) });
    }
    return out;
  }

  /** Threads used, in the order they first appear: [{id, name, color, bytes}]. */
  function legend(map) {
    const out = new Map();
    for (const s of map) {
      const e = out.get(s.id) || { id: s.id, name: (THREADS[s.id] || THREADS.other).name, color: (THREADS[s.id] || THREADS.other).color, bytes: 0 };
      e.bytes += s.end - s.start;
      out.set(s.id, e);
    }
    return [...out.values()];
  }

  /** For a terminal with 24-bit colour: 64 columns by 32 rows, two stitches per character. */
  function ansi(bytes, map, { indent = '  ', mark = -1 } = {}) {
    const cells = new Array(SIDE * SIDE).fill(null);
    for (const s of stitches(bytes, map)) cells[s.at] = rgb(s.color);
    if (mark >= 0) cells[mark] = [255, 255, 255];
    const bare = (i) => (i % 2 ? [28, 24, 20] : [24, 21, 17]);
    const rows = [];
    for (let y = 0; y < SIDE; y += 2) {
      let line = indent;
      for (let x = 0; x < SIDE; x++) {
        const a = cells[y * SIDE + x] || bare(x + y);
        const b = cells[(y + 1) * SIDE + x] || bare(x + y + 1);
        line += `\x1b[38;2;${a.join(';')};48;2;${b.join(';')}m▀`;
      }
      rows.push(line + '\x1b[0m');
    }
    return rows.join('\n');
  }

  /** An SVG picture. `cell` is the size of one stitch. */
  function svg(bytes, map, { cell = 16, margin = 2, title = 'A Solana transaction, one stitch per byte' } = {}) {
    const size = (SIDE + margin * 2) * cell;
    const under = new Map();
    const over = new Map();
    const sheen = new Map();
    const add = (m, color, d) => m.set(color, (m.get(color) || '') + d);
    const p = cell * 0.17;
    const q = cell * 0.34;
    const n2 = (n) => +n.toFixed(2);
    for (const s of stitches(bytes, map)) {
      const x = (s.x + margin) * cell;
      const y = (s.y + margin) * cell;
      const [l, r, t, b] = [x + p, x + cell - p, y + p, y + cell - p].map(n2);
      add(under, css(mix(rgb(s.color), DARK, 0.2)), `M${l} ${b}L${r} ${t}`);
      add(over, s.color, `M${l} ${t}L${r} ${b}`);
      // light catches the thread on top
      add(sheen, css(mix(rgb(s.color), [255, 255, 255], 0.38)), `M${n2(x + q)} ${n2(y + q - cell * 0.06)}L${n2(x + cell - q)} ${n2(y + cell - q - cell * 0.06)}`);
    }
    const layer = (m) => [...m].map(([c, d]) => `<path stroke="${c}" d="${d}"/>`).join('');
    const dots = `<pattern id="h" width="${cell}" height="${cell}" patternUnits="userSpaceOnUse"><circle cx="0" cy="0" r="${+(cell * 0.09).toFixed(2)}" fill="${CLOTH.hole}"/><circle cx="${cell}" cy="0" r="${+(cell * 0.09).toFixed(2)}" fill="${CLOTH.hole}"/><circle cx="0" cy="${cell}" r="${+(cell * 0.09).toFixed(2)}" fill="${CLOTH.hole}"/><circle cx="${cell}" cy="${cell}" r="${+(cell * 0.09).toFixed(2)}" fill="${CLOTH.hole}"/></pattern>`;
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" width="${size}" height="${size}"><title>${String(title).replace(/[<&]/g, (c) => (c === '<' ? '&lt;' : '&amp;'))}</title><defs>${dots}</defs><rect width="${size}" height="${size}" fill="${CLOTH.bg}"/><rect x="${margin * cell}" y="${margin * cell}" width="${SIDE * cell}" height="${SIDE * cell}" fill="url(#h)"/><g fill="none" stroke-linecap="round" stroke-width="${n2(cell * 0.28)}">${layer(under)}${layer(over)}<g stroke-width="${n2(cell * 0.07)}">${layer(sheen)}</g></g></svg>\n`;
  }

  return { SIDE, THREADS, CLOTH, stitches, legend, ansi, svg, shade: (id, value) => css(shade(id, value)) };
});
