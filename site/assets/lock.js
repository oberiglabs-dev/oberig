/*
 * The lock: five pins for five signatures, and a bolt that moves when they also belong together.
 *
 *   const lock = OberigLock(root)
 *   lock.cut([2])        a key whose third cut has the wrong depth; cut([]) is a right one
 *   await lock.in()      the pins ride over its teeth and come to rest in its cuts
 *   lock.mark(i, 'ok')   what the check of that signature said: 'ok', 'bad' or ''
 *   await lock.open()    the bolt goes back; await lock.stay() shakes it and leaves it where it is
 *   await lock.out()     bolt out, key out
 *
 * The pieces were drawn beforehand (lock-data.js knows where each belongs). The key is drawn here,
 * because its teeth change. Classic script: window.OberigLock. Without motion everything jumps.
 */
(function () {
  'use strict';

  const D = window.OberigLockData;
  const d = document;
  if (!D) return;
  const NS = 'http://www.w3.org/2000/svg';
  const rad = (a) => (a * Math.PI) / 180;
  const [SA, CA, SE, CE] = [Math.sin(rad(D.AZ)), Math.cos(rad(D.AZ)), Math.sin(rad(D.EL)), Math.cos(rad(D.EL))];
  const { K, PIN } = D;
  // x along the key, y away from you, z up
  const at = (x, y = 0, z = 0) => [D.OX + (x * SA - y * CA) * K, D.OY - (z * CE + (x * CA + y * SA) * SE) * K];
  const O = at(0);
  const by = (x, y = 0, z = 0) => { const p = at(x, y, z); return [p[0] - O[0], p[1] - O[1]]; };
  const INK = '#1c2546';
  const moves = () => d.documentElement.classList.contains('motion');

  // ---------- the key ----------

  const [LOW, REST, TIP, T, NECK, FAR] = [-1.2, -0.55, 12.6, 0.15, -1.55, -8.1];
  const teeth = (cuts) => (x) => Math.min(D.TOP, REST + Math.max(0, TIP - x) * 2, ...cuts.map((c, i) => D.TOP - c + Math.max(0, Math.abs(x - PIN[i]) - 0.17) * 1.3));

  function outline(cuts) {
    const z = teeth(cuts);
    const top = [];
    for (let x = NECK; x <= TIP + 1e-6; x += 0.05) {
      const p = [x, z(x)];
      const n = top.length;
      if (n > 1 && Math.abs((top[n - 1][1] - top[n - 2][1]) * (p[0] - top[n - 1][0]) - (p[1] - top[n - 1][1]) * (top[n - 1][0] - top[n - 2][0])) < 1e-6) top[n - 1] = p; else top.push(p);
    }
    const [lo, hi, r] = [-2.75, 2.45, 1.5];
    const turn = (cx, cz, from) => Array.from({ length: 9 }, (_, i) => { const a = rad(from - (90 * i) / 8); return [cx + r * Math.cos(a), cz + r * Math.sin(a)]; });
    return [[TIP, -0.8], [TIP - 0.4, LOW], [NECK, LOW], ...turn(NECK - r, lo + r, 0), ...turn(FAR + r, lo + r, 270), ...turn(FAR + r, hi - r, 180), ...turn(NECK - r, hi - r, 90), ...top];
  }
  const HOLE = Array.from({ length: 36 }, (_, i) => [-6.75 + 0.68 * Math.cos(rad(i * 10)), -0.15 + 0.68 * Math.sin(rad(i * 10))]);

  const put = (list) => `M${list.map((p) => `${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join('L')}Z`;
  /** Path data of the front of the key, and of the sides one sees of it. */
  function drawKey(cuts) {
    const shape = outline(cuts);
    const sides = [];
    for (const ring of [shape, HOLE]) ring.forEach((a, i) => {
      const b = ring[(i + 1) % ring.length];
      if (0.449 * (b[1] - a[1]) + 0.292 * (b[0] - a[0]) <= 1e-6) return;
      sides.push(put([at(a[0], -T, a[1]), at(b[0], -T, b[1]), at(b[0], T, b[1]), at(a[0], T, a[1])]));
    });
    const face = (ring) => put(ring.map(([x, z]) => at(x, -T, z)));
    return { front: face(shape) + face(HOLE), sides: sides.join(''), hull: face(shape) + sides.join('') };
  }

  // ---------- the machine ----------

  function make(root) {
    const node = (tag, set, into) => { const e = d.createElementNS(NS, tag); for (const [k, v] of Object.entries(set || {})) e.setAttribute(k, v); if (into) into.append(e); return e; };
    const svg = node('svg', { role: 'img', 'aria-label': 'A lock with five pins, cut open. A key for it, one transaction, is halfway in.', class: 'lock-svg' }, root);
    const defs = node('defs', {}, svg);
    const slot = `lock-slot-${Math.random().toString(36).slice(2, 7)}`;
    node('rect', { x: -4000, y: -2000, width: 4000 + at(-0.77, -T)[0], height: 6000 }, node('clipPath', { id: slot }, defs));
    const pictures = [];
    const picture = (name, into) => { const [x, y, width, height] = D.parts[name]; const e = node('image', { x, y, width, height }, into); pictures.push([e, `assets/draw/${name}.svg`]); return e; };
    const group = (cls, into = svg) => node('g', cls ? { class: cls } : {}, into);
    const move = (e, [x, y], more = '') => e.setAttribute('transform', `translate(${x.toFixed(2)} ${y.toFixed(2)})${more}`);

    picture('lock-body', group());
    const bolt = group();
    picture('lock-bolt', bolt);
    picture('lock-collar', group());
    const keys = [];
    const key = (into) => {
      const g = group('', into);
      const hull = node('path', { fill: 'none', stroke: INK, 'stroke-width': 5, 'stroke-linejoin': 'round' }, g);
      const sides = node('path', { fill: '#c9d0e0', stroke: INK, 'stroke-width': 0.8, 'stroke-linejoin': 'round' }, g);
      const front = node('path', { fill: '#fff', stroke: INK, 'stroke-width': 1.2, 'stroke-linejoin': 'round', 'fill-rule': 'evenodd' }, g);
      const [x, y] = at(-5.75, -T, 0.55);
      const words = node('g', { transform: `matrix(${SA.toFixed(4)} ${(-CA * SE).toFixed(4)} 0 ${CE.toFixed(4)} ${x.toFixed(1)} ${y.toFixed(1)})`, class: 'lock-words' }, g);
      const say = (dy, text, cls) => { const t = node('text', { x: 0, y: dy, class: cls }, words); t.textContent = text; return t; };
      const list = [say(0, 'ONE', 'strong'), say(28, 'TRANSACTION', 'strong'), say(56, '3,718 BYTES', '')];
      keys.push({ g, hull, sides, front, list });
    };
    key(svg);
    const pins = PIN.map((_, i) => { const g = group(); const spring = group('', g); picture('lock-spring', spring); const driver = group('', g); picture('lock-driver', driver); const pin = group('', g); picture(`lock-pin-${i + 1}`, pin); return { spring, driver, pin }; });
    PIN.forEach((x) => { const g = group(); move(g, by(x)); picture('lock-cap', g); });
    const [a, b] = [at(0.4, -0.5, D.SHEAR), at(D.END, -0.5, D.SHEAR)];
    node('line', { x1: a[0], y1: a[1], x2: b[0], y2: b[1], class: 'lock-shear' }, svg);
    const marks = PIN.map((x, i) => {
      const [cx, cy] = at(x, 0, -3.15);
      const g = group('lock-mark');
      const [lx, ly] = at(x, 0, -1.34);
      node('line', { x1: lx, y1: ly, x2: cx, y2: cy - 18 }, g);
      node('circle', { cx, cy, r: 19 }, g);
      const t = node('text', { x: cx, y: cy + 6.5, 'text-anchor': 'middle' }, g);
      t.textContent = i + 1;
      return g;
    });
    picture('lock-face', group());
    key(node('g', { 'clip-path': `url(#${slot})` }, svg));

    // ---- what moves ----

    const HALF = -4.3, OUT = -15.5;
    const s = { slide: HALF, bolt: 0, cuts: D.cut.slice() };
    let z = teeth(s.cuts);
    function shape() {
      z = teeth(s.cuts);
      const k = drawKey(s.cuts);
      for (const e of keys) { e.hull.setAttribute('d', k.hull); e.sides.setAttribute('d', k.sides); e.front.setAttribute('d', k.front); }
    }
    function pose() {
      for (const e of keys) move(e.g, by(s.slide));
      pins.forEach((p, i) => {
        const x = PIN[i] - s.slide;
        const tip = x > TIP ? REST : Math.max(REST, z(x));
        const top = tip + D.len[i];
        move(p.pin, by(PIN[i], 0, tip));
        move(p.driver, by(PIN[i], 0, top));
        const foot = top + D.DRIVER;
        move(p.spring, by(PIN[i], 0, foot), ` translate(${O[0]} ${O[1]}) scale(1 ${((D.CAP - foot) / D.SPRING).toFixed(4)}) translate(${-O[0]} ${-O[1]})`);
      });
      move(bolt, by(-2.85 * s.bolt));
    }
    const ease = (t) => (t < 0.5 ? 4 * t * t * t : 1 - (-2 * t + 2) ** 3 / 2);
    const runs = {};
    function to(what, value, ms, curve = ease) {
      const from = s[what];
      const mine = (runs[what] = (runs[what] || 0) + 1);
      if (!moves() || !ms || from === value) { s[what] = value; pose(); return Promise.resolve(true); }
      return new Promise((done) => {
        const start = performance.now();
        const step = (now) => {
          if (mine !== runs[what]) { done(false); return; }
          const t = Math.min(1, Math.max(0, (now - start) / ms));
          s[what] = from + (value - from) * curve(t);
          pose();
          if (t < 1) requestAnimationFrame(step); else done(true);
        };
        requestAnimationFrame(step);
      });
    }

    function frame() {
      const narrow = root.clientWidth < 760;
      svg.setAttribute('viewBox', narrow ? '478 4 846 700' : '36 -26 1392 740');
      svg.classList.toggle('narrow', narrow);
    }
    frame();
    window.addEventListener('resize', frame);
    shape();
    pose();

    return {
      svg,
      load() { for (const [e, src] of pictures.splice(0)) e.setAttribute('href', src); },
      cut(bad = []) { s.cuts = D.cut.map((c, i) => (bad.includes(i) ? (c > 0.8 ? c - 0.46 : c + 0.46) : c)); shape(); pose(); },
      size(bytes) { for (const k of keys) k.list[2].textContent = `${bytes.toLocaleString('en-US')} BYTES`; },
      mark(i, state) { marks[i].dataset.is = state; },
      in: () => to('slide', 0, 1250),
      half: () => to('slide', HALF, 600),
      out: async () => { if (s.bolt) await to('bolt', 0, 260); return to('slide', OUT, 520, (t) => t * t); },
      open: () => to('bolt', 1, 620),
      stay: async () => { for (const v of [0.07, 0, 0.05, 0]) await to('bolt', v, 70, (t) => t); },
      say(text) { svg.setAttribute('aria-label', text); },
    };
  }

  window.OberigLock = make;
})();
