/*
 * The way: one long picture, and somebody who travels through it while you scroll.
 *
 * The picture lies in pieces (way-data.js says where). A point of its world is x along the way,
 * y to the left and z up; place() says where that point is on the picture.
 *
 * Classic script. Without it, or with reduced motion, the page shows the whole way as one still drawing.
 */
(function () {
  'use strict';

  const d = document;
  const w = window;
  const D = w.OberigWay;
  const root = d.querySelector('[data-way]');
  if (!D || !root || !d.documentElement.classList.contains('motion')) return;

  const rad = (a) => (a * Math.PI) / 180;
  const [SX, CX, SE, CE] = [Math.sin(rad(D.AZ)), Math.cos(rad(D.AZ)), Math.sin(rad(D.EL)), Math.cos(rad(D.EL))];
  const { K, X } = D;
  const place = (x, y = 0, z = 0) => [D.OX + (x * SX - y * CX) * K, D.OY - (z * CE + (x * CX + y * SX) * SE) * K];
  const home = place(0);
  const clamp = (v, a = 0, b = 1) => Math.max(a, Math.min(b, v));
  const soft = (t) => { const v = clamp(t); return v * v * (3 - 2 * v); };
  const mix = (a, b, t) => a + (b - a) * t;

  // Where the traveller stands at every stop, and what the middle of the picture shows.
  const STOPS = [
    { x: 1.25, look: 2.5 },
    { x: 6.1, look: 8.2 },
    { x: 17.7, look: 18.7 },
    { x: 26.3, look: 28.6 },
    { x: 43.2, look: 43.2 },
    { x: 53.0, look: 56.6 },
  ];
  const LAST = STOPS.length - 1;

  const pin = root.querySelector('.way-pin');
  const view = root.querySelector('.way-view');
  const world = root.querySelector('[data-world]');
  const panels = [...root.querySelectorAll('.way-panel')];
  const marks = [...root.querySelectorAll('[data-line] li')];

  // ---------- the picture ----------

  const pictures = [];
  function picture(name, into, [left, top] = [0, 0]) {
    const [x, y, width, height] = D.parts[name];
    const img = d.createElement('img');
    img.alt = '';
    img.decoding = 'async';
    img.width = width;
    img.height = height;
    img.style.left = `${x - left}px`;
    img.style.top = `${y - top}px`;
    into.append(img);
    pictures.push([img, `assets/draw/${name}.svg`]);
    return img;
  }
  const layer = (cls) => { const e = d.createElement('div'); e.className = cls; world.append(e); return e; };

  for (let i = 0; D.parts[`way-${i}`]; i++) picture(`way-${i}`, world);

  // The door of the last ring: two halves behind its front rim.
  const [vx, vy] = place(X.verify);
  const opening = [];
  for (let i = 0; i < 48; i++) { const a = rad(i * 7.5); opening.push(place(X.verify, 2.42 * Math.cos(a), 2.28 + 2.42 * Math.sin(a))); }
  const frame = layer('way-door');
  frame.style.width = `${D.OX * 5}px`;
  frame.style.height = `${D.OY * 2}px`;
  frame.style.clipPath = `polygon(${opening.map(([x, y]) => `${x.toFixed(1)}px ${y.toFixed(1)}px`).join(',')})`;
  const doors = ['front', 'back'].map((name) => {
    const e = d.createElement('div');
    e.className = 'way-ride';
    frame.append(e);
    picture(`door-${name}`, e);
    return e;
  });

  const ride = layer('way-ride');
  const riders = ['home', 'masked', 'clean'].map((name) => picture(`rider-${name}`, ride));

  // What stands between the traveller and you.
  for (const name of ['front-mask', 'front-shield', 'front-verify']) picture(name, world);
  const ball = picture('front-ball', world);
  // The sphere is only in front of somebody who has gone in, and its port stays open.
  (function port() {
    const [left, top, width, height] = D.parts['front-ball'];
    const rim = [];
    for (let i = 0; i < 48; i++) { const a = rad(i * 7.5); const [x, y] = place(52.9, 2 * Math.cos(a), 1.6 + 2 * Math.sin(a)); rim.push(`${(x - left).toFixed(1)} ${(y - top).toFixed(1)}`); }
    ball.style.clipPath = `path(evenodd, "M0 0H${width}V${height}H0ZM${rim.join('L')}Z")`;
  })();

  let started = false;
  function load() { if (started) return; started = true; for (const [img, src] of pictures) img.src = src; }

  // ---------- where are we? ----------

  let W = 0, H = 0, k = 1;
  function measure() {
    W = view.clientWidth;
    H = view.clientHeight;
    k = clamp(H / 625, 0.56, 1.5);
    world.style.width = `${D.OX * 5}px`;
    world.style.height = `${D.OY * 2}px`;
  }

  const target = () => {
    const r = root.getBoundingClientRect();
    return clamp(-r.top / Math.max(1, r.height - pin.clientHeight)) * LAST;
  };

  let now = 0;
  let shown = -1;
  let frameId = 0;
  const put = (e, x, y) => { e.style.transform = `translate3d(${x.toFixed(2)}px,${y.toFixed(2)}px,0)`; };

  function draw() {
    const i = Math.min(LAST - 1, Math.floor(now));
    const t = soft((now - i - 0.16) / 0.68); // a moment of rest at every stop
    const x = mix(STOPS[i].x, STOPS[i + 1].x, t);
    const look = mix(STOPS[i].look, STOPS[i + 1].look, t);
    const [px, py] = place(look);
    world.style.transform = `translate3d(${(W * 0.5 - px * k).toFixed(2)}px,${(H * 0.74 - py * k).toFixed(2)}px,0) scale(${k.toFixed(4)})`;

    const [rx, ry] = place(x);
    put(ride, rx - home[0], ry - home[1]);
    const kind = x < X.mask + 0.6 ? 0 : x < X.shield + 0.4 ? 1 : 2;
    riders.forEach((img, n) => { img.style.opacity = n === kind ? 1 : 0; });
    ride.style.opacity = (1 - clamp((x - 53.7) / 1.5)).toFixed(3); // it is dark in there
    ball.style.visibility = x > 52.4 ? 'visible' : 'hidden';

    const open = Math.min(soft((x - 26.55) / 1.5), 1 - soft((x - 34) / 3)) * 2.5;
    doors.forEach((e, n) => { const s = n ? 1 : -1; const [a, b] = place(0, s * open); put(e, vx - home[0] + a - home[0], vy - home[1] + b - home[1]); });

    const stop = Math.round(now);
    if (stop !== shown) {
      shown = stop;
      panels.forEach((p, n) => p.classList.toggle('on', n === stop));
      marks.forEach((m, n) => { m.classList.toggle('on', n === stop); m.classList.toggle('past', n < stop); });
    }
  }

  function step() {
    const to = target();
    const gap = to - now;
    now = Math.abs(gap) < 0.0008 ? to : now + gap * 0.16;
    draw();
    frameId = now === to ? 0 : requestAnimationFrame(step);
  }
  const wake = () => { if (!frameId) frameId = requestAnimationFrame(step); };

  marks.forEach((m, i) => m.querySelector('button').addEventListener('click', () => {
    w.OberigPage.go(() => root.getBoundingClientRect().top + w.scrollY + (i / LAST) * (root.offsetHeight - pin.clientHeight) + 1);
  }));

  measure();
  now = target();
  draw();
  w.addEventListener('scroll', wake, { passive: true });
  w.addEventListener('resize', () => { measure(); draw(); });
  w.OberigPage.soon(root, load);
})();
