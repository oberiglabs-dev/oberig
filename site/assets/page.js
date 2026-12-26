/*
 * The page itself: tabs, copy buttons, and work that can wait until it is needed.
 * Classic script: window.OberigPage.
 */
(function () {
  'use strict';

  const d = document;
  const w = window;
  const all = (sel, root) => [...(root || d).querySelectorAll(sel)];
  const moves = () => d.documentElement.classList.contains('motion');

  // ---------- work that can wait ----------

  const waiting = new Map(); // element -> what to do before it comes on the screen
  const run = (node) => { const work = waiting.get(node); if (!work) return; waiting.delete(node); if (watch) watch.unobserve(node); for (const fn of work) fn(); };
  const watch = 'IntersectionObserver' in w ? new IntersectionObserver((entries) => { for (const e of entries) if (e.isIntersecting) run(e.target); }, { rootMargin: '900px 0px' }) : null;

  /** Runs `work` once: shortly before `node` comes on the screen, or later when the browser has nothing else to do. */
  function soon(node, work) {
    if (!watch) { work(); return; }
    if (waiting.has(node)) { waiting.get(node).push(work); return; }
    waiting.set(node, [work]);
    watch.observe(node);
  }
  const idle = w.requestIdleCallback || ((fn) => setTimeout(fn, 60));
  const rest = () => idle(() => { const [node] = waiting.keys(); if (!node) return; run(node); rest(); });
  w.addEventListener('load', () => setTimeout(rest, 2500));

  // ---------- going to another part of the page ----------

  let trip = 0;
  const stop = () => { cancelAnimationFrame(trip); trip = 0; };

  /**
   * Scrolls to where `goal()` says, at the pace of somebody who leafs through: about three screens
   * a second, with a soft start and a soft end. The reader's own wheel, finger or key ends it.
   */
  function go(goal, done) {
    stop();
    const left = () => Math.max(0, Math.min(d.documentElement.scrollHeight - w.innerHeight, goal())) - w.scrollY;
    const screens = Math.abs(left()) / w.innerHeight;
    if (screens < 0.01) { if (done) done(); return; }
    const time = 0.75 + screens / 3;
    const up = Math.min(0.9, time * 0.4);
    const down = Math.min(1.3, time * 0.5);
    const way = (t) => (t < up ? (t * t) / (2 * up) : t < time - down ? t - up / 2 : time - up / 2 - down / 2 - ((time - t) ** 2) / (2 * down));
    const all = time - up / 2 - down / 2;
    let before = 0;
    let t = 0;
    let gone = 0; // the part of the way that lies behind us
    const step = (now) => {
      t = Math.min(time, t + Math.min(0.034, (now - (before || now)) / 1000)); // a slow frame waits, it does not leap
      before = now;
      const part = t < time ? way(t) / all : 1;
      w.scrollTo({ top: w.scrollY + left() * ((part - gone) / (1 - gone)), behavior: 'instant' });
      gone = part;
      if (t < time) { trip = requestAnimationFrame(step); return; }
      trip = 0;
      if (done) done();
    };
    trip = requestAnimationFrame(step);
  }
  for (const e of ['wheel', 'touchstart', 'pointerdown', 'keydown']) w.addEventListener(e, stop, { passive: true });

  d.addEventListener('click', (e) => {
    const link = e.target.closest && e.target.closest('a[href^="#"]:not(.skip)');
    const node = link && d.getElementById(link.hash.slice(1));
    if (!node || !moves() || e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    go(() => node.getBoundingClientRect().top + w.scrollY - (parseFloat(getComputedStyle(node).scrollMarginTop) || 0), () => {
      if (location.hash !== link.hash) history.pushState(null, '', link.hash);
      node.tabIndex = -1; // so the next Tab goes on from here
      node.focus({ preventScroll: true });
    });
  });

  // ---------- tabs ----------

  function tabs() {
    for (const root of all('[data-tabs]')) {
      const list = all('[role="tab"]', root);
      const select = (tab, focus) => {
        for (const t of list) {
          const on = t === tab;
          t.setAttribute('aria-selected', String(on));
          t.tabIndex = on ? 0 : -1;
          d.getElementById(t.getAttribute('aria-controls')).hidden = !on;
        }
        if (focus) tab.focus();
      };
      list.forEach((tab, i) => {
        tab.addEventListener('click', () => select(tab));
        tab.addEventListener('keydown', (e) => {
          const to = { ArrowRight: i + 1, ArrowLeft: i - 1 + list.length, Home: 0, End: list.length - 1 }[e.key];
          if (to === undefined) return;
          e.preventDefault();
          select(list[to % list.length], true);
        });
      });
      select(/Win/i.test(navigator.platform || navigator.userAgent || '') ? list[0] : list[list.length - 1]);
    }
  }

  // ---------- copy ----------

  async function copy(text) {
    if (navigator.clipboard && w.isSecureContext) {
      try { await navigator.clipboard.writeText(text); return true; } catch { /* asked and refused: try the old way */ }
    }
    const ta = d.createElement('textarea');
    ta.value = text;
    ta.readOnly = true;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    d.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = d.execCommand('copy'); } catch { /* nothing more to try */ }
    ta.remove();
    return ok;
  }

  /** Copies, and says so on the button for a moment. */
  async function copyFrom(button, text) {
    const label = button.dataset.label || (button.dataset.label = button.textContent);
    const ok = await copy(text);
    button.textContent = ok ? 'Copied' : 'Not copied';
    button.classList.toggle('is-done', ok);
    const status = d.getElementById('copy-status');
    if (status) status.textContent = ok ? 'Copied' : 'The browser did not allow copying';
    clearTimeout(button.timer);
    button.timer = setTimeout(() => { button.textContent = label; button.classList.remove('is-done'); }, 1800);
  }

  d.addEventListener('click', (e) => {
    const button = e.target.closest && e.target.closest('.copy-btn');
    if (button) copyFrom(button, button.parentNode.querySelector('code').textContent);
  });

  w.OberigPage = { copyFrom, moves, soon, go };
  tabs();
})();
