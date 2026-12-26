// Runs before the page is drawn, so nothing jumps: scripts work, and is motion welcome?
(function (html) {
  html.classList.add('js');
  try {
    var still = /[?&]still\b/.test(location.search);
    if (!still && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) html.classList.add('motion');
  } catch (e) { /* a still page is fine */ }
})(document.documentElement);
