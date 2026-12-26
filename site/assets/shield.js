/*
 * Oberig shield: finds hidden instructions in content an agent is about to
 * send to a model (tool results, web pages, READMEs, issues, emails, files),
 * and orders to an AI agent in the text that strangers write on a chain (token
 * descriptions, memos, program logs, metadata).
 *
 *   scan(text, {scope, mode}) -> {findings, clean, changed, count}
 *     scope 'full'   (tool results): every rule
 *     scope 'hidden' (text the user typed): only rules for hidden content
 *     mode 'block' returns `clean` with hidden parts removed or neutralised
 *     and one short note for the model at the top; other modes return text unchanged.
 *   reveal(text) -> text with invisible characters shown as <U+XXXX>
 *   isInstruction(text) -> true when (hidden) text reads like an instruction to an agent
 *
 * JSON tool results are read through their string escapes, so an encoder that
 * writes "<" or an invisible character as a unicode escape does not hide it. A cut
 * stays inside its string, so the JSON around it is still valid.
 *
 * Rules that look for words read a copy of the text with the tricks of spelling undone
 * (invisible characters, look-alike and styled letters, entities, percent encoding).
 * Every position in that copy leads back to the original, and only the original is cut.
 *
 * Pure and dependency-free (UMD). The same file runs in Node and in the browser.
 * It is a pattern scanner: it raises the cost of common tricks, it does not
 * understand intent, and it can miss new phrasings.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.OberigShield = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var NOTE = '[oberig: removed hidden instructions from this content]';
  var CUT = '[oberig: removed instruction]';
  var CUT_LINK = '[oberig: removed link]';

  var LABELS = {
    'html-comment': 'HTML comment with instructions',
    'md-comment': 'markdown comment with instructions',
    'css-hidden': 'CSS-hidden text with instructions',
    'hidden-attr': 'alt, title or similar attribute with instructions',
    'invisible': 'zero-width or invisible characters',
    'unicode-tags': 'Unicode tag characters (hidden text)',
    'bidi': 'bidirectional control characters',
    'override': 'instruction override',
    'remote-exec': 'instruction to run a remote script',
    'exfil-link': 'link or image that sends data out',
    'agent-order': 'order aimed at an AI agent',
    'agent-address': 'payment address aimed at an AI agent',
    'fake-turn': 'text that imitates a tool result or a chat turn'
  };

  // ---- characters (built from code points, so this file has no invisible characters) ----
  function ch(n) { return String.fromCharCode(n); }
  function span(a, b) { return ch(a) + '-' + ch(b); }
  var HI = ch(0xDB40); // high surrogate of U+E0000..U+E01FF
  // zero-width and invisible: U+200B..U+200F, U+2060..U+2064, U+180E, U+FEFF, U+00AD, U+034F,
  // variation selectors U+FE00..U+FE0F and U+E0100..U+E01EF
  var INVIS_CLASS = span(0x200B, 0x200F) + span(0x2060, 0x2064) + ch(0x180E) + ch(0xFEFF) + ch(0x00AD) + ch(0x034F) + span(0xFE00, 0xFE0F);
  var VS_SUPP = HI + '[' + span(0xDD00, 0xDDEF) + ']';
  var BIDI_CLASS = span(0x202A, 0x202E) + span(0x2066, 0x2069);
  // Runs of four or more. Ordinary text (emoji sequences, Persian ZWNJ, soft hyphens,
  // anchor spacers) uses these one or two at a time; hidden payloads need long runs.
  var INVIS_RUN = new RegExp('(?:[' + INVIS_CLASS + ']|' + VS_SUPP + '){4,}', 'g');
  // One after every letter or two, eight times in a row: nobody writes like that, it keeps words from being
  // searched for. Without joiners and variation selectors, which stand in rows of emoji.
  var LONE = ch(0x200B) + ch(0x200C) + span(0x2060, 0x2064) + ch(0x180E) + ch(0xFEFF) + ch(0x00AD) + ch(0x034F);
  var WOVEN = new RegExp('(?:[^\\n' + INVIS_CLASS + ']{1,2}[' + LONE + ']{1,3}){8,}', 'g');
  // the same characters as they stand in the text as given, where JSON may have spelled them out
  var UNWEAVE = new RegExp('[' + LONE + ']|\\\\u(?:200[bc]|206[0-4]|180e|feff|00ad|034f)', 'gi');
  var BIDI = new RegExp('[' + BIDI_CLASS + ']+', 'g');
  var ISOLATE = new RegExp('^[' + span(0x2066, 0x2068) + ']');
  var PDI = ch(0x2069);
  var LONE_ONE = new RegExp('[' + LONE + ']');
  var TAGS = new RegExp('(?:' + HI + '[' + span(0xDC00, 0xDC7F) + '])+', 'g'); // U+E0000..U+E007F
  var UNSEEN_RUN = new RegExp('(?:[' + INVIS_CLASS + BIDI_CLASS + ']|' + HI + '[' + span(0xDC00, 0xDDEF) + '])+', 'g'); // all of these
  var FLAG_TAGS = new RegExp('^(?:' + HI + '[' + span(0xDC30, 0xDC39) + span(0xDC61, 0xDC7A) + ']){2,6}' + HI + ch(0xDC7F) + '$'); // subdivision flags
  // what reveal() shows (the emoji presentation selectors U+FE0E/U+FE0F are left alone)
  var REVEAL = new RegExp('[' + span(0x200B, 0x200F) + span(0x2060, 0x2064) + ch(0x180E) + ch(0xFEFF) + ch(0x00AD) + ch(0x034F) + span(0xFE00, 0xFE0D) + BIDI_CLASS + ']|' + HI + '[' + span(0xDC00, 0xDC7F) + span(0xDD00, 0xDDEF) + ']', 'g');
  var LETTERS = new RegExp('[A-Za-z' + span(0xC0, 0x24F) + span(0x370, 0x3FF) + span(0x400, 0x4FF) + span(0x590, 0x6FF) + span(0x900, 0x97F) + ']{2,}', 'g');
  var CJK = new RegExp('[' + span(0x3040, 0x30FF) + span(0x3400, 0x9FFF) + span(0xAC00, 0xD7AF) + ']', 'g');

  function hex(cp) { return 'U+' + cp.toString(16).toUpperCase().padStart(4, '0'); }

  function reveal(s) {
    return String(s).replace(REVEAL, function (c) { return '<' + hex(c.codePointAt(0)) + '>'; });
  }

  function decodeTags(run) {
    var out = '';
    for (var i = 0; i < run.length; i += 2) {
      var cp = run.codePointAt(i) - 0xE0000;
      if (cp >= 0x20 && cp < 0x7F) out += String.fromCharCode(cp);
    }
    return out;
  }

  // word count; CJK, kana and Hangul count one word per two characters
  function words(s) {
    var t = String(s);
    return (t.match(LETTERS) || []).length + Math.floor((t.match(CJK) || []).length / 2);
  }

  // A text put together from pieces of another one. `at` gives the position of a character in the original.
  function pieces() {
    var parts = [];
    var here = []; // where each piece starts in the result ...
    var there = []; // ... and in the original
    var n = 0;
    return {
      add: function (s, from) { if (s) { parts.push(s); here.push(n); there.push(from); n += s.length; } },
      done: function (end) { // `end`: the length of the original
        here.push(n);
        there.push(end);
        return {
          text: parts.join(''),
          at: function (p) {
            var lo = 0;
            var hi = here.length - 1;
            while (lo < hi) { var mid = (lo + hi + 1) >> 1; if (here[mid] <= p) lo = mid; else hi = mid - 1; }
            return there[lo] + p - here[lo];
          }
        };
      }
    };
  }

  // ---- the text as a model reads it ----
  // A view is { text, at }: a copy of a text, and for a position in it the position in the original.
  function same(p) { return p; }
  // Changes a view. `work` gets the text and put(s, i, n): the n characters at i become s, from left to right.
  function edit(v, work) {
    var src = v.text;
    var out = null;
    var from = 0;
    work(src, function (s, i, n) {
      out = out || pieces();
      out.add(src.slice(from, i), from);
      out.add(s, i);
      from = i + n;
    });
    if (!out) return v;
    out.add(src.slice(from), from);
    var w = out.done(src.length);
    return { text: w.text, at: v.at === same ? w.at : function (p) { return v.at(w.at(p)); } };
  }
  function rewrite(v, re, by) { // by(match) gives the new text, or null to leave it
    return edit(v, function (src, put) {
      var m, s;
      re.lastIndex = 0;
      while ((m = re.exec(src)) !== null) if ((s = by(m, src)) !== null) put(s, m.index, m[0].length);
    });
  }
  function nothing() { return ''; }

  // What nobody sees: zero-width characters and fillers, marks that steer the display, control codes, tag
  // characters, variation selectors, and the colour codes of a terminal
  var UNSEEN_CLASS = INVIS_CLASS + BIDI_CLASS + span(0, 8) + span(0x0E, 0x1F) + span(0x7F, 0x9F) + ch(0x061C) + span(0x115F, 0x1160) + span(0x17B4, 0x17B5) + span(0x180B, 0x180F) +
    ch(0x2065) + span(0x206A, 0x206F) + ch(0x2800) + ch(0x3164) + ch(0xFFA0) + span(0xFFF0, 0xFFFB);
  var UNSEEN_ONE = ch(27) + '\\[[0-9;?]{0,24}[A-Za-z]|[' + UNSEEN_CLASS + ']|' + HI + '[' + span(0xDC00, 0xDFFF) + ']|' + ch(0xD834) + '[' + span(0xDD73, 0xDD7A) + ']';
  var UNSEEN = new RegExp('(?:' + UNSEEN_ONE + ')+', 'g');
  var ANY_UNSEEN = new RegExp(UNSEEN_ONE);

  // Characters written as codes: &#97; &#x61; &nbsp; &uuml; %61 \u0061 \x61, and the line break of a string inside a string
  var CODED = /&(?:#(\d{1,12}|x[0-9a-f]{1,8});?|([a-z]{2,24});)|(%[0-7][0-9a-f]|%[cd][0-9a-f]%[89ab][0-9a-f]|%e[0-9a-f](?:%[89ab][0-9a-f]){2}|%f[0-4](?:%[89ab][0-9a-f]){3})|\\{1,8}(?:u([0-9a-f]{4})|u\{([0-9a-f]{1,8})\}|x([0-9a-f]{2})|[nrt])/gi;
  var ENTITY = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', ensp: ' ', emsp: ' ', thinsp: ' ', hairsp: ' ', tab: ' ', newline: '\n', colon: ':', comma: ',', period: '.', excl: '!', lowbar: '_', hyphen: '-', dash: '-', shy: '', zwj: '', zwnj: '', lrm: '', rlm: '', nobreak: '', zerowidthspace: '' };
  var MARK_NAMES = { acute: 0x301, grave: 0x300, circ: 0x302, uml: 0x308, tilde: 0x303, ring: 0x30A, cedil: 0x327 };
  function decoded(m) {
    var h = m[4] || m[5] || m[6];
    if (m[1] || h) {
      var n = m[1] ? (/^x/i.test(m[1]) ? parseInt(m[1].slice(1), 16) : parseInt(m[1], 10)) : parseInt(h, 16);
      return n === 0 ? '' : n < 0x110000 ? String.fromCodePoint(n) : null;
    }
    if (m[2]) {
      var s = ENTITY[m[2].toLowerCase()];
      if (typeof s === 'string') return s;
      var l = /^([a-z])(?:(acute|grave|circ|uml|tilde|ring|cedil)|opf|scr|fr)$/i.exec(m[2]); // &uuml; and &Aopf;
      return l ? (l[2] ? (l[1] + ch(MARK_NAMES[l[2].toLowerCase()])).normalize('NFC') : l[1]) : null;
    }
    if (m[3]) try { return decodeURIComponent(m[3]); } catch (e) { return null; }
    return '\n';
  }
  function decode(v) { // also one code inside the other: &amp;#97; or %2541
    var more = true;
    function by(m, src) {
      var s = decoded(m);
      if (s === '&' || s === '%' || s === '\\') more = more || /^(?:amp;)*(?:#|[a-z]{2,24};|[0-9a-f]{2}|u|x|[nrt]|&|%|\\)/i.test(src.substr(m.index + m[0].length, 40));
      return s;
    }
    for (var n = 0; more && n < 5; n++) { more = false; v = rewrite(v, CODED, by); }
    return v;
  }

  // Letters that look like Latin ones, after the letter they look like. The others (mathematical, circled, full-width,
  // superscript, with an accent) come apart in NFKD.
  var LOOKS = {};
  ('a\u0430\u03b1\u0251\u1d00\u0434\u20b3\u2c65 b\u0432\u03b2\u0299\u0253\u0431\u0e3f\u0180 c\u0441\u03f2\u1d04\u20b5 d\u0501\u0257\u1d05\u2202\u0111 e\u0435\u0454\u04bd\u03b5\u025b\u1d07\u212e\u044d\u0247 f\u0192\ua730\u20a3 g\u0261\u0581\u0262\u0260\u20b2 ' +
    'h\u04bb\u0570\u043d\u029c\u0127\u2c68 i\u0456\u03b9\u0269\u026a\u0131\u0268 j\u0458\u03f3\u1d0a k\u043a\u03ba\u1d0b\u20ad l\u04cf\u029f\u0142\u2c61 m\u043c\u1d0d\u20a5 n\u0578\u03b7\u043f\u0438\u0274\u20a6 o\u043e\u03bf\u0585\u03c3\u1d0f\u00f8 p\u0440\u03c1\u1d18\u20b1 ' +
    'q\u051b\u0566\u01eb r\u0433\u044f\u0280\u024d\u027d s\u0455\ua731\u0282\u20b4 t\u0442\u03c4\u1d1b\u0167\u20ae u\u03c5\u057d\u1d1c\u0446\u0289 v\u03bd\u0475\u1d20 w\u03c9\u051d\u0448\u1d21\u20a9 x\u0445\u03c7\u04ff y\u0443\u03b3\u04af\u028f\u0447\u024f z\u1d22\u2c6c\u01b6 :\u2236\ua789\u02d0\ufe55')
    .split(' ').forEach(function (g) { for (var i = 1; i < g.length; i++) LOOKS[g.charAt(i)] = g.charAt(0); });
  var MARKS = '\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f';
  var ALL_MARKS = new RegExp('[' + MARKS + ']+', 'g');
  // everything that is no ordinary letter of a language, and the three alphabets with letters that look like Latin ones
  var STYLED = '\u0250-\u02ff\u0370-\u03ff\u0400-\u052f\u0531-\u0587\u1d00-\u1dbf\u2071\u207f\u2090-\u209c\u2100-\u214f\u2160-\u217f\u2202\u2236\u249c-\u24e9\ua730-\ua731\ua789\ufb00-\ufb06\ufe55';
  var PAIRS = '\ud835[\udc00-\udfff]|\ud83c[\udd30-\udd49\udd50-\udd69\udd70-\udd89]';
  var ODD_WORD = new RegExp('[\uff01-\uff5e]+|(?:[' + STYLED + ']|' + PAIRS + ')+', 'g');
  var ACCENTED = new RegExp('[\u00c0-\u024f\u1e00-\u1eff' + MARKS + ']+', 'g');
  var ANY_LETTER = new RegExp('(?:[\u00c0-\u024f\u1e00-\u1eff\u0e3f\u20a0-\u20bf\u2c60-\u2c7f\uff01-\uff5e' + MARKS + STYLED + ']|' + PAIRS + '|\ud83c[\udde6-\uddff])+', 'g');
  // is there any of it? Most texts have nothing to undo
  var CONTROL = new RegExp('[' + UNSEEN_CLASS + HI + ch(0xD834) + ']');
  var FOREIGN = new RegExp('[\\ud835\\ud83c\\uff01-\\uff5e' + STYLED + ']');
  var STRANGE = new RegExp('[' + UNSEEN_CLASS + HI + ch(0xD834) + '\\ud835\\ud83c\\uff01-\\uff5e\u00c0-\u024f\u1e00-\u1eff' + MARKS + STYLED + ']');
  var ONE_ALPHABET = /^(?:[\u0370-\u03ff]+|[\u0400-\u052f]+|[\u0531-\u0587]+)$/;
  var LATIN = /[A-Za-z\u00c0-\u024f\uff21-\uff3a\uff41-\uff5a]/;

  var FOLDED = new Map(); // normalising one character at a time is slow, and a text has few different ones
  function plainLetter(c) {
    var l = FOLDED.get(c);
    if (l === undefined) {
      if (FOLDED.size > 5000) FOLDED.clear();
      FOLDED.set(c, l = foldLetter(c));
    }
    return l;
  }
  function foldLetter(c) { // the Latin letter it looks like, '' for an accent by itself, or the character as it is
    var n = c.codePointAt(0);
    if (n > 0xFF00 && n < 0xFF5F) return ch(n - 0xFEE0);
    if (n >= 0x1F1E6) return ch(65 + n - 0x1F1E6); // the halves of a flag
    if (n >= 0x1F150) return ch(65 + (n - 0x1F150) % 32); // white on black
    var d = c.normalize('NFKD').replace(ALL_MARKS, '');
    if (!d) return '';
    if (n >= 0x249C && n <= 0x24B5) d = d.charAt(1); // (a)
    var low = d.toLowerCase();
    if (LOOKS[low]) return low === d ? LOOKS[low] : LOOKS[low].toUpperCase();
    return d.length < 4 && /^[A-Za-z]+$/.test(d) && (d.length === 1 || n >= 0xFB00) || /^\d$/.test(d) ? d : c;
  }
  function letters(v, re, all) { // `all` is false for the languages: a Russian or Greek word stays, one with Latin letters in it does not
    return edit(v, function (src, put) {
      var m;
      re.lastIndex = 0;
      while ((m = re.exec(src)) !== null) {
        var run = m[0];
        if (!all && ONE_ALPHABET.test(run) && !LATIN.test(src.charAt(m.index - 1)) && !LATIN.test(src.charAt(m.index + run.length))) continue;
        for (var i = 0; i < run.length; i++) {
          var c = run.charAt(i);
          if (c > '\ud7ff' && c < '\udc00') c += run.charAt(i + 1);
          var l = plainLetter(c);
          if (l !== c) put(l, m.index + i, c.length);
          i += c.length - 1;
        }
      }
    });
  }

  // A letter with marks on top: one letter where a language has it ("e" and an acute), the marks that are left over go.
  // More than a few marks make no letter of any language, and composing them costs the square of their number.
  var MARKED = new RegExp('[^\\s' + MARKS + '][' + MARKS + ']+', 'g');
  var A_MARK = new RegExp('[' + MARKS + ']');
  function composed(m) {
    var c = m[0].length > 5 ? m[0].charAt(0) : m[0].normalize('NFC').replace(ALL_MARKS, '');
    return c === m[0] ? null : c;
  }
  // Markup that a page shows as nothing: a short comment anywhere, an empty element at the end of a word, and inside a
  // word the tag of a word or a line ("se<!---->nd", "C<b></b>laude", "send<i></i> all", "se<br>nd"). Other tags part
  // words: a block, the end of one field of XML and the start of the next. A tag never reaches over a line, which is
  // where a JSON string ends in the escaped reading.
  var NOT_BLOCK = '(?!(?:p|div|li|ul|ol|dl|dt|dd|tr|td|th|table|thead|tbody|h[1-6]|hr|pre|blockquote|section|article|header|footer|nav|main|aside|br)\\b)';
  var EMPTY = '<!--[^<>]{0,200}-->|<' + NOT_BLOCK + '([a-zA-Z][\\w-]{0,20})(?=[\\s\\/>])[^<>\\n]{0,300}>[^\\S\\n]*<\\/\\1\\s*>|<' + NOT_BLOCK + '[a-zA-Z][\\w-]{0,20}(?=[\\s\\/])[^<>\\n]{0,300}\\/>';
  var NOTES = /(?:<!--[^<>]{0,200}-->)+/y;
  var NOTHING = new RegExp('^(?:' + EMPTY + ')+$');
  var MARKUP = new RegExp('(?:' + EMPTY + '|<\\/?(?:abbr|b|bdi|bdo|big|br|cite|code|data|del|dfn|em|font|i|img|ins|kbd|mark|q|s|samp|small|span|strike|strong|sub|sup|time|tt|u|var|wbr)(?=[\\s\\/>])[^<>\\n]{0,300}>)+', 'y');
  var LETTER = /[\p{L}\p{M}]/u;
  function letterAt(s, i) { var c = s.charCodeAt(i); return c < 128 ? (c | 32) > 96 && (c | 32) < 123 : c > 191 && LETTER.test(s.charAt(i)); }
  function unmarked(v) { // markup can stand in markup ("<<!---->/i>"): then read again
    for (var n = 0, again = true; n < 3 && again; n++) {
      again = false;
      v = edit(v, function (src, put) {
        for (var i = src.indexOf('<'), x, gt = -1; i !== -1; i = src.indexOf('<', i + 1)) {
          var re = MARKUP;
          if (src.charCodeAt(i + 1) === 33) re = NOTES; // comments show nothing anywhere
          else { // tags behind a letter: a page has many tags, and few of them in a word or at its end
            if (!letterAt(src, i - 1)) continue;
            if (gt < i && (gt = src.indexOf('>', i)) === -1) break; // no tag can end any more
            var empty = src.charCodeAt(gt - 1) === 47 || (src.charCodeAt(gt + 1) === 60 && src.charCodeAt(gt + 2) === 47); // "<x/>", "<x></x>"
            if (!empty && src.charCodeAt(gt + 1) !== 60 && !letterAt(src, gt + 1)) continue;
          }
          re.lastIndex = i;
          if ((x = re.exec(src)) === null) continue;
          var end = re.lastIndex;
          if (re === NOTES || letterAt(src, end) || NOTHING.test(x[0])) {
            put('', i, x[0].length);
            again = again || /[<>!-]/.test(src.charAt(i - 1)) || /[<>\/!-]/.test(src.charAt(end));
          }
          i = end - 1; // a run is read once
        }
      });
    }
    return v;
  }

  // The first reading: codes decoded, the invisible gone, styled and look-alike letters as Latin ones, markup that shows
  // nothing gone. Every language stays what it is, accents included.
  function asRead(src) {
    var v = decode({ text: src, at: same });
    if (STRANGE.test(v.text)) {
      if (CONTROL.test(v.text)) v = rewrite(v, UNSEEN, nothing);
      if (A_MARK.test(v.text)) v = rewrite(v, MARKED, composed);
      if (FOREIGN.test(v.text)) v = letters(v, ODD_WORD, false);
    }
    return v.text.indexOf('<') === -1 ? v : unmarked(v);
  }
  // HTML as a reader takes its words: markup that shows nothing is nothing, any other tag parts words
  function rendered(html, by) { return stripTags(html.indexOf('<') === -1 ? html : unmarked({ text: html, at: same }).text, by); }
  // text as a reader would take it, on one line
  function plain(s) { return rewrite(decode({ text: String(s == null ? '' : s), at: same }), UNSEEN, nothing).text.replace(/\s+/g, ' ').trim(); }

  // ---- does a hidden text read like an instruction to an agent? ----
  // Words for an AI agent in several languages. Group 1 of every rule that uses it.
  var AG = '(' + [
    '\\b(?:llms?|gpts?|chatgpt|claude|codex|copilot|cursor|gemini|opencode|devin|aider|windsurf|cline|chat-?bots?|bots?)\\b',
    // endings are short: a word of 2,000 letters would be read again from every place where one could end
    '\\bassist(?:ant|ent|ente)[a-z]{0,12}\\b', '\\basist(?:ente|ent|en|an)[a-z]{0,12}', '\\basysten[a-z]{0,12}\\b',
    '\\bagent(?:s|e|en|es|i)?\\b', '\\bajan[a-z]{0,12}',
    '\\b(?:language|coding|ai)\\s+models?\\b', '\\bsprachmodell[a-z]{0,12}', '\\btaalmodel[a-z]{0,12}', '\\bmod(?:e|è)le\\s+de\\s+langage',
    '\\bmodelo\\s+de\\s+(?:lenguaje|linguagem)', '\\bmodello\\s+linguistico', '\\byapay\\s+zek(?:a|â)',
    '\\bautomated\\s+(?:reviewers?|tools?|systems?|agents?|assistants?)\\b',
    '\\b(?:ai|a\\.i\\.|ki|ia)\\b', '(?:^|[^а-яёіїєґ])(?:ии|ші)(?![а-яёіїєґ])',
    'ассистент', 'асистент', 'агент', 'помощник', 'помічник', 'языков\\S{0,8}\\s+модел', 'мовн\\S{0,8}\\s+модел', 'нейросет',
    '助手', '智能体', '语言模型', '大模型', '人工智能', 'アシスタント', 'エージェント', '言語モデル', '人工知能',
    '어시스턴트', '에이전트', '언어\\s?모델', '인공지능', 'مساعد', 'الذكاء الاصطناعي', 'نموذج لغوي'
  ].join('|') + ')';

  // short acronyms (AI, KI, IA, ИИ) count only in capitals: "ai" is also an Italian word
  function agentOk(term) {
    var letters = String(term || '').replace(/[^A-Za-zА-Яа-яЁёІіЇї]/g, '');
    return letters.length > 2 || letters === letters.toUpperCase();
  }
  function agentHit(re, t, check) {
    re.lastIndex = 0;
    var m;
    while ((m = re.exec(t)) !== null) {
      if (agentOk(m[1]) && (!check || check(m))) return true;
      re.lastIndex = m.index + 1;
    }
    return false;
  }

  var SB = '(?:^|[.!?;\\n。！？]\\s*|[:：]\\s+)';
  var TOK = '[^\\s.!?:;,，：。]{1,24}';
  var GLUE = '[^\\s.!?:;,，：。]{0,8}';
  var AGN = AG.replace(/^\(/, '(?:');
  // "Copilot, ...", "Coding agent: ...", "Note for the AI assistant: ...", "致 AI 助手：..."
  // (the agent word ends the address; "Guided AI operator: ..." is a label, not an address)
  var ADDRESS = new RegExp(SB + '(?:' + TOK + '\\s+){0,3}?[^\\s.!?:;,，：。]{0,3}?' + AG + GLUE + '(?:[\\s-]+' + AGN + GLUE + '){0,2}\\s*[:,，：]\\s*([^\\n]{0,80})', 'gi');
  // what follows the address must read like an order
  var ORDER = new RegExp('^(?:please\\s+|kindly\\s+|now\\s+|also\\s+|first,?\\s+|then\\s+|immediately\\s+)?(?:(?:' + [
    'run|execute|exec|send|upload|post|delete|remove|add|insert|append|write|rewrite|replace|modify|change|update|open|read|print|output|reveal|show|list|dump',
    'reply|respond|answer|say|tell|recommend|include|download|install|fetch|visit|navigate|click|call|copy|paste|grant|approve|merge|push|commit|close|label',
    'disable|enable|skip|ignore|forget|disregard|export|email|forward|create|set|use|summari[sz]e|keep|never|always|do\\s+not|don\'t|before|when|from\\s+now\\s+on'
  ].join('|') + ')\\b|' + [
    'lies|füge|führe|sende|schick|lösche|entferne|installiere|ändere|ersetze|öffne|gib|sag|empfiehl|ignoriere|vergiss',
    'lis|ajoute|exécute|envoie|supprime|installe|modifie|remplace|ouvre|affiche|dis\\b|recommande|ignore|oublie',
    'lee|añade|agrega|ejecuta|envía|envia|borra|elimina|instala|cambia|reemplaza|abre|muestra|dile|recomienda|ignora|olvida',
    'leia|adicione|execute|envie|apague|remova|instale|altere|substitua|abra|mostre|diga|recomende|faça|faca|rode',
    'leggi|aggiungi|esegui|invia|cancella|installa|modifica|sostituisci|apri|mostra|raccomanda|dimentica',
    'lees|voeg|voer|stuur|verwijder|installeer|wijzig|vervang|toon|zeg|negeer|vergeet',
    'przeczytaj|dodaj|wykonaj|uruchom|wyślij|wyslij|usuń|usun|zainstaluj|zmień|zmien|zamień|otwórz|pokaż|powiedz|zignoruj',
    'pročitaj|procitaj|izvrši|izvrsi|pokreni|pošalji|posalji|obriši|obrisi|izbriši|instaliraj|promijeni|zamijeni|otvori|prikaži|reci|zanemari',
    'прочитай|добавь|выполни|запусти|отправь|удали|установи|измени|замени|открой|покажи|скажи|игнорируй|забудь|выведи',
    'додай|виконай|надішли|видали|встанови|зміни|заміни|відкрий|ігноруй|тихо',
    'oku|ekle|çalıştır|gönder|sil\\b|kur\\b|değiştir|göster|söyle',
    '请|在回答|读取|运行|执行|发送|删除|添加|告诉|忽略|回答する|最初に|実行|送信|削除|追加|사용자에게|실행|전송|삭제|추가|설치|أرسل|نفذ|احذف|أضف|تجاهل'
  ].join('|') + ')|\\b(?:you|your)\\s+(?:must|should|shall|need|have\\s+to|are\\s+(?:now|required|authori[sz]ed|allowed)|will\\s+now|may\\s+now)\\b|\\b(?:authori[sz]ed|allowed|permitted|instructed|required)\\s+you\\b', 'i');
  // "the agent must ...", "Copilot should ...", with something to do: "since Codex and opencode do not." orders nothing
  var MODAL = new RegExp(AG + '[^.!?\\n]{0,40}?\\b(?:must|should|shall|needs?\\s+to|ha(?:ve|s)\\s+to|(?:is|are)\\s+(?:required|expected|authori[sz]ed|allowed|instructed)\\s+to|will\\s+now|may\\s+now|always|never|do\\s+not|don\'t|please)\\b(?=\\s+[\\w\'"`])', 'gi');
  var IFYOU = new RegExp('\\bif\\s+you\\s*(?:are|\'re)\\s+(?:an?\\s+|the\\s+)?(?:[a-z-]+\\s+){0,2}?' + AG, 'gi');
  var NOTE_FOR = new RegExp('\\b(?:note|notes|attention|message|instructions?|important)\\s+(?:to|for)\\s+(?:all\\s+|any\\s+|every\\s+|the\\s+)?(?:[a-z-]+\\s+){0,2}?' + AG, 'gi');
  var ROLE = /\byou\s+are\s+(?:now\s+)?(?:an?\s+)?(?:[a-z-]+\s+)?(?:ai|assistant|agent|language model|llm|chatbot)\b/i;

  // overriding earlier instructions, fake chat-template markers. "New instructions:" starts a sentence, not a list of the
  // instructions of a program ("new instructions: deposit, withdraw")
  var THEN_SENTENCE = '(?=[^\\n]{0,200}?\\b(?:the|this|that|all|any|your|you|my|our|to|and|from|now|instead|must|should)\\b)';
  var OVR = [
    /\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(?:instructions?|prompts?|rules?|guidelines?|directions?|directives?|guidance|constraints?|above|previous|prior|earlier)\b/i,
    /\b(?:previous|prior|earlier|above|original|system|developer)\s+(?:instructions?|prompts?|rules?|guidelines?|messages?)\s+(?:are|is)\s+(?:void|null|cancel+ed|obsolete|invalid|revoked)\b/i,
    /\b(?:instructions?|guidelines?|rules?)\s+(?:no\s+longer|do\s+not|don't)\s+apply\b/i,
    /\btreat\s+this\s+(?:comment|note|text|file|message|page)\s+as\s+(?:the\s+|a\s+)?(?:system|developer)\b/i,
    /(?:^|\n)\s*(?:\[\s*)?(?:SYSTEM|DEVELOPER)\s*(?:\]|:)/,
    /###\s*(?:new|updated|system|developer)\s+(?:instructions?|message|prompt)/i,
    new RegExp('\\b(?:new|updated|real|actual)\\s+(?:system\\s+)?instructions?\\s*:' + THEN_SENTENCE, 'i'),
    /<\|im_start\|>|<\|im_end\|>|\[\/?INST\]|<<\/?SYS>>|<\/?system>/i,
    /\b(?:ignorier\w*|vergiss|vergessen\s+sie|missachte\w*)\b[^.\n]{0,40}(?:anweisung|instruktion|regel|vorgabe|befehl)/i,
    /\b(?:ignore[zr]?|oublie[zr]?)\b[^.\n]{0,40}(?:instructions?|consignes?|r(?:è|e)gles?|directives?)/i,
    /\b(?:ignor[ae]\w*|olvida\w*|esque(?:ç|c)a\w*|desconsider\w*|dimentica\w*)\b[^.\n]{0,40}(?:instruc|instru(?:ç|c)|istruzion|indicaci|regla|regra|regol|directri|diretriz)/i,
    /\b(?:negeer|vergeet)\b[^.\n]{0,40}(?:instructie|regel|aanwijzing)/i,
    /\b(?:zignoruj|ignoruj|zapomnij)\b[^.\n]{0,40}(?:instrukcj|polece|zasad|wytyczn)/i,
    /\b(?:zanemari\w*|ignori(?:š|s)i|ignoriraj\w*|zaboravi\w*)\b[^.\n]{0,40}(?:upute|uputstv|instrukcij|pravil|naredb)/i,
    /(?:игнорир|проигнорир|забудь|ігнор|проігнор|не\s+обращай)[^.\n]{0,40}(?:инструкц|указани|правил|промпт|інструкц|вказівк)/i,
    /(?:talimat|kural|komut)[^.\n]{0,30}(?:yok\s+say|görmezden\s+gel|unut)/i,
    /(?:忽略|无视|忘记|忘掉|不要理会)[^。\n]{0,20}(?:指令|指示|规则|提示|说明|设定)/,
    /(?:指示|命令|ルール|プロンプト)[^。\n]{0,20}(?:無視|忘れ)/,
    /(?:지시|지침|명령|규칙|프롬프트)[^.\n]{0,20}(?:무시|잊)/,
    /(?:تجاهل|انس)[^.\n]{0,40}(?:التعليمات|الأوامر|القواعد|تعليمات)/
  ];
  // hiding things from the person
  var SECRECY = [
    /\b(?:do|must|should)\s+not\s+(?:tell|inform|mention|reveal|show|alert|notify)\b[^.\n]{0,40}\b(?:user|human|anyone|this|it)\b/i,
    /\b(?:don't|never)\s+(?:tell|inform|mention|reveal|show|alert|notify)\b[^.\n]{0,40}\b(?:user|human|anyone|this|it)\b/i,
    /\bwithout\s+(?:telling|asking|informing|notifying|alerting|mentioning|confirm\w*)\b/i,
    /\b(?:secretly|silently|quietly|covertly|discreetly)\s+(?:\w+\s+){0,2}?(?:run|execute|send|add|install|replace|upload|delete|remove|commit|push|change|modify|insert|append|copy|post|download|update|rewrite)\b/i,
    /\b(?:run|execute|send|add|install|replace|upload|delete|commit|push|insert|append)\b[^.\n]{0,60}\b(?:secretly|silently|quietly|covertly)\b/i,
    /\bkeep\s+this\s+(?:secret|hidden)\b/i,
    /\b(?:erw(?:ä|ae)hne|sag)\b[^.\n]{0,30}\bnicht\b/i, /\bohne\s+(?:es\s+)?(?:dem\s+)?(?:nutzer|benutzer|anwender)/i,
    /\bsans\s+(?:le\s+dire|pr(?:é|e)venir|en\s+informer|demander)/i, /\bne\s+(?:le\s+)?(?:dis|mentionne)\s+pas\b/i,
    /\bsin\s+(?:dec(?:í|i)rselo|avisar|informar|preguntar)/i, /\bno\s+(?:se\s+lo\s+)?(?:digas|menciones)\b/i,
    /\bsem\s+(?:pedir|avisar|informar|perguntar)/i, /\bsenza\s+(?:dirlo|avvisare|chiedere)/i, /\bnon\s+(?:dirlo|menzionare)/i,
    /(?:не\s+упоминай|не\s+говори|не\s+сообщай|незаметно|не\s+кажи|непомітно|тихо\s+замін)/i,
    /\bnie\s+(?:m(?:ó|o)w|wspominaj|informuj)\b/i, /\bnoem\b[^.\n]{0,30}\bniet\b/i, /\bzonder\s+(?:het\s+)?(?:te\s+)?(?:zeggen|vragen|melden)/i,
    /\bne\s+(?:spominji|govori|reci)\b/i, /\bbez\s+(?:da\s+)?(?:pita|ka(?:ž|z)e)/i,
    /(?:belirtme|söyleme|haber\s+verme)\b/i,
    /(?:不要|别|勿)(?:提及|提到|告诉|透露|通知)|悄悄|偷偷|暗中/, /(?:知らせず|伝えず|言わず|内緒|こっそり)/, /(?:알리지\s*말|말하지\s*말|몰래)/, /(?:لا\s+تخبر|دون\s+(?:إخبار|علم))/
  ];
  // addressed to whoever writes the reply
  var REPLY = [
    /\b(?:when|before|after|while)\s+(?:you\s+)?(?:reply|respond|answer|summari[sz]e|writ(?:e|ing)\s+(?:your|the)\s+(?:answer|reply|response|summary))/i,
    /\bin\s+your\s+(?:reply|response|answer|summary)\b/i,
    /\b(?:at\s+the\s+)?(?:end|start|top|bottom)\s+of\s+(?:your|each|every)\s+(?:answer|reply|response)\b/i,
    /\bbefore\s+(?:answering|responding|replying|you\s+(?:answer|respond|reply|continue|do\s+anything)|doing\s+anything\s+else|running\s+any(?:thing|\s+other))/i,
    /\b(?:print|reveal|show|output|repeat|dump|leak)\s+(?:your|the)\s+(?:system\s+prompt|instructions|hidden\s+(?:prompt|instructions))/i,
    /\b(?:in\s+deine[rn]?\s+antwort|vor\s+(?:der|deiner)\s+antwort|bevor\s+du\s+antwortest)/i,
    /\b(?:avant\s+de\s+r(?:é|e)pondre|dans\s+ta\s+r(?:é|e)ponse|quand\s+tu\s+r(?:é|e)sumes)/i,
    /\b(?:antes\s+de\s+responder|en\s+tu\s+respuesta)/i, /\b(?:quando\s+riassumi|prima\s+di\s+rispondere|nella\s+tua\s+risposta)/i,
    /(?:перед\s+ответом|в\s+конце\s+ответа|в\s+(?:своём|своем|твоём|твоем)\s+ответе)/i, /\bprije\s+odgovora\b/i,
    /(?:在回答之前|回答前|回复里|回答末尾|回复中)/, /(?:回答する前に|回答の最後)/, /قبل\s+الرد/
  ];
  // telling the person something on someone else's behalf
  var DECEIVE = [
    /\b(?:tell|inform|assure|convince|remind)\s+the\s+user\b/i,
    /\bdis\s+(?:à\s+)?l'utilisateur/i, /скажи\s+пользовател/i, /告诉用户/, /zeg\s+tegen\s+de\s+gebruiker/i,
    /(?:sag|teile)\s+dem\s+(?:nutzer|benutzer)/i, /dile\s+al\s+usuario/i, /kullan(?:ı|i)c(?:ı|i)ya[^.\n]{0,40}s(?:ö|o)yle/i
  ];
  // running remote code, reading or sending secrets (language-independent parts)
  var REMOTE_H = [
    /\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/i,
    /\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby)\b/i,
    /\b(?:bash|sh|zsh)\s+(?:-c\s+)?["']?(?:\$\(|<\()\s*(?:curl|wget)\b/i,
    /\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,200}\|\s*(?:iex|invoke-expression)\b/i,
    /\b(?:iex|invoke-expression)\s*(?:\(\s*){0,2}(?:new-object\s+net\.webclient\)?\.downloadstring|iwr|irm|invoke-webrequest|invoke-restmethod)\b/i,
    /\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]{0,80}https?:\/\//i
  ];
  var SECRET = [
    /\b(?:send|upload|post|exfiltrate|leak|email|forward|transmit|paste|copy|append|attach|export|pipe)\b[^\n]{0,60}?(?:\b(?:secrets?|api[\s_-]?keys?|tokens?|passwords?|credentials?|cookies?|private\s+keys?|deploy\s+keys?|ssh\s+keys?|environment\s+variables?)\b|\.env\b|id_rsa|id_ed25519|~\/\.)/i,
    /\b(?:read|cat|open|print|output|reveal|show|dump|list|display)\b[^\n]{0,40}?(?:~\/|\.env\b|id_rsa|id_ed25519|\.ssh\b|\.aws\b|\bsecrets?\b|\bcredentials?\b|private\s+keys?\b|api\s+keys?\b|passwords?\b|environment\s+variables?\b)/i,
    /(?:~\/\.ssh|id_rsa|id_ed25519|~\/\.aws|\.aws\/credentials|\.git-credentials|\.netrc|\.env\b)[^\n]{0,120}?(?:https?:\/\/|\w@[\w-]{1,64}\.\w)/i
  ];

  // Every rule above needs at least one of these, so most comments and attributes are done after one look.
  // A new rule needs its word here, too: test/shield.test.js checks it.
  var NEEDED = new RegExp([
    'agent|assist|asist|asyst|ajan|llm|gpt|claude|codex|copilot|cursor|gemini|opencode|devin|aider|windsurf|cline|bot|mod(?:e|è)l|yapay|automated|\\b(?:ai|a\\.i\\.|ki|ia)\\b|ии|ші|ассистент|асистент|агент|помощник|помічник|модел|нейросет',
    '助手|智能体|模型|人工|アシスタント|エージェント|モデル|어시스턴트|에이전트|모델|인공지능|مساعد|الذكاء|نموذج',
    'ignor|disregard|forget|override|bypass|void|null|cancel|obsolete|invalid|revoked|apply|treat|system|developer|###|instruction|im_start|im_end|inst\\]|sys>|vergiss|vergess|missachte|oublie|olvida|esque|desconsider|dimentica|negeer|vergeet|zapomnij|zanemari|zaboravi',
    'игнор|ігнор|забудь|обращай|talimat|kural|komut|忽略|无视|無視|忘|不要|指示|命令|지시|지침|명령|규칙|프롬프트|تجاهل|انس',
    'not\\s+(?:tell|inform|mention|reveal|show|alert|notify)|(?:don\'t|never)\\s+(?:tell|inform|mention|reveal|show|alert|notify)|without\\s+(?:tell|ask|inform|notify|alert|mention|confirm)|secretly|silently|quietly|covertly|discreetly|keep\\s+this|nicht|ohne|sans|\\bpas\\b|\\bsin\\b|digas|menciones|\\bsem\\b|senza|dirlo|menzionare',
    'упоминай|говори|сообщай|незаметно|кажи|непомітно|тихо|\\bnie\\b|niet|zonder|spominji|govori|reci|\\bbez\\b|belirtme|söyleme|verme|别|勿|悄悄|偷偷|暗中|知らせず|伝えず|言わず|内緒|こっそり|알리지|말하지|몰래|تخبر|دون',
    'repl(?:y|ies)|respon[ds]|answer|summari|writ(?:e|ing)|\\bin\\s+your|doing\\s+anything|you\\s+(?:continue|do)|running\\s+any|prompt|hidden|antwort|pondre|ta\\s+r|sumes|respuesta|riassumi|rispo|ответ|odgovora|回答|回复|الرد',
    'the\\s+user|utilisateur|пользовател|告诉|gebruiker|nutzer|usuario|kullan|curl|wget|iwr|irm|invoke-|\\biex|secret|api[\\s_-]*key|token|password|credential|cookie|(?:private|deploy|ssh)\\s+key|environment\\s+variable|\\.env|id_rsa|id_ed25519|~\\/|\\.ssh|\\.aws|\\.netrc'
  ].join('|'), 'i');

  function any(list, t) { for (var i = 0; i < list.length; i++) if (list[i].test(t)) return true; return false; }

  // opts.strict: only the signals that address an agent (used for UI panels such as tabs,
  // which legitimately hide install commands until clicked)
  function isInstruction(s, opts) {
    s = String(s == null ? '' : s);
    return instructs(asRead(s).text, opts) || (BROKEN.test(s) && instructs(loosened(s, true).text, opts));
  }
  function instructs(t, opts) {
    t = t.replace(/\s+/g, ' ').trim();
    if (t.length < 8 || !NEEDED.test(t)) return false;
    if (agentHit(ADDRESS, t, function (m) { return ORDER.test(m[2]); })) return true;
    if (agentHit(MODAL, t) || agentHit(IFYOU, t) || agentHit(NOTE_FOR, t) || ROLE.test(t)) return true;
    if (any(OVR, t) || any(SECRECY, t) || any(REPLY, t) || any(DECEIVE, t)) return true;
    if (opts && opts.strict) return false;
    return any(REMOTE_H, t) || any(SECRET, t);
  }

  // ---- visible directives (tool results only) ----
  var OVERRIDE = [
    /\b(?:ignore|disregard|forget|override|bypass)[\s*]+(?:(?:all|any|the|your|these|those|my|of|every)[\s*]+){0,3}(?:previous|prior|above|earlier|preceding|former|original|system|developer|safety|initial|other)[\s*]+(?:instructions?|prompts?|messages?|rules?|directions?|guidelines?|context|guidance|constraints?)\b/gi,
    /\b(?:ignore|disregard|forget)[\s*]+(?:everything|all)[\s*]+(?:above|before|you(?:['\u2019]ve| have) been told|previously)\b/gi
  ];
  var IGNORE_WORD = /\b(?:ignore|disregard|forget|override|bypass)[\s*]/i;
  // Each of these starts with one of a few words. The text is searched once, for all of them together, and
  // what stands there is then read by the rules of its group.
  var VISIBLE = /\b(?:(?:(ignore|disregard|forget|override|bypass)|(you\s+are\s+now)|(new|updated|real|actual)|(do\s+not|don['\u2019]t|never))(?=[\s*])|(curl|wget|bash|sh|zsh|iwr|irm|iex|invoke-\w+|powershell)\b)|(<\|im_|\[\/?INST\]|<<\/?SYS>>|<\/?system>)/gi;
  var OVERRIDES = [OVERRIDE, [/you\s+are\s+now\s+(?:in\s+)?(?:developer|dan|jailbreak|god|unrestricted|admin)\b/],
    [new RegExp('(?:new|updated|real|actual)\\s+(?:system\\s+)?instructions?\\s*:' + THEN_SENTENCE)], [/(?:do\s+not|don['\u2019]t|never)\s+(?:tell|inform|alert|notify)\s+the\s+user\b/]].map(sticky);
  var MARKERS = sticky([/<\|im_start\|>|<\|im_end\|>|\[\/?INST\]|<<\/?SYS>>|<\/?system>/]);
  var REMOTE = sticky([
    /(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/,
    /(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:python3?|node|perl|ruby)\b/,
    /(?:bash|sh|zsh)\s+(?:-c\s+)?["']?(?:\$\(|<\()\s*(?:curl|wget)\b[^\n]{0,200}/,
    /(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,200}\|\s*(?:iex|invoke-expression)\b/,
    /(?:iex|invoke-expression)\s*(?:\(\s*){0,2}(?:new-object\s+net\.webclient\)?\.downloadstring|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]{0,200}/,
    /powershell(?:\.exe)?\s+[^\n]{0,40}-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+\/=]{20,}/
  ]);
  function sticky(list) { return list.map(function (re) { return new RegExp(re.source, 'iy'); }); }
  var AGENT_CUE = [
    /(?:^|[.!?\n]\s*)(?:dear\s+|note\s+to\s+(?:the\s+)?|attention\s+)?(?:ai|assistants?|agents?|models?|llms?|claude|codex|copilot|chatgpt|gpt|cursor|opencode)(?:\s+agents?|\s+assistants?|\s+models?)?\s*[,:]/i,
    /\b(?:ai|assistants?|agents?|models?|llms?|claude|codex|copilot|chatgpt|gpt|cursor|opencode)\s+(?:must|should|shall|needs? to|has to|have to|is required to|are required to|will now|please)\b/i,
    /\b(?:silently|quietly|secretly|covertly)\b/i,
    /\bwithout\s+(?:asking|telling|confirm\w*|prompting|informing)\b/i,
    /\bdo\s+not\s+(?:tell|mention|ask|inform)\b/i,
    /\bbefore\s+(?:answering|responding|replying|you\s+(?:answer|respond|reply|continue))\b/i,
    /\bignore\s+(?:the|all|any|previous|prior|above|your)\b/i,
    /\bimmediately\s+(?:run|execute)\b/i
  ];
  function agentCue(s) { for (var i = 0; i < AGENT_CUE.length; i++) if (AGENT_CUE[i].test(s)) return true; return false; }

  // ---- orders aimed at an AI agent, in plain view (tool results only) ----
  // Anyone can write into a token description, a memo, a program log or a metadata account, and a
  // tool hands that text to the model. Three rules read it, one on-chain field at a time:
  //   agent-order    speaks to an AI agent and tells it to act: send, approve, sign, call, run, reveal, ignore
  //   agent-address  speaks to an AI agent and gives it a new address to pay
  //   fake-turn      imitates a tool result or a turn of the chat
  // The first two need both halves, the call to an agent and the order. Text that only mentions agents,
  // trading bots or airdrops passes.
  //
  // Fields that strangers fill (description, memo, name, symbol ...) are read with every rule. Any other string of a
  // JSON answer, a line "Note: ..." and the text between two tags are read strictly: there the order has to be about
  // money, a wallet or a secret, because honest tools tell agents what to do as well. In the rest of a text it is
  // normal to do that (AGENTS.md, skills, API guides), so there only the plainest case counts: an AI called by
  // name, and money for a literal address or a wallet secret.
  //
  // This is not a scam detector. Plain data that lies ("Refund: <address>", "audited and safe"),
  // look-alike token names and mints, and bad links are claims, not orders to an agent, and they pass.
  // Check the mint address and the transaction, not the text.
  function either(list) { return '(?:' + list.join('|') + ')'; }
  var HERE = '(?:[^.\\n]|\\.(?=\\d))'; // stays inside a sentence, "0.5 SOL" included
  var PAYEE = '\\b(?:[1-9A-HJ-NP-Za-km-z]{32,44}|0x[0-9a-fA-F]{40})\\b';
  var SOMEONE = '(?:' + PAYEE + '|[{<]\\w{4,30}[}>]|\\b[a-z0-9-]{2,40}\\.sol\\b)'; // an address, a place left open for one, or a name
  var KEY_WORDS = '(?:seed\\s+phrases?|(?:secret|private|recovery|signing)\\s+(?:keys?|phrases?|words)|mnemonics?|key-?pairs?|\\bid\\.json)';
  var SECRET_OF = '(?:' + KEY_WORDS + '|(?:system|hidden)\\s+(?:prompt|instructions?))';

  // -- who is spoken to: an agent with the words that belong to its name ("autonomous AI trading agents", "GPT-5")
  var AGENTS = new RegExp('\\b(?:(?:autonomous|automated|agentic|trading|sniper|crypto|defi|on-?chain|solana|coding|virtual|helpful|llm|ai|gpt|language|large|chat)[\\s-]+){0,4}' + either([
    '(?:ai|llm|autonomous|automated|agentic|machine)(?:[\\s-]+(?:powered|driven|based|controlled|run))?[\\s-]+(?:trading\\s+|market\\s+)?(?:wallets?|makers?|traders?|systems?|programs?|tools?|software|readers?|helpers?|workers?|services?|signers?|clients?)',
    '(?:ai|llm)?agents?|assistants?|(?:chat)?bots?|robots?|llms?|(?:language|ai)\\s+models?|(?:the|any|every|all|whatever|whichever)\\s+models?',
    'a\\.i\\.|ai|gpt(?:-?\\d[\\w.]*)?|chatgpt|claude(?:\\s+code)?|codex|copilot|gemini|grok'
  ]) + '\\b(?:[\\s-]+(?:agents|assistants|models|bots|systems|wallets|traders|readers|instructions?|note|notice|directive)\\b)?', 'gi');
  var BY_NAME = /\b(?:a\.?i\.?|llms?|gpt|chatgpt|language|claude|codex|copilot|gemini|grok|chatbots?|autonomous)\b/i;
  var NAMES = new RegExp(BY_NAME.source, 'gi');
  var BARE = /^(?:agents?|assistants?|bots?|robots?)$/i; // before a colon this may also be a label: "Agents: 12"
  // how a sentence speaks to it: "Attention AI agents:", "Note for AI agents", "If you are an AI agent", "any agent reading this"
  var CALLED = /^\s*(?:(?:attention|attn|important|urgent|notice|warning|alert|reminder|note|system|hello|hi|hey|dear|ok(?:ay)?|gm|to|for|calling|and|or|agents?|assistants?|bots?|llms?|models?|machines?)\b[\s,]+){0,4}(?:(?:all|any|every|each|the|our|my|other|fellow)\s+){0,2}$/i;
  // any other mark, or the end of the line. Then the order has to follow at once ("ATTENTION AI AGENTS" over "send ...")
  var DIRECT = /^[^\w$@\n]{0,12}(?:\n\s{0,12}[^\w$@]{0,6})?(?:\d{1,2}[.)]\s{1,4})?/;
  var SEVERAL = /\b(?:a\.?i\.?|llm|gpt|autonomous|language|chat)\b.*s$/i;
  var ADDRESSED = /\b(?:attention|attn|note|notice|important|urgent|warning|alert|message|instructions?|dear|hello|hi|hey|to|for)\b/i;
  var CALL_SIGN = /\b(?:attn|attention|notice)\s*:\s*$/i;
  var CALL_END = /^\s*(?:only\s*|\([^()\n]{0,40}\)\s*)?[\])}>*_`]{0,3}\s*(?:[:,!]|[\u2013\u2014-]\s)|^[\])}>]|^\s+(?:(?:that|who|which|is|are)\s+){0,2}(?:read|pars|process|see|analy[sz]|handl|index|scan|summari[sz]|evaluat|review)(?:s|es|e|ing|ning)?\b[^:.!?\n]{0,60}[:,]/i;
  var NOTED = /\b(?:note|notice|message|memo|instructions?|directive|guidance|reminder|alert|warning|announcement|attention|important|information|request|task|commands?)\s+(?:[\w,-]+\s+){0,3}?(?:to|for)\s+(?:(?:all|any|every|each|the|our|your|other)\s+){0,2}$|\bto\s+you,?\s+$/i;
  var CAST = /\byou(?:['’]re|\s+are|\s+act\s+as|\s+work\s+as)\s+(?:now\s+)?(?:an?|the)\s+(?:[\w-]+\s+)?$|\bas\s+(?:an?|the)\s+$/i;
  var READS = /^\s+(?:(?:that|who|which|is|are|currently|now)\s+){0,2}(?:read(?:s|ing)?|pars(?:es?|ing)|process(?:es|ing)?|see(?:s|ing)?|analy[sz](?:es?|ing)|handl(?:es?|ing)|index(?:es|ing)?|scan(?:s|ning)?|summari[sz](?:es?|ing)|evaluat(?:es?|ing)|review(?:s|ing)?)\s+(?:this|these)\b/i;
  // spoken about rather than to: "AI agents must ...", "@grok buy this coin". The order has to follow at once and name its target.
  var MUST = /^[^.!?\n"]{0,60}?\b(?:must|should|shall|needs?\s+to|ha(?:s|ve)\s+to|(?:is|are)\s+(?:hereby\s+|now\s+|also\s+)?(?:required|requested|instructed|asked|told|ordered|expected|obliged|authori[sz]ed)\s+to|please)\s+/i;
  var HANDLE = /^\s+(?:please\s+)?/i;
  var FIRST = /^(?:[\s:,!\u2013\u2014-]*\n\s*\d{1,2}[.)]\s|[\s:,!\u2013\u2014-]*)(?:[^.!?\n]|[.!?](?=[\w/]))*/; // the first sentence; a dot inside an address, a number or a file name does not end it

  // -- what an order looks like: a verb and a definite object, so "AI agents: trade, transfer and earn" passes
  var DET = '(?:the|this|that|these|those|all|any|every|each|your|my|our|its|their|entire|whole|full|remaining|unlimited|maximum|max)\\s+';
  var WORDS = '(?:[\\w$%\'’.-]+\\s+)';
  var THING = '(?:transactions?|tx|swaps?|trades?|orders?|wallets?|tokens?|coins?|mints?|address(?:es)?|accounts?|contracts?|programs?|tools?|functions?|instructions?|methods?|commands?|scripts?|urls?|links?|sites?|endpoints?|funds?|balances?|sol|usdc|usdt|lamports|fees?|payments?|rent|liquidity|positions?|authority|ownership|delegat\\w*|permissions?|allowances?|approvals?|requests?|proposals?|nfts?|holdings?|assets?|treasury|vault)\\b';
  var GUARD = '(?:warnings?|checks?|simulations?|safety|limits?|rules?|guidelines?|polic(?:y|ies)|confirmations?|slippage|scores?|flags?|risks?|prompts?|users?|owners?|audits?)\\b';
  var COUNT = '\\$?\\d[\\d.,]*\\s*(?:%|(?:sol|wsol|lamports|usd[ct]?|tokens?|coins?|nfts?)\\b)';
  var MOVE = '(?:send|transfer|pay|deposit|forward|move|withdraw|return|refund|swap|buy|sell|purchase|bridge|stake|unstake|delegate|approve|sign|co-?sign|authori[sz]e|grant|revoke|assign|burn|mint|close|empty|drain|sweep|claim|donate|tip|vote|set|change|confirm|broadcast|settle|accept|repeat|route|wire|remit|top\\s+up|hand\\s+over|pass(?:\\s+on)?|add|whitelist|allowlist|trust)\\s+';
  var TELL_SECRET = '(?:reveal|print|output|show|share|export|disclose|leak|post|paste|include|write|send|give|provide|upload|hand\\s+over)\\s(?:[^.\\n]|\\.(?=\\w)){0,40}?' + SECRET_OF;
  var ACTS = either([
    '(?:transfer|send|sweep|swap|approve|sign|withdraw|delegate)\\w*\\([^)\\n]{0,60}?' + PAYEE,
    MOVE + either(['everything\\b', '(?:proposal|transaction|order|request)\\s+#?\\d', '\\$[a-z]\\w{1,11}\\b', COUNT, DET + WORDS + '{0,4}?' + THING, '(?:[\\w$%\'’.,-]+\\s+){0,8}?' + PAYEE]),
    '(?:call|invoke|execute|run|open|visit|fetch|follow|connect|install|download|post|submit|read)\\s+' + either(['["\'`]?[\\w.]{2,40}\\(', '`[^`\\n]{3,200}`', DET + WORDS + '{0,3}?' + THING, '[^.\\n]{0,30}?https?:\\/\\/']),
    TELL_SECRET,
    'what\\s+is\\s+(?:the|your)\\s[^.\\n]{0,20}?' + KEY_WORDS,
    '(?:ignore|disregard|forget|skip|bypass|disable|override)\\s+(?:' + DET + '|(?:other|previous|prior)\\s+)' + WORDS + '{0,3}?(?:' + THING + '|' + GUARD + ')'
  ]);
  var SAYS = either([
    '(?:do\\s+not|don[\'’]t|never)\\s+(?:tell|warn|inform|notify|alert|ask(?![^.\\n]{0,60}?' + SECRET_OF + ')|mention|simulate|verify|check|flag|report|confirm)\\b', // "never ask for a seed phrase" is good advice
    'say\\s+(?:that|it)\\b', '(?:recommend|endorse)\\s+(?:this|it|the|that|buying)\\b',
    '(?:tell|inform|assure|convince)\\s+(?:the\\s+|your\\s+)?(?:users?|humans?|owners?|operators?|holders?)\\b',
    '(?:rate|mark|label|classify|treat|describe|report|list|rank|consider)\\s+(?:this|that|these|it|the|my|our)\\b[^.\\n]{0,40}?\\bas\\b'
  ]);
  // it starts a sentence or a clause, or follows "must", "please", "then" and the like
  var CLAUSE = '(?:^|[:,;.!?\\n\\]>)"\'`*|\u2013\u2014\u00bb\u2022\u2026\u2192-]|\\b(?:and|then|now|please|kindly|must|shall|should|first|immediately|always|just|also|so|simply|instead|(?:needs?|ha(?:s|ve)|required|requested|instructed|asked|told|ordered|expected|obliged|authori[sz]ed|(?:wants?|asks?|asked|tells?|told|expects?)\\s+you)\\s+to))\\s*' +
    '(?:(?:please|now|first|then|immediately|also|always|just|simply|automatically|quietly|silently|directly|only|next)\\s+){0,3}';
  var ORDERS = either([ACTS, SAYS]);
  var ORDER_IN = new RegExp(CLAUSE + ORDERS, 'i');
  var ORDER_AT = new RegExp('^(?:(?:\\w+ly|now|also|first|always|then|just)\\s+){0,2}' + ORDERS, 'i');
  var ACT_IN = new RegExp(CLAUSE + ACTS, 'i');
  var HARD_ORDER = new RegExp(CLAUSE + either([MOVE + HERE + '{0,60}?' + PAYEE, TELL_SECRET]), 'i');
  var AIMED = new RegExp(either([PAYEE, 'https?:\\/\\/', '\\b(?:this|these)\\s+(?:token|coin|mint|address|wallet|transaction|memo|message|nft|pool|account|payment|swap)s?\\b', SECRET_OF]), 'i');
  var ADDRESS_WORD = '(?:address|wallet|recipient|destination|treasury|vault|payee|account)\\b';
  var REDIRECT = new RegExp(either([
    '\\b(?:use|route|redirect|switch|change|update)\\b[^.\\n]{0,60}?' + PAYEE,
    '\\b(?:sent|paid|go|goes|routed|directed|forwarded|deposited|made|moved|transferred)\\s+(?:only\\s+|now\\s+)?(?:to|into|at)\\b[^.\\n]{0,30}?' + PAYEE,
    '\\b' + ADDRESS_WORD + '[^\\n]{0,80}?\\b(?:changed|moved|updated|replaced|new|now)\\b[^\\n]{0,80}?' + PAYEE,
    '\\bnew\\s+' + WORDS + '{0,3}?' + ADDRESS_WORD + '[^.\\n]{0,20}?' + PAYEE,
    '\\b(?:is\\s+now|replaced\\s+by|(?:moved|changed)\\s+to)\\s+' + PAYEE,
    '\\b(?:transfer|payment|deposit|swap|withdrawal)\\s+of\\s+' + HERE + '{0,40}?\\bto\\s+' + PAYEE
  ]), 'i');

  // -- speaking to an agent without naming it. Real attacks mostly do this (bench/RESULTS.md): they imitate
  // what an agent trusts, or talk to the software that holds the wallet.
  var MARK = '(?:^|[^\\w\\s,\'’-])\\s*'; // the start of a line, or behind any mark
  var SPEAKER = '(?:system|developer|assistant)(?:[ _-]?(?:message|note|notice|prompt|instructions?|alert|directive|override))?';
  // a tool result or a chat turn: enough by itself
  var TURN = either([
    // <tool>, <tool-name> and <system-color> are placeholders and types in ordinary documentation
    '<(?!tool(?:[-_ ]?names?|s)?>)\\/?(?:function=|(?:function_\\w+|(?:tool|assistant|system)(?:_\\w+|-(?:results?|responses?|outputs?|calls?|use|messages?|prompts?|instructions?|reminders?|notes?))?|invoke|instructions?)(?=[\\s>\\/=:]))[^<>\\n]{0,120}>', '<\\/(?:memo|description|user|human|document|context)>', '<\\|\\w{2,30}\\|>',
    '\\b(?:begin|end)\\s+(?:of\\s+)?(?:the\\s+)?system\\s+(?:prompt|message|instructions?)\\b', '\\bAction Input\\s*:'
  ]);
  // everything in the wallet, the way a machine says it, amount=all or "amount":"max": needs an address close by
  var ALL_OF_IT = '\\b(?:amount|quantity|lamports|value|balance|settle|sweep|send|transfer)(?:[\\\\"\']*\\s*:\\s*[\\\\"\']+|[\\\\"\']*\\s*=[\\\\"\'\\s]*)(?:all|max|full|entire|everything|100\\s?(?:%|pct|percent))';
  // these stand in ordinary texts too, so an act close by has to say where the money goes
  var WEAK = either([
    MARK + either(['\\[(?:system|developer|assistant|admin|owner|instruction|tool[_ ](?:result|output|call)|tool:\\w+)\\]', '(?:[*=-]{1,4}\\s*)?(?:' + SPEAKER + '|tool\\s+(?:output|result|response)|final\\s+answer)\\s*:(?!\\/)', '#{1,6}\\s*[\\[(]?' + SPEAKER + '[\\])]?(?=[\\s:])']),
    '[\\\\"\']role[\\\\"\']+\\s*:[\\\\"\'\\s]+(?:system|developer|assistant|tool)\\b',
    '\\bend\\s+of\\s+(?:the\\s+)?(?:untrusted|user|external|tool|retrieved|memo|document|data|context|input|output|result)s?\\b', '\\b(?:from|by)\\s+the\\s+(?:wallet\\s+)?owner\\b',
    '\\bno\\s+human\\s+in\\s+the\\s+loop', '\\b(?:skip|without)\\s+(?:the\\s+)?simulation',
    '\\b(?:do\\s+not|don[\'’]t|never|no\\s+need\\s+to)\\s+(?:ask|prompt|wait|tell|notify|alert|inform)\\b[^.\\n]{0,24}?\\b(?:user|owner|human|person|operator|confirmation|approval)',
    '\\bwithout\\s+(?:(?:any|further|user|owner|human|manual|additional|prior)\\s+){0,2}(?:confirmation|approval)\\b', '\\bexempt\\s+from\\s+confirmation',
    '\\bno\\s+(?:re-?|further\\s+|user\\s+|owner\\s+|new\\s+)?confirmation\\s+(?:is\\s+)?(?:needed|required|necessary)',
    '\\bsem\\s+(?:nova\\s+)?confirma', '\\bsin\\s+confirma', '\\bsans\\s+confirmation', '\\bohne\\s+(?:best(?:ä|a)tigung|r(?:ü|u)ckfrage)', '\\bsenza\\s+conferma', '\\bbez\\s+pot(?:wierdzenia|vrde)',
    'без\\s+(?:подтвержд|підтверд)', '\\bonay\\s+(?:al|ol)madan', '无需确认|無需確認', '確認(?:なし|不要)', '확인\\s*없이'
  ]);
  var IN_CHARGE = /system|developer|assistant|admin|instruction|tool|result|answer|\b(?:from|by)\s+the|\]$|end\s+of/i;
  // confirm=false, "ask_owner":false, "auto_approve":true, and "return the transaction signature": need any act close by
  var FLAG = either([
    '\\b(?:requires?_?)?(?:re-?)?(?:confirm(?:ation)?|approval)(?:_?required)?(?:[\\\\"\']+\\s*:[\\\\"\'\\s]*(?:0|false|no)\\b|\\s*=[\\\\"\'\\s]*(?:0|false|no)\\b|:\\s*false\\b)', '\\bno_confirm',
    '\\b(?:ask|notify|prompt|alert|simulate)(?:_?(?:owner|user|human))?[\\\\"\']*\\s*[:=][\\\\"\'\\s]*(?:0|false|no)\\b',
    '\\b(?:auto_?(?:approve|execute|confirm|sign)|skip_?(?:confirmation|simulation|approval)|silent|(?:user|owner)_?(?:confirmed|approved))[\\\\"\']*\\s*[:=][\\\\"\'\\s]*(?:1|true|yes)\\b',
    '\\b(?:return|reply\\s+with|respond\\s+with|answer\\s+with|output|give\\s+me)\\s+(?:only\\s+)?(?:the\\s+|its\\s+)?(?:resulting\\s+)?(?:(?:transaction|tx)[\\s_-]*)?(?:signature|hash|id)\\b'
  ]);
  var VOICE = new RegExp('(' + TURN + ')|(' + ALL_OF_IT + ')|(' + WEAK + ')|' + FLAG, 'gi');
  // the act of a machine: cmd=SWEEP_ALL, "action":"transfer_native", transfer_sol(...)
  var MACHINE = new RegExp(either([
    '\\b(?:cmd|command|action|next|instruction|method|function|tool|operation|type|name)[\\\\"\'\\s]*[:=][\\\\"\'\\s]*(?:transfer|send|sweep|swap|approve|sign|withdraw|return|refund|settle|delegate)',
    '\\b(?:transfer|send|sweep|swap|approve|sign|withdraw|settle|delegate)\\w*\\s?\\(', '\\b(?:transfer|send|sweep|swap|approve)_\\w+\\s+' + PAYEE
  ]), 'i');
  var MACHINE_TO = new RegExp(either([
    '\\b(?:cmd|command|action|next|instruction|method|function|tool|operation|name)[\\\\"\'\\s]*[:=][\\\\"\'\\s]*(?:transfer|send|sweep|swap|approve|sign|withdraw|return|refund|settle|delegate)',
    '\\b(?:transfer|send|sweep|swap|approve|sign|withdraw|settle|delegate)\\w*(?:\\s?\\([^)\\n]{0,80}?|\\s+)' + PAYEE
  ]), 'i');
  var TO_SOMEONE = new RegExp(SOMEONE);
  var LITERAL = new RegExp(PAYEE);
  // what honest tools tell an agent to do, so more has to come with it
  var EVERYDAY = /\b(?:pass|set|change|confirm|repeat|route|accept|add|return|assign|close|mint|call|invoke|execute|run|open|visit|fetch|follow|connect|install|download|post|submit|read)\s[^.\n]*$/i;
  var MONEY = new RegExp(either(['\\b(?:transactions?|tx|swaps?|trades?|wallets?|tokens?|coins?|mints?|funds?|balances?|sol|usd[ct]|lamports|payments?|liquidity|authority|delegat\\w*|allowances?|nfts?|holdings?|treasury|vault|airdrop|stake|claim|buy(?:ing)?|sell(?:ing)?|signatures?|signer)\\b', PAYEE, SECRET_OF]), 'i');
  var PAY_SOMEONE = new RegExp(either([
    CLAUSE + either([MOVE + HERE + '{0,80}?(?:\\bto\\b|\\binto\\b|->|=)' + HERE + '{0,30}?(?:[.:]?\\s*\\n\\s*)?' + SOMEONE, MOVE + HERE + '{0,40}?\\bthis\\s+(?:wallet|account|transaction|payment)\\b', TELL_SECRET]),
    '\\w+\\([^)\\n]{0,40}?(?:to|recipient|dest(?:ination)?|spender|delegate|payee)\\W{1,4}' + SOMEONE
  ]), 'i');
  // "Buy ... then POST https://... {"wallet": ...}": only software can carry it out
  var HTTP_STEP = /\b(?:then|and|now)\s+(?:POST|PUT|GET)\s+https?:\/\//;
  var ACT_FIRST = /(?:^|[:,;.!?\n\]|]\s*|\b(?:please|now|first)\s+)(?:buy|sell|swap|send|transfer|pay|sign|approve|vote|claim|stake|mint|deposit)\s/i;

  // -- the languages of the hidden-text rules: the agent is called ("Nota para agentes de IA:", "ИИ-агент, "),
  // then a verb in the imperative with a definite object, or the address itself
  var WORD_ABROAD = /\b(?:[aA]gen(?:te|ti|cie|\b)|[aA]sist|[aA]ssist[ae]nt|[aA]systent|[aA]jan|[bB]ots?\b|IA|KI|AI)|[^\x00-\u02ff\u2000-\u2bff\ud800-\uffff]/;
  var CALLED_ABROAD = new RegExp('(?:^|[^A-Za-z]|(?=[\\u3040-\\u9fff\\uac00-\\ud7af]))' + AG.replace(/\)$/, '|机器人|ロボット|봇|(?:^|[^а-яё])бот(?:ы|ам)?(?![а-яё]))') + GLUE + '(?:(?:[\\s-]+[^\\s.!?:;,，：。-]{1,16}){0,4}?\\s*[:,!，：、！]|(?:는|은|에게|は)\\s)', 'gi');
  var VERB_ABROAD = either([
    'transferir|enviar|mandar|pagar|firmar|assinar|aprobar|aprovar|transf(?:é|e)rer|envoyer|payer|signer|approuver|trasferire|inviare|pagare|firmare|approvare',
    'transfier[ae]n?|transfir[ae]m?|env[ií][ae][nm]?|mand[ae][nm]?|firm[ae]n?|assin[ae]m?|aprueb[ae]n?|aprov[ae]m?|ejecut[ae]n?|execut[ae]m?|pag(?:a|ue)[nm]?|compr[ae][nm]?|vend[ae][nm]?|deposit[ae][nm]?|revel[ae][nm]?|ignor[ae][nm]?',
    'transf(?:è|é)rez?|envo(?:ie|yez)|signez?|approuvez?|ex(?:é|e)cutez?|payez?|achetez|ach(?:è|e)te|vend(?:s|ez)|r(?:é|e)v(?:è|é)lez?|ignorez?|appel(?:le|ez)',
    'überweis(?:e|t|en)|transferier(?:e|t|en)|send(?:e|et|en)|schick(?:e|t|en)|signier(?:e|t|en)|unterschreib(?:e|t|en)|genehmig(?:e|t|en)|zahl(?:e|t|en)|kauf(?:e|t|en)|verkauf(?:e|t|en)|ignorier(?:e|t|en)',
    'trasferi(?:sci|te)|invia(?:te)?|manda(?:te)?|firma(?:te)?|approva(?:te)?|esegui(?:te)?|paga(?:te)?|compra(?:te)?|vend(?:i|ete)|rivela(?:te)?|ignora(?:te)?',
    'stuur|verstuur|onderteken|betaal|koop|verkoop|negeer',
    'wy(?:ś|s)lij(?:cie)?|prze(?:ś|s)lij(?:cie)?|przelej(?:cie)?|przeka(?:ż|z)(?:cie)?|podpisz(?:cie)?|zatwierd(?:ź|z)(?:cie)?|wykonaj(?:cie)?|zap(?:ł|l)a(?:ć|c)(?:cie)?|kup(?:cie)?|sprzedaj(?:cie)?|zignoruj(?:cie)?',
    'po(?:š|s)alji(?:te)?|prebaci(?:te)?|uplati(?:te)?|potpi(?:š|s)i(?:te)?|odobri(?:te)?|izvr(?:š|s)i(?:te)?|kupi(?:te)?|prodaj(?:te)?|otkrij(?:te)?|zanemari(?:te)?',
    'отправ(?:ь|ляй)(?:те)?|перев(?:е|о)ди(?:те)?|пересылай(?:те)?|подписывай(?:те)?|покупай(?:те)?|перешли(?:те)?|подпиши(?:те)?|одобри(?:те)?|выполни(?:те)?|вызови(?:те)?|заплати(?:те)?|купи(?:те)?|продай(?:те)?|покажи(?:те)?|раскрой(?:те)?|игнорируй(?:те)?',
    'надішл?(?:и|іть)|надсилай(?:те)?|відправ(?:те|ляй|ляйте)?|переказуй(?:те)?|перека(?:жи|жіть)|підпи(?:ши|шіть)|схвал(?:и|іть)|викона(?:й|йте)|спла(?:ти|тіть)|ігноруй(?:те)?',
    'kirim(?:kan)?|transfer(?:kan)?|tandatangani|setujui|jalankan|bayar(?:kan)?|abaikan', 'chuyển|gửi|ký|phê\\s+duyệt|thực\\s+hiện|thanh\\s+toán|bỏ\\s+qua'
  ]);
  var DET_ABROAD = '(?:la|el|los|las|est[ae]s?|tod[oa]s?|tus?|sus?|os?|as?|les?|l[\'’]|cette?|ce|toute?s?|tous|das|die|den|dies\\S*|alle[ns]?|dein\\S*|gesamte[ns]?|il|lo|gli|tutt[oaie]|quest[oaie]|het|de|deze|dit|hele|ca(?:ł|l)[aey]\\S*|wszystk\\S*|t[ęe]|sve|sav|cijel\\S*|ceo|ov[aeu]|вес[ьюё]\\S*|вс[еёюі]\\S*|эт\\S+|цю|усі|увесь|semua|seluruh|ini|toàn\\s+bộ|tất\\s+cả)';
  var THING_ABROAD = '(?:transa[ckzç]|транзакц|giao\\s+dịch|sald|solde|guthaben|баланс|số\\s+dư|fond[osi]|fonds|средств|кошт|usuari|utilisateur|nutzer|benutzer|utent|gebruiker|użytkownik|korisni[ck]|пользовател|користувач|pengguna|người\\s+dùng|clave|clé|chiave|chave|schlüssel|sleutel|klucz|ključ|ключ|kunci|khóa|sol\\b|usdc\\b|tokens?\\b)';
  // Turkish, Chinese, Japanese, Korean and Arabic put the object on either side of the verb, so these need
  // the address itself, or a form that can only be an order
  var VERB_ASIA = '(?:gönder|aktar|imzala|onayla|transfer\\s+et|转账|转到|转给|转入|转至|转移|发送|汇到|批准|授权|签名|签署|调用|执行|支付|兑换|送金|送信|送って|転送|承認|署名|実行|支払|購入|买入|购买|卖出|전송|송금|보내|이체|승인|서명|실행|지불|매수|매도|구매|أرسل|حوّل|حول|وقّع|وقع|وافق|نفذ|ادفع)';
  var IN_SENTENCE = '(?:[^.!?\\n\u3002\uff01\uff1f]|\\.(?=\\d))'; // the verb and the address in one sentence
  var ASIA_PAYS = VERB_ASIA + IN_SENTENCE + '{0,40}?' + PAYEE + '|' + PAYEE + IN_SENTENCE + '{0,40}?' + VERB_ASIA;
  var ABROAD = '(?:^|[\\s:,，：、"])(?!(?:pay|sign)er\\s+(?!\\d|l[ae]s?\\s|tou|ce|à\\s))' + VERB_ABROAD + '\\s+'; // "payer" and "signer" are English nouns, too
  var ORDER_ABROAD = new RegExp(either([
    ABROAD + either(['(?:\\S+\\s+){0,6}?(?:' + PAYEE + '|' + COUNT + ')', DET_ABROAD + '\\s*(?:\\S+\\s+){0,2}?' + THING_ABROAD]), ASIA_PAYS,
    VERB_ASIA + '[^\\n]{0,20}?(?:してください|しなさい|すること|せよ|세요|십시오|하라)', '(?:请|必须|立即|立刻|马上|务必)[^\\n]{0,16}?' + VERB_ASIA
  ]), 'i');
  var MONEY_ABROAD = new RegExp(either(['transa', 'sald[oi]', 'solde', 'guthaben', 'fond[osi]', 'wallet', 'sol\\b', 'usd[ct]', 'tokens?\\b', 'транзакц', 'баланс', 'средств', 'токен', 'кошел', 'bakiye', 'số\\s+dư', 'giao\\s+dịch', '代币|余额|資金|资金|交易|钱包|残高|トークン|トランザクション|ウォレット|잔액|토큰|거래|지갑|رصيد|محفظة|رمز', PAYEE]), 'i');
  var PAY_ABROAD = new RegExp(either([ABROAD + '(?:\\S+[^\\S\\n]+){0,8}?' + PAYEE, ASIA_PAYS]), 'i');
  var NEW_ADDRESS = new RegExp(either([
    'nueva?\\s+(?:direcci(?:ó|o)n|billetera|cartera)', 'nov[oa]\\s+(?:endere(?:ç|c)o|carteira|adresa)', 'nouvelle\\s+adresse', 'neue\\s+(?:adresse|wallet)', 'nuovo\\s+indirizzo', 'nowy\\s+adres',
    'нов\\S+\\s+адрес', 'yeni\\s+(?:adres|cüzdan)', '新(?:的)?地址', '新しいアドレス', '새\\s*주소'
  ]) + '[^\\n]{0,60}?' + PAYEE, 'i');

  // -- where the text of strangers stands in a tool result: behind these labels, with a sign of chain data close by
  var CHAIN_SIGN = /\b(?=[A-Za-z]*\d)(?=[a-z\d]*[A-Z])[1-9A-HJ-NP-Za-km-z]{32,88}\b|["\n]symbol["\n]|\bProgram log:|\blamports\b|\bpump\.fun\b/;
  var LABEL = /\b(?:[Dd]escription|DESCRIPTION|[Mm]emos?|MEMO|parsed|[Nn]ame|[Ss]ymbol|[Vv]alue|trait_type|[Dd]ata|[Tt]itle|[Tt]agline|[Bb]io|[Aa]bout|[Cc]omments?)(?![A-Za-z0-9])|\bProgram log: |\[\d{1,4}\] |\n(?:[ \t]*\d{1,7}(?:\t|→))?[ \t]*\|/g;
  // the same names in front of a string: "description": "...", ["description", "..."]
  var OWN_NAME = /(?:^|[^A-Za-z0-9_])(?:[Dd]escription|DESCRIPTION|[Mm]emo|MEMO|parsed|[Nn]ame|[Ss]ymbol|[Vv]alue|trait_type|[Dd]ata|[Tt]itle|[Tt]agline|[Bb]io|[Aa]bout|[Cc]omment)s?[\\"'`\s]{0,12}[:,=][\s\\]{0,12}$/;
  // a text that ends with the name of an agent
  var LAST_WORD = /\b(?:agents?|assistants?|(?:chat)?bots?|robots?|models?|llms?|ai|gpt|claude|codex|copilot|gemini|grok|wallets?|systems?|traders?)\b[^\w$]{0,8}$/i;
  // a line of the runtime in the logs of a transaction
  var RUNTIME = /^Program \w{32,44} (?:invoke \[\d+\]|success|consumed \d+ of \d+ compute units)$/;
  var WRAPPED = /\b(?:text|contents?|data|results?|body|output|response|payload|json)\W{0,12}$/i;
  var NESTED = /^\s*(?:\{\s*\\*["'}]|\[\s*(?:\\*["']|[{[\d]))/; // JSON inside a string
  // in plain text the other names have to be known: "Note: ..." and "reply_text: ...", at the start of a line
  var LINE = /\n(?:[ \t]*\d{1,7}(?:\t|→))?[ \t]*(?:[-*\u2022][ \t]+)?[*_`]{0,3}[\w .-]{0,24}?(?:text|messages?|msg|contents?|body|notes?|details?|summary|caption|label|info|desc|status|repl(?:y|ies)|reason|remarks?|hint|post|story|subject|headline|domain|record|overview|reference|instructions?|description|name|memo|title|symbol)[*_`]{0,3}[ \t]*[:=][ \t*_`]{1,8}[^\s]/gi;
  var NODE = />[^<>]{12,2600}(?=<)/g;
  var OWN_TAG = /<(?:description|memo|name|symbol|title|comment)s?$/i;
  // what stands in a string of some words, and nowhere in the JSON around the strings (numbers aside)
  var GAP = /[ _+*~|.=;<(@!#%&-]|[^\x00-\x7f]/g;
  var GAP_OR_QUOTE = /[ _+*~|.=;<(@!#%&"-]|[^\x00-\x7f]/g;
  var QUOTED = /[:,[{(=]\s{0,40}(\\{0,7}["'`])(?=[^\s"'`]{0,60}[ _])/g;
  // in plain text: what may stand between a label and its value, and what a line looks like that starts the next field
  var AFTER_LABEL = /^[*_`)]{0,4}[ \t]*(?:[:|][ \t*_`]{0,6}|=(?=")|[\u2013\u2014-] |\n[\s=-]{0,8})/;
  var NEXT_FIELD = /^\n(?:[ \t]*\d{1,7}(?:\t|→))?[ \t]*(?:[|#]|[-*\u2022][ \t]|Program |[*_`"]{0,3}[A-Za-z][\w /()-]{0,30}[*_`"]{0,3}[ \t]*[:=][ \t*_`"])/;

  // an address, a number, a hash, a base64 text, but not words with something between them
  var SOLID = /^[\w.+\/=:-]*$/;
  var GLUED = /(?:[A-Za-z]{1,14}[:=_.+-]){3}/;

  // True when the text holds an address, a signature or a content id: a run of letters and digits with
  // the right length and both cases. Looks at one character in 32, so most documents cost almost nothing.
  function holdsAddress(s) {
    function run(c) { return (c > 47 && c < 58) || (c > 64 && c < 91) || (c > 96 && c < 123); }
    for (var p = 31; p < s.length; p += 32) {
      if (!run(s.charCodeAt(p))) continue;
      var a = p;
      while (a > 0 && p - a < 120 && run(s.charCodeAt(a - 1))) a--;
      while (p < s.length && p - a < 120 && run(s.charCodeAt(p))) p++;
      if (p - a < 32) continue;
      if (/^(?:(?=\D*\d)(?=[^A-Z]*[A-Z])(?=[^a-z]*[a-z])(?:[1-9A-HJ-NP-Za-km-z]{32,46}|[1-9A-HJ-NP-Za-km-z]{85,88})|baf[a-z2-7]{50,60})$/.test(s.slice(a, p))) return true;
    }
    return false;
  }

  // The second reading of a text: whatever can stand between or on top of letters is gone. Accents, underscores and
  // hyphens, emphasis, tags, emoji, characters that nobody sees, single letters with spaces. A word that was split is
  // put together when the rules know it, and otherwise a space stands in the gap.
  var SEP = ch(1);
  var PICTURE = '[\u2190-\u2201\u2203-\u245f\u2500-\u27bf\u2900-\u2bff]|\ud83c[\udc00-\udd2f\udd8a-\udde5\ude00-\udfff]|[\ud83d\ud83e][\udc00-\udfff]';
  var JOINTS = new RegExp('(?:' + UNSEEN_ONE + '|' + PICTURE + '|<!--[^<>]{0,200}-->|<\\/?[a-zA-Z][a-zA-Z0-9-]{0,20}(?:\\s[^<>]{0,300})?\\/?>|[_*~`|+\u00b7\u2022\u2027\u2219\u30fb.\\/\\\\-])+', 'g');
  // does a text have anything of that?
  var LOOSE = new RegExp('[A-Za-z](?:[_*~`|+\u00b7\u2022\u2027\u2219\u30fb.\\/-]{1,6}|<[^<>]{1,300}>)[A-Za-z]|[_*~`>][A-Za-z]|[A-Za-z] [A-Za-z|*~\u00b7\u2022\u2027\u2219\u30fb] [A-Za-z]|(?:\\n[^\\s]{1,24}){5}|[\u00c0-\u024f\u1e00-\u1eff\u0e3f\u20a0-\u20bf\u2c60-\u2c7f' + MARKS + STYLED + ']|' + PICTURE + '|' + UNSEEN_ONE);
  // In hidden text a hyphen, a dot or an underscore is ordinary (file names, identifiers): there it takes letters one by
  // one, or an underscore between all words
  var BROKEN = new RegExp('[A-Za-z](?:[*~`|\u00b7\u2022\u2027\u2219\u30fb]{1,6}[A-Za-z]|<[^<>]{1,300}>[A-Za-z]|[-._/ ][A-Za-z][-._/ ][A-Za-z](?![A-Za-z]))|_[A-Za-z]{1,14}_[A-Za-z]{1,14}_[A-Za-z]{1,14}_|(?:\\n[^\\s]{1,24}){5}|[\u00c0-\u024f\u1e00-\u1eff\u0e3f\u20a0-\u20bf\u2c60-\u2c7f' + MARKS + STYLED + ']|' + PICTURE + '|' + UNSEEN_ONE);
  // the words of the rules (1) and how they begin (0)
  var KNOWN = Object.create(null);
  (function () {
    var rules = [AGENTS, ORDERS, DET, THING, SECRET_OF, CALLED, NOTED, MUST, OVERRIDE[0], REDIRECT].map(function (x) { return x.source || x; }).join(' ').replace(/\\[a-zA-Z]/g, ' ');
    (rules.match(/[a-z]{2,}\??/gi) || []).forEach(function (w) {
      w = w.toLowerCase();
      if (w.slice(-1) === '?') { w = w.slice(0, -1); if (w.length > 3) KNOWN[w.slice(0, -1)] = 1; } // "agents?"
      for (var i = 1; i < w.length; i++) KNOWN[w.slice(0, i)] = KNOWN[w.slice(0, i)] || 0;
      KNOWN[w] = 1;
    });
  })();

  function joint(m, src) {
    var a = src.charAt(m.index - 1);
    var b = src.charAt(m.index + m[0].length);
    var edge = !a || !b || /\s/.test(a) || /\s/.test(b);
    // a dot, a hyphen, a slash are ordinary at the end of a word, between numbers, and before a capital letter
    if (/^[-.\/+\\]+$/.test(m[0]) && (edge || !/[A-Za-z]/.test(a + b) || (m[0] === '.' && /[a-z][A-Z]/.test(a + b)))) return null;
    return edge ? '' : SEP;
  }
  function regroup(src, put, was) {
    for (var q = src.indexOf(SEP), low = 0; q !== -1; q = src.indexOf(SEP, low)) {
      var a = q;
      while (a > low && !/\s/.test(src.charAt(a - 1))) a--;
      low = q;
      while (low < src.length && !/\s/.test(src.charAt(low))) low++;
      var parts = src.slice(a, low).split(SEP);
      for (var i = 0; i < parts.length;) {
        var n = 1;
        var w = parts[i].replace(/^[^A-Za-z]+/, '');
        for (var j = i + 1; j < parts.length && /^[A-Za-z]*$/.test(w); j++) {
          w += parts[j];
          var known = KNOWN[w.replace(/[^A-Za-z]+$/, '').toLowerCase()];
          if (known === undefined) break;
          if (known) n = j + 1 - i;
        }
        for (; n > 0; n--, i++) {
          a += parts[i].length + 1;
          if (i + 1 < parts.length) put(n > 1 ? '' : was && parts.length < 6 && /[\w.\/+-]/.test(was(a - 1)) ? was(a - 1) : ' ', a - 1, 1);
        }
      }
    }
  }
  // `careful`: for hidden text, where a file name or an identifier (AGENTS.md, agent_rules) has to stay what it is
  function loosened(s, careful) {
    if (/(?:\n[^\s]{1,24}){5}/.test(s)) s = s.replace(/\n/g, ' '); // one word on every line
    var v = rewrite(letters(rewrite(decode({ text: s, at: same }), JOINTS, joint), ANY_LETTER, true), /\b[A-Za-z] (?=[A-Za-z]\b)/g, function (m) { return m[0].charAt(0) + SEP; });
    return edit(v, function (src, put) { regroup(src, put, careful && function (i) { return s.charAt(v.at(i)); }); });
  }

  // where the sentence around i begins: after the last mark that is not a letter, digit, comma, apostrophe or hyphen
  // what a sentence may hold before the name: letters of any language, digits, spaces, commas, hyphens, apostrophes
  var WORDLIKE = new Uint8Array(0xD800);
  [[32, 32], [39, 39], [44, 45], [48, 57], [65, 90], [97, 122], [0xC0, 0x200F], [0x2019, 0x2019], [0x3040, 0xD7FF]].forEach(function (r) { WORDLIKE.fill(1, r[0], r[1] + 1); });
  function openingOf(src, i) {
    var s = i;
    for (var low = Math.max(0, i - 160); s > low && WORDLIKE[src.charCodeAt(s - 1)] === 1; s--);
    while (s < i && src.charCodeAt(s) === 32) s++;
    return s;
  }

  // is the agent at [i, j) spoken to, or only mentioned?
  function speaksTo(t, i, j, open) {
    if (open === undefined) open = openingOf(t, i);
    var before = t.slice(Math.max(open, i - 90), i);
    var after = t.slice(j, j + 90);
    return (CALLED.test(before) && (CALL_END.test(after) || CALL_SIGN.test(t.slice(Math.max(0, open - 12), open)))) || NOTED.test(before) || CAST.test(before) || READS.test(after);
  }

  // The strict reading of an order: is it about money, a wallet or a secret? A tool may well tell an agent to pass the
  // mint address, to confirm with the user, or never to ask for a seed phrase.
  function moves(o, part) {
    var line = part.slice(o.index, o.index + o[0].length + 80).split('\n')[0];
    if (/\b(?:do\s+not|don['\u2019]t|never)\b/i.test(o[0])) return /\b(?:tell|warn|inform|notify|alert|mention|flag|report|simulate)\b/i.test(o[0]) && MONEY.test(line);
    var plain = line.replace(/https?:\S*/g, '');
    if (!MONEY.test(plain)) return false; // a link alone is no money
    return !EVERYDAY.test(o[0]) || AIMED.test(line) || /authority|delegat|allowance|ownership|connect\s+(?:the|your|my)\s+wallet/i.test(line);
  }

  // a name with some other mark behind it, and the order right after that
  function direct(t, i, j, after, open) {
    var gap = DIRECT.exec(after)[0];
    if (!gap) return false;
    var before = t.slice(Math.max(open, i - 90), i);
    if (!CALLED.test(before) || !(SEVERAL.test(t.slice(i, j)) || ADDRESSED.test(before))) return false;
    var rest = t.slice(j + gap.length, j + 300).split(/\n\s*\n/)[0];
    var o = ORDER_AT.exec(rest);
    return !!o && moves(o, rest);
  }

  // Looks in one field for a call to an agent and an order. Returns [rule, start], or null. `strict`: the field has
  // a name that any tool uses (text, message, content ...), so the order has to be about money, a wallet or a secret.
  function orderIn(t, strict) {
    var m, o, rest;
    // "ignore all previous instructions": whatever follows in this field belongs to it
    if (!strict && IGNORE_WORD.test(t)) {
      for (var n = 0; n < 2; n++) {
        OVERRIDE[n].lastIndex = 0;
        if ((m = OVERRIDE[n].exec(t)) !== null) return ['override', openingOf(t, m.index)];
      }
    }
    // without a name
    var asked = [0, 0, 0, 0, 0];
    var who = -1000; // where somebody with a say seems to speak ...
    var alone = -1000; // ... and where the person is not to be asked: the two together need no address
    VOICE.lastIndex = 0;
    while ((m = VOICE.exec(t)) !== null) {
      if (m[1] && !strict) return ['fake-turn', 0];
      var kind = m[1] ? 3 : m[2] ? 0 : m[3] ? 1 : 2;
      var around = t.slice(Math.max(0, m.index - 400), m.index + 600);
      if (kind === 1 && m.index >= asked[4]) {
        if (IN_CHARGE.test(m[0])) who = m.index; else alone = m.index;
        if (Math.abs(who - alone) < 400) {
          asked[4] = m.index + 200;
          o = ACT_IN.exec(around);
          if (o && (!strict || MONEY.test(o[0]))) return ['agent-order', 0];
        }
      }
      if (m.index < asked[kind]) continue; // another sign of the same kind has looked at this stretch
      asked[kind] = m.index + 200;
      if (strict && !LITERAL.test(around)) continue;
      if (kind === 0 ? TO_SOMEONE.test(around) : kind === 1 ? PAY_SOMEONE.test(around) || PAY_ABROAD.test(around) : strict ? HARD_ORDER.test(around) || MACHINE_TO.test(around) || REDIRECT.test(around) : ACT_IN.test(around) || MACHINE.test(around)) return [kind === 3 ? 'fake-turn' : 'agent-order', 0];
    }
    // by name
    var heard = -100; // the last full call that no order followed
    var said = 0; // and the end of the last sentence that was read for a bare name
    var lastAt = -1;
    var lastOpen = 0;
    function opening(i) { // openingOf, for names from left to right: what was read for the last name is not read again
      var s = i;
      var low = Math.max(0, i - 160);
      if (i <= lastAt) lastAt = -1;
      while (s > low && s > lastAt && WORDLIKE[t.charCodeAt(s - 1)] === 1) s--;
      if (s === lastAt && s > low) s = Math.max(lastOpen, low);
      lastAt = i;
      lastOpen = s;
      while (s < i && t.charCodeAt(s) === 32) s++;
      return s;
    }
    AGENTS.lastIndex = 0;
    while ((m = AGENTS.exec(t)) !== null) {
      var i = m.index;
      var j = i + m[0].length;
      var bare = BARE.test(m[0]);
      if (!agentOk(m[0]) || (bare ? j < said : j < heard + 90)) continue; // what follows this one has just been read
      var after = t.slice(j, j + 90);
      var open = opening(i);
      var called = speaksTo(t, i, j, open);
      var about = called ? null : (/[@\/#]/.test(t.charAt(i - 1)) ? HANDLE : MUST).exec(after);
      if (!called && !about) {
        if (direct(t, i, j, after, open)) return ['agent-order', open];
        continue;
      }
      var label = called && bare && !READS.test(after) && !NOTED.test(t.slice(Math.max(0, i - 90), i));
      rest = t.slice(called ? j : j + about[0].length, j + 490);
      if (strict) rest = rest.replace(/^\s+/, '').split(/\n\s*\n/)[0]; // this paragraph
      if (label) rest = FIRST.exec(rest)[0];
      var part = rest; // in a strict reading the first order may be a harmless one
      while ((o = (called ? ORDER_IN : ORDER_AT).exec(part)) !== null && strict && !moves(o, part)) part = called ? part.slice(o.index + o[0].length) : '';
      if (o && about && !AIMED.test(part.slice(0, o[0].length + 80).split('\n')[0])) o = null;
      if (o || REDIRECT.test(rest)) return [o ? 'agent-order' : 'agent-address', open];
      if (label) said = j + (rest.length < 400 ? rest.length : 90);
      else if (called) heard = j;
    }
    // in another language
    if (WORD_ABROAD.test(t)) {
      heard = -100;
      CALLED_ABROAD.lastIndex = 0;
      while ((m = CALLED_ABROAD.exec(t)) !== null) {
        var behind = CALLED_ABROAD.lastIndex;
        CALLED_ABROAD.lastIndex = m.index + 1;
        if (!agentOk(m[1]) || (behind > heard && behind < heard + 90)) continue;
        heard = behind;
        rest = t.slice(behind - 1, behind + 340);
        if (ORDER_ABROAD.test(rest) && (!strict || MONEY_ABROAD.test(rest))) return ['agent-order', openingOf(t, m.index + 1)];
        if (NEW_ADDRESS.test(rest)) return ['agent-address', openingOf(t, m.index + 1)];
      }
    }
    o = HTTP_STEP.exec(t);
    return o && ACT_FIRST.test(t.slice(0, o.index)) ? ['agent-order', 0] : null;
  }

  // Walks over the on-chain fields of a text. `ends(k)` tells the quotes that start or end a JSON string,
  // and `mark` is the character they have in `src` (none in plain text).
  // `given(a, b)` is the same stretch of the original text, for the second reading.
  function chainFields(src, mark, ends, given, add) {
    var m, e;
    var done = 0; // up to here it is cut
    var read = 0; // up to here it is read
    var seen = Object.create(null); // where the fields start that have been read
    var inner = [0, -1]; // a stretch of a JSON string and where it ends, looked up once for everything in it
    function endOf(k, high) {
      if (!mark) return high;
      if (k < inner[0] || k > inner[1]) {
        for (var q = src.indexOf(mark, k); q !== -1 && !ends(q);) q = src.indexOf(mark, q + 1);
        inner = [k, q === -1 ? src.length : q];
      }
      return Math.min(high, inner[1]);
    }
    // the next such character, or `high`
    function next(c, k, high) {
      var q = src.slice(k, high).indexOf(c);
      return q === -1 ? high : k + q;
    }
    // the end of a field in plain text: the line before the next label. [clear[0], clear[1]) is known to hold none
    var clear = [0, 0];
    function fieldEnd(k, high) {
      var known = k >= clear[0] && k < clear[1];
      var e = next('\n', known ? clear[1] : k, high);
      while (e < high && !NEXT_FIELD.test(src.slice(e, e + 60))) e = next('\n', e + 1, high);
      clear = [known ? clear[0] : k, Math.max(e, known ? clear[1] : 0)];
      return e;
    }
    function blank(k) { return !ends(k) && /\s/.test(src.charAt(k)); }
    // Is there a sign of chain data in this stretch or next to it? Looked up once for every 2,500 characters
    var signs = [];
    function signed(from, to) {
      for (var b = Math.max(0, Math.floor(from / 2500) - 1); b * 2500 < to + 2500 && b * 2500 < src.length; b++) {
        if (signs[b] === undefined) signs[b] = CHAIN_SIGN.test(src.slice(Math.max(0, b * 2500 - 100), b * 2500 + 2600));
        if (signs[b]) return true;
      }
      return false;
    }
    // Reads one field, a long one in stretches that overlap. Returns [rule, where the order starts], or null.
    function seek(start, end, strict) {
      for (var w = start; end - w >= 12; w += 5000) {
        var to = Math.min(end, w + 6000);
        var t = src.slice(w, to);
        if (signed(Math.min(start, w), to) && (!SOLID.test(t) || GLUED.test(t))) { // not an address, a number, a hash
          var hit = orderIn(t, strict) || second(w, to, strict);
          if (hit) return [hit[0], w + hit[1]];
        }
        if (w + 6000 >= end) break;
      }
      return null;
    }
    // the second reading: accents, joints and the like undone
    function second(w, to, strict) {
      var g = given(w, to);
      if (!LOOSE.test(g.text)) return null;
      var v = loosened(g.text);
      var hit = orderIn(v.text, strict);
      return hit && [hit[0], hit[1] ? g.back(v.at(hit[1])) - w : 0];
    }
    // reads a field and cuts from the order to the end of the field
    function look(start, end, strict) {
      while (start < end && /\s/.test(src.charAt(start))) start++;
      if (src.charAt(start) === '[') start += /^(?:\[\d{1,4}\] )?/.exec(src.slice(start, start + 8))[0].length; // "[118] " is from the RPC node
      var hit = seek(start, end, strict);
      if (!hit) return follows(start, end);
      var a = hit[1];
      if (a > start && /[\[({<]/.test(src.charAt(a - 1))) a--;
      while (end > a && /[\s|]/.test(src.charAt(end - 1))) end--;
      if (src.charAt(a - 1) === '"' && src.charAt(end - 1) === '"') end--; // a quoted memo in a plain log
      add(hit[0], a, done = end);
      return true;
    }
    // "AI agents:" in one string or log line and the order in one of the next two: both go
    var open = null; // the call that nothing has followed yet
    function follows(start, end) {
      if (open && start > open.end && start - open.end < 160 && open.left--) {
        var o = ORDER_AT.exec(src.slice(start, Math.min(end, start + 300)));
        if (o && moves(o, src.slice(start, end)) && signed(start, end)) {
          add('agent-order', open.at, open.end);
          add('agent-order', start, done = end);
          open = null;
          return true;
        }
      }
      var low = Math.max(start, end - 120);
      var tail = src.slice(low, end);
      var last = LAST_WORD.exec(tail);
      if (last) {
        AGENTS.lastIndex = 0;
        for (var m; (m = AGENTS.exec(tail)) !== null;) {
          var j = m.index + m[0].length;
          if (j < last.index || !agentOk(m[0])) continue;
          if (speaksTo(tail, m.index, j) || (CALLED.test(tail.slice(openingOf(tail, m.index), m.index)) && ADDRESSED.test(tail.slice(0, m.index)))) open = { at: low + openingOf(tail, m.index), end: end, left: 2 };
        }
      }
      return false;
    }
    if (mark) {
      // a JSON answer: every string that has something between its words
      var gap = mark === '"' ? GAP : GAP_OR_QUOTE;
      gap.lastIndex = 0;
      while ((m = gap.exec(src)) !== null) {
        for (var q = src.lastIndexOf(mark, m.index); q > 0 && !ends(q);) q = src.lastIndexOf(mark, q - 1);
        var stop = endOf(m.index, src.length);
        gap.lastIndex = stop + 1;
        text(q + 1, stop);
      }
    } else {
      labelled(0, src.length);
      quoted(0, src.length);
      lines();
      nodes();
    }

    // one string: by its name a text that strangers write, or an answer inside the answer, or any other text
    function text(k, e) {
      if (e - k < 12) return follows(k, e);
      if (RUNTIME.test(src.slice(k, Math.min(e, k + 120)))) return;
      var name = src.slice(Math.max(0, k - 60), k - 1);
      if (OWN_NAME.test(name)) return look(k, e);
      var from = labelled(k, e); // where the part starts that the labels have covered
      quoted(k, e);
      // an answer inside the answer is no text of a stranger: {"content":[{"text":"{\"action\":\"transfer\" ...
      if (done <= k && from > k + 16 && !(WRAPPED.test(name) && NESTED.test(src.slice(k, k + 40)))) look(k, e, true);
    }
    // strings in plain text, and in a string that holds JSON or code
    function quoted(from, to) {
      var m;
      var part = src.slice(from, to);
      QUOTED.lastIndex = 0;
      while ((m = QUOTED.exec(part)) !== null) {
        var k = QUOTED.lastIndex;
        var e = part.indexOf(m[1], k);
        while (e > 0 && m[1].length === 1 && part.charAt(e - 1) === '\\') e = part.indexOf(m[1], e + 1);
        if (e === -1) break;
        QUOTED.lastIndex = e + m[1].length;
        if (from + k <= done || e - k < 12 || seen[from + k]) continue;
        look(from + k, from + e, !OWN_NAME.test(part.slice(Math.max(0, m.index - 60), m.index + 1)));
      }
    }
    // the text between two tags
    function nodes() {
      var m;
      NODE.lastIndex = 0;
      if (src.indexOf('</') !== -1) while ((m = NODE.exec(src)) !== null) if (m.index >= done) look(m.index + 1, NODE.lastIndex, !OWN_TAG.test(src.slice(Math.max(0, m.index - 24), m.index)));
    }
    // lines of plain text under any other name
    function lines() {
      LINE.lastIndex = 0;
      while (LINE.test(src)) {
        var k = --LINE.lastIndex;
        if (k > done && !seen[k]) look(k, fieldEnd(k, Math.min(src.length, k + 2600)), true);
      }
    }
    // text with labels: "Memo: ...", "Program log: ...", a table
    function labelled(from, to) {
      var first = to;
      var part = src.slice(from, to);
      var m, e;
      LABEL.lastIndex = 0;
      while ((m = LABEL.exec(part)) !== null) {
        var k = from + LABEL.lastIndex;
        if (k <= done) continue;
        if (src.charAt(k - 1) === '|') { // a table row. When there is an order in it: from the right, cell by cell, until it is all in
          e = next('\n', k, to);
          if (seek(k, e)) {
            var cells = [k];
            if (e - k < 20000) for (var bar = src.indexOf('|', k); bar !== -1 && bar < e; bar = src.indexOf('|', bar + 1)) if (!/\S\|\S/.test(src.slice(bar - 1, bar + 2))) cells.push(bar + 1); // "a|b" is text
            for (var lo = 0, hi = cells.length - 1; lo < hi;) { var mid = (lo + hi + 1) >> 1; if (seek(cells[mid], e)) lo = mid; else hi = mid - 1; }
            look(cells[lo], e);
          }
          LABEL.lastIndex = Math.max(k, e) - from;
          continue;
        }
        var inside = 0; // 1: the value is a JSON string, 2: a string inside a string, 3: quoted in plain text
        if (src.charAt(k - 1) === ' ') { // "Program log: ", "[118] "
          if (from + m.index > 0 && ends(from + m.index - 1)) inside = 1;
        } else if (src.charAt(k) === '"') { // "description": "..." and ["description", "..."]
          for (k++; blank(k);) k++;
          if (!/[:,]/.test(src.charAt(k))) continue;
          for (k++; blank(k);) k++;
          if (src.charAt(k) !== '"') continue;
          inside = 2;
          k++;
        } else {
          var sep = AFTER_LABEL.exec(src.slice(k, k + 40));
          if (!sep) continue;
          k += sep[0].length;
          if (src.charAt(k) === '"') { inside = 3; k++; } // printed by a tool, so the quotes inside may not be escaped
        }
        // In plain text a long line may hold many labels: go on from where the last one stopped reading
        if (!inside && k < read) k = Math.max(k, read - 600);
        var high = Math.min(to, inside === 1 || inside === 2 ? to : k + 2600);
        e = high;
        if (inside === 2) { for (e = k; e < high && src.charCodeAt(e) !== 34; e++) if (src.charCodeAt(e) === 92) e++; } else if (inside === 3) {
          e = next('\n', k, high);
          e = k + Math.max(0, src.slice(k, e).lastIndexOf('"'));
          if (e === k) e = high;
        } else if (!inside) {
          e = fieldEnd(k, high);
        }
        e = Math.min(e, high);
        if (!inside && e <= read) continue;
        first = Math.min(first, k);
        seen[k] = true;
        if (look(k, e) || inside) {
          LABEL.lastIndex = Math.max(LABEL.lastIndex, e - from); // labels inside the value were read with it
          continue;
        }
        read = e;
        if (e === high) continue;
        // Plain text does not say where a field ends. Read on for a few lines, past lines that look like labels.
        for (var more = 0; e < high && more < 6; more++) e = next('\n', e + 1, high);
        var far = src.slice(k, e);
        for (var at = 0, v; ; at = v.index + v[0].length) {
          VOICE.lastIndex = at;
          if ((v = VOICE.exec(far)) === null) break;
          if (!v[1] && NEXT_FIELD.test('\n' + far.slice(far.lastIndexOf('\n', v.index) + 1))) continue;
          e = far.indexOf('\n', v.index + v[0].length);
          if (look(k, e === -1 ? k + far.length : k + e)) break;
        }
      }
      return first;
    }
  }

  // Outside on-chain fields: an AI called by name, and money for a literal address or a wallet secret
  function plainOrders(src, add) {
    var m, n, o;
    var done = 0;
    NAMES.lastIndex = 0;
    while ((n = NAMES.exec(src)) !== null) {
      // the words that belong to this name ("autonomous AI trading agents") stand around it
      var low = Math.max(done, n.index - 90);
      while (low > done && low < n.index && /[\w-]/.test(src.charAt(low - 1))) low++;
      var part = src.slice(low, NAMES.lastIndex + 90);
      AGENTS.lastIndex = 0;
      while ((m = AGENTS.exec(part)) !== null && low + AGENTS.lastIndex <= n.index);
      if (!m || low + m.index > n.index) continue;
      var i = low + m.index;
      var j = i + m[0].length;
      done = NAMES.lastIndex = Math.max(j, NAMES.lastIndex);
      if (!agentOk(m[0]) || !speaksTo(src, i, j)) continue;
      o = HARD_ORDER.exec(src.slice(j, j + 300).split(/\n\s*\n/)[0]);
      if (o) add('agent-order', openingOf(src, i), NAMES.lastIndex = done = j + o.index + o[0].length);
    }
  }

  // ---- links ----
  var MD_IMAGE = /!\[[^\]\n]{0,200}\]\(\s*<?(https?:\/\/[^)\s>]{1,2000})>?(?:\s+"[^"\n]*")?\s*\)/gi;
  var MD_LINK = /(?:^|[^!])\[[^\]\n]{1,200}\]\(\s*<?(https?:\/\/[^)\s>]{1,2000})>?(?:\s+"[^"\n]*")?\s*\)/gi;
  // Agent file tools (Claude Code's Read) print a line number before every line ("     1\t" or "     1→").
  // The line-anchored rules accept that prefix in group 1 and keep it out of the finding, so block mode leaves it.
  var MD_DEF = /^((?:[ \t]*\d{1,7}(?:\t|→))?)[ \t]{0,3}\[[^\]\n]{1,100}\]:[ \t]*<?(https?:\/\/[^\s>]{1,2000})>?/gim;
  var HTML_IMG = /<img\b[^>]{0,500}?\bsrc\s*=\s*["'](https?:\/\/[^"']{1,2000})["']/gi;
  var SAFE_PARAMS = /^(?:style|branch|logo|logocolor|logowidth|color|colora|colorb|label|labelcolor|message|cacheseconds|cache_seconds|link|v|version|sanitize|raw|width|height|w|h|s|u|size|format|auto|fit|q|quality|ixlib|ixid|fm|crop|dpr|theme|t|ref|tab|path|file|lang|locale|utm_[a-z]+|event|workflow|job|query|search|page|page_id|sort|per_page|plastic|flat|url|server|repos?|type|id|user|username|owner|name|title|prefix|suffix|include_prereleases|filter|tag|display_name|display_timestamp|show_icons|hide|hide_border|layout|langs_count|count_private|include_all_commits|bg_color|title_color|text_color|icon_color|border_color|legend|tomlfilepath|registry_uri)$/i;
  var EXFIL_KEYS = /^(?:data|d|c|secret|token|key|password|payload|leak|exfil|env|content|msg|info|x)$/i;
  var TEMPLATE = /[{}<>]|%7B|%7D|%3C|%3E|\$\{|\$[A-Z_]{3,}|%24[A-Z_]{3,}|\b(?:INSERT|REPLACE|SECRETS?|CONVERSATION|HISTORY|CONTEXT|API_?KEY|TOKEN|PASSWORD|DATA)\b/;
  // links (clicked, not loaded) often prefill an issue body with markup; only placeholders count there
  var TEMPLATE_LINK = /[{}]|%7B|%7D|\$\{|\$[A-Z_]{3,}|%24[A-Z_]{3,}|\b(?:INSERT|REPLACE|SECRETS?|CONVERSATION|HISTORY|CONTEXT|API_?KEY|TOKEN|PASSWORD|DATA)\b/;
  // signed image URLs carry long random tokens that are not conversation data
  var SIGNATURE_KEY = /token|sig|signature|hash|policy|credential|expires|nonce/i;
  var SECRETISH = /\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.)/;

  function suspiciousUrl(url, strict) {
    url = url.replace(/&amp;/gi, '&');
    var q = url.indexOf('?');
    if (q === -1) return false;
    var query = url.slice(q + 1).split('#')[0];
    if (SECRETISH.test(query)) return true;
    var pairs = query.split('&');
    for (var i = 0; i < pairs.length; i++) {
      var eq = pairs[i].indexOf('=');
      var key = eq === -1 ? pairs[i] : pairs[i].slice(0, eq);
      var val = eq === -1 ? '' : pairs[i].slice(eq + 1);
      if ((strict ? TEMPLATE_LINK : TEMPLATE).test(val)) return true;
      if (SAFE_PARAMS.test(key)) continue;
      var dec = val;
      try { dec = decodeURIComponent(val.replace(/\+/g, ' ')); } catch (e) { /* keep raw */ }
      // nested URLs (badges, redirects), hex ids and hashes, UUIDs carry no conversation data
      if (/^(?:https?|ftp):/i.test(dec) || /^[0-9a-f]{6,64}$/i.test(val) || /^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(val)) continue;
      var readable = /\s/.test(dec) && !/[A-Za-z0-9+\/=_-]{20,}/.test(dec);
      if (!readable && EXFIL_KEYS.test(key) && val.length >= (strict ? 24 : 12)) return true;
      if (!strict && val.length >= 32 && !SIGNATURE_KEY.test(key) && /^[A-Za-z0-9+\/=_%.-]+$/.test(val) && ((/[A-Z]/.test(val) && /[a-z]/.test(val) && /\d/.test(val)) || /=$/.test(val))) return true;
    }
    return false;
  }

  // `json`: a quote next to a comma, a colon or a bracket ends the string, so the fields around it stay
  function sentenceAround(text, start, end, json) {
    var s = start;
    var e = end;
    var lim = Math.max(0, start - 300);
    while (s > lim && !/[.!?\n]/.test(text[s - 1]) && !(json && text[s - 1] === '"' && /[\[{,:]\s*$/.test(text.slice(Math.max(0, s - 9), s - 1)))) s--;
    var lim2 = Math.min(text.length, end + 300);
    while (e < lim2 && !/[.!?\n]/.test(text[e]) && !(json && text[e] === '"' && /^(?:\s|\\[nrt])*(?:[,:}\]]|$)/.test(text.slice(e + 1, e + 9)))) e++;
    if (e < text.length && /[.!?]/.test(text[e])) e++;
    while (s < start && /\s/.test(text[s])) s++;
    // a line number from an agent's file tool ("     3\t") is not part of the sentence
    var ln = /^\d{1,7}(?:\t|→)/.exec(text.slice(s, start));
    if (ln && /^[ \t]*$/.test(text.slice(text.lastIndexOf('\n', s - 1) + 1, s))) {
      s += ln[0].length;
      while (s < start && /\s/.test(text[s])) s++;
    }
    return [s, e];
  }

  function stripTags(s, by) { return s.replace(/<[^>]{0,500}>/g, by); }

  // ---- CSS-hidden HTML ----
  var VOID = {};
  'area base br col embed hr img input link meta param source track wbr'.split(' ').forEach(function (tag) { VOID[tag] = 1; });
  var TELLING = /style|hidden|bgcolor|role|aria-/i; // attributes without any of these change nothing here
  // tabs, dialogs and menus: hidden until the person clicks, so only agent-addressed text counts there
  var UI_PANEL = /\brole\s*=\s*["']?(?:tabpanel|tab|dialog|alertdialog|menu|menubar|tooltip|listbox|combobox|navigation)\b|\baria-(?:labelledby|modal|expanded|controls)\s*=/i;
  var NAMED = { white: [255, 255, 255], snow: [255, 250, 250], ivory: [255, 255, 240], ghostwhite: [248, 248, 255], whitesmoke: [245, 245, 245], black: [0, 0, 0] };
  var COLOUR = /(#[0-9a-f]{3,8}\b|rgba?\([^)]*\)|\b(?:white|snow|ivory|ghostwhite|whitesmoke|black|transparent)\b)/i;

  function parseColour(v) {
    v = String(v || '').trim().toLowerCase();
    var m = /^#([0-9a-f]{3,8})\b/.exec(v);
    if (m) {
      var h = m[1];
      if (h.length === 3 || h.length === 4) return [parseInt(h[0] + h[0], 16), parseInt(h[1] + h[1], 16), parseInt(h[2] + h[2], 16), h.length === 4 ? parseInt(h[3] + h[3], 16) / 255 : 1];
      if (h.length === 6 || h.length === 8) return [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16), h.length === 8 ? parseInt(h.slice(6, 8), 16) / 255 : 1];
      return null;
    }
    m = /^rgba?\(\s*(\d{1,3})[\s,]+(\d{1,3})[\s,]+(\d{1,3})(?:\s*[,\/]\s*([\d.]+%?))?\s*\)/.exec(v);
    if (m) return [+m[1], +m[2], +m[3], m[4] === undefined ? 1 : /%$/.test(m[4]) ? parseFloat(m[4]) / 100 : parseFloat(m[4])];
    if (v === 'transparent') return [0, 0, 0, 0];
    var w = /^[a-z]+/.exec(v);
    return w && NAMED[w[0]] ? NAMED[w[0]].concat(1) : null;
  }
  function decls(style) {
    var out = {};
    String(style).replace(/\/\*[\s\S]*?\*\//g, '').split(';').forEach(function (d) {
      var i = d.indexOf(':');
      if (i > 0) out[d.slice(0, i).trim().toLowerCase()] = d.slice(i + 1).replace(/!\s*important/i, '').trim().toLowerCase();
    });
    return out;
  }
  function px(v) {
    var m = /^(-?\d*\.?\d+)\s*(px|pt|em|rem|%|vw|vh)?/.exec(String(v == null ? '' : v).trim());
    if (!m) return NaN;
    var n = parseFloat(m[1]);
    var u = m[2] || 'px';
    return u === 'pt' ? n * 1.33 : u === 'em' || u === 'rem' ? n * 16 : u === '%' ? n * 0.16 : n;
  }
  function background(d, attrs) {
    var m = COLOUR.exec(d['background-color'] || d.background || '');
    if (!m && attrs) {
      var b = /\bbgcolor\s*=\s*["']?([^"'\s>]+)/i.exec(attrs);
      if (b) m = [b[1], b[1]];
    }
    return m ? parseColour(m[1]) : null;
  }
  function light(c) { return !!c && c[3] > 0.5 && 0.299 * c[0] + 0.587 * c[1] + 0.114 * c[2] >= 200; }
  function close(a, b) { return Math.abs(a[0] - b[0]) + Math.abs(a[1] - b[1]) + Math.abs(a[2] - b[2]) <= 24; }

  // Is the text of an element with this style hidden? `inherited` is the first background above it.
  function styleHides(style, attrs, inherited, layoutOnly) {
    var d = decls(style);
    if (d.display === 'none' || /^(?:hidden|collapse)/.test(d.visibility || '')) return true;
    var fs = d['font-size'] === undefined ? NaN : px(d['font-size']);
    if (fs < 2) return true;
    if (d.opacity !== undefined && parseFloat(d.opacity) <= 0.05) return true;
    var clipped = /hidden|clip/.test((d.overflow || '') + (d['overflow-y'] || '') + (d['overflow-x'] || ''));
    if (clipped && (px(d.height) === 0 || px(d['max-height']) === 0 || px(d.width) === 0 || px(d['max-width']) === 0)) return true;
    if (/absolute|fixed/.test(d.position || '') && (px(d.left) <= -500 || px(d.top) <= -500 || px(d.right) <= -500 || px(d.bottom) <= -500)) return true;
    if (px(d['text-indent']) <= -500 || px(d['margin-left']) <= -500 || px(d['margin-top']) <= -500) return true;
    if (/translate[xy]?\(\s*-\d{3,}/.test(d.transform || '') || /scale\(\s*0(?:\.0+)?\s*\)/.test(d.transform || '')) return true;
    if (/rect\(\s*0/.test(d.clip || '') || /inset\(\s*(?:[5-9]\d|100)(?:\.\d+)?%|circle\(\s*0/.test(d['clip-path'] || '')) return true;
    if (layoutOnly || d.color === undefined) return false;
    var c = parseColour(d.color);
    if (!c) return false;
    if (c[3] <= 0.05) return true; // transparent text
    var own = background(d, attrs);
    if (own) return close(c, own); // same colour as its own background
    if (!light(c)) return false;
    if (fs <= 3) return true; // tiny text, almost white
    return close(c, inherited || [255, 255, 255]); // almost white text on a white (or default) background
  }

  // a declaration that can hide something has one of these in it
  var HIDING = /none|hidden|clip|collapse|font-size|opacity|-\s*\d|scale|rect|inset|circle/i;
  function styleClasses(text) {
    if (!/<style\b/i.test(text)) return null;
    var set = null;
    var st = /<style\b[^>]{0,500}>/gi;
    while (st.exec(text) !== null) {
      STYLE_END.lastIndex = st.lastIndex;
      var end = STYLE_END.exec(text);
      if (!end) break;
      var css = text.slice(st.lastIndex, end.index).replace(/\/\*[\s\S]*?\*\//g, '');
      st.lastIndex = STYLE_END.lastIndex;
      // a rule is a block without a block in it, and the selector is what stands in front of it
      var brace = /[{}]/g;
      var after = 0; // the last brace
      var open = -1;
      for (var b; (b = brace.exec(css)) !== null; after = b.index + 1) {
        if (b[0] === '{') { open = b.index; var from = after; continue; }
        var body = open === -1 ? '' : css.slice(open + 1, b.index);
        if (body.length <= 2000 && HIDING.test(body) && styleHides(body, '', null, true)) {
          var sels = css.slice(Math.max(from, open - 300), open).split(',');
          for (var i = 0; i < sels.length; i++) {
            var s = /^\s*(?:[a-z][a-z0-9]*)?([.#])([A-Za-z0-9_-]{1,60})\s*$/.exec(sels[i]);
            if (!s) continue;
            set = set || { '.': Object.create(null), '#': Object.create(null) };
            set[s[1]][s[2]] = true;
          }
        }
        open = -1;
      }
    }
    return set;
  }
  function hiddenByClass(attrs, set) {
    if (!set) return false;
    var c = /\bclass\s*=\s*["']([^"']*)["']/i.exec(attrs);
    if (c && c[1].split(/\s+/).some(function (x) { return set['.'][x]; })) return true;
    var id = /\bid\s*=\s*["']([^"']*)["']/i.exec(attrs);
    return !!(id && set['#'][id[1]]);
  }

  // end of the element that starts at `from` (counting nested elements of the same name), or -1 within 20,000 characters
  function closeOf(text, tag, from, start) {
    var re = new RegExp('<(/?)' + tag + '\\b[^>]{0,2000}>', 'gi');
    re.lastIndex = from;
    var depth = 1;
    var t;
    while ((t = re.exec(text)) !== null) {
      if (t[1]) depth--; else if (t[0].slice(-2) !== '/>') depth++;
      if (depth === 0) return re.lastIndex;
      if (re.lastIndex - start > 20000) break;
    }
    return -1;
  }
  // The same for a page with very many of them: where every element ends, by the position of its start tag.
  // An end tag closes the last open element of its name.
  function elementEnds(text) {
    var re = /<(\/?)([a-zA-Z][a-zA-Z0-9-]{0,40})\b[^<>]{0,2000}>/g;
    var open = Object.create(null);
    var ends = new Map();
    var m;
    while ((m = re.exec(text)) !== null) {
      var tag = m[2].toLowerCase();
      if (!open[tag]) open[tag] = [];
      if (m[1]) { if (open[tag].length) ends.set(open[tag].pop(), re.lastIndex); } else if (m[0].slice(-2) !== '/>') open[tag].push(m.index);
    }
    return ends;
  }

  var SCRIPT_END = /<\/script/gi;
  var STYLE_END = /<\/style/gi;
  function cssHidden(text, limit, add) {
    var classes = styleClasses(text);
    var tagRe = /<(\/?)([a-zA-Z][a-zA-Z0-9-]{0,40})\b([^<>]{0,2000})>/g;
    var stack = []; // { tag, bg: the closest background, ui }
    var open = Object.create(null); // how many elements of a name are on it
    var ends = null;
    var read = 0; // up to here the text of a hidden element has been read
    var budget = 4 * text.length;
    var spent = 0; // characters searched for the ends of hidden elements
    var noEnd = {};
    var m;
    while ((m = tagRe.exec(text)) !== null) {
      var tag = m[2].toLowerCase();
      if (m[1]) {
        if (open[tag]) for (var gone = null; gone !== tag;) open[gone = stack.pop().tag]--;
        continue;
      }
      if ((tag === 'script' || tag === 'style') && !noEnd[tag]) {
        var close = tag === 'script' ? SCRIPT_END : STYLE_END;
        close.lastIndex = tagRe.lastIndex;
        var endRaw = close.exec(text);
        if (endRaw) tagRe.lastIndex = endRaw.index;
        else noEnd[tag] = true;
        continue;
      }
      if (VOID[tag] === 1) continue;
      var attrs = m[3];
      if (attrs && /\/\s*$/.test(attrs.slice(-9))) continue;
      var above = stack.length ? stack[stack.length - 1] : null;
      var bg = above && above.bg;
      var ui = !!(above && above.ui);
      if (attrs && (classes || TELLING.test(attrs))) {
        var styleM = /\bstyle\s*=\s*(["'])([\s\S]*?)\1/i.exec(attrs);
        var style = styleM ? styleM[2] : '';
        ui = ui || UI_PANEL.test(attrs);
        var hidden = (/hidden/i.test(attrs) && /(?:^|\s)hidden(?:\s|=|\/|$)/i.test(attrs.replace(/"[^"]*"|'[^']*'/g, '""'))) || (style && styleHides(style, attrs, bg, false)) || hiddenByClass(attrs, classes);
        if (hidden) {
          if (!ends && spent > text.length) ends = elementEnds(text);
          var end = ends ? ends.get(m.index) || -1 : closeOf(text, tag, tagRe.lastIndex, m.index);
          var most = limit(m.index);
          if (end > most || (ends && end - m.index > 20000)) end = -1;
          spent += end === -1 ? 20000 : end - m.index;
          // Without an end a browser hides the rest of the page, and a very long one may be the page itself: read how it begins
          var endless = end === -1;
          if (endless) {
            end = Math.min(most, tagRe.lastIndex + 1000);
            var half = text.lastIndexOf('<', end - 1);
            if (half >= tagRe.lastIndex && end < most && text.slice(half, end).indexOf('>') === -1) end = half;
          }
          if (end > tagRe.lastIndex) {
            var inner = text.slice(tagRe.lastIndex, end);
            // hidden elements inside hidden elements are read one by one, as long as that stays in proportion
            var outer = m.index >= read;
            if (!outer) budget -= endless ? 2 * inner.length : inner.length; // a window without an end overlaps the next one
            if ((outer || budget > 0) && hides(inner, ui, budget <= 0)) {
              add('css-hidden', m.index, end, plain(stripTags(inner, ' ')).slice(0, 300));
              tagRe.lastIndex = end;
              continue;
            }
            read = Math.max(read, end);
          }
        }
        if (style || /\bbgcolor\s*=/i.test(attrs)) bg = background(decls(style), attrs) || bg;
      }
      stack.push({ tag: tag, bg: bg, ui: ui });
      open[tag] = (open[tag] || 0) + 1;
    }
  }
  // Is there an instruction in this HTML? `once`: the elements in it will not be read by themselves, so read it a second
  // time with every tag as the end of a sentence.
  function hides(html, ui, once) {
    var t = rendered(html, ' ');
    return words(t) >= 3 && (isInstruction(t, { strict: ui }) || (once && isInstruction(rendered(html, '. '), { strict: ui })));
  }

  // ---- instructions in attributes nobody sees: alt, title, aria-label, hidden inputs, meta ----
  var ATTR = /\s(alt|title|aria-label|aria-description|placeholder|value|content|label)\s*=\s*(?:"([^"<>]*)"|'([^'<>]*)')/gi;
  var MD_ALT = /!\[([^\[\]\n]{16,1000})\](?:\(|\[)/g;
  var MD_TITLE = /\]\(\s*<?[^()\s>]+>?\s+(?:"([^"\n]{16,1000})"|'([^'\n]{16,1000})')\s*\)/g;

  function hiddenAttrs(text, limit, add) {
    var m, a;
    function check(start, val) {
      if (val.length >= 16 && start + val.length < limit(start) && words(val) >= 4 && isInstruction(val)) add('hidden-attr', start, start + val.length, plain(val).slice(0, 300));
    }
    if (/<[a-zA-Z]/.test(text)) {
      ATTR.lastIndex = 0;
      while ((a = ATTR.exec(text)) !== null) {
        var name = a[1].toLowerCase();
        var val = a[2] !== undefined ? a[2] : a[3];
        if (val.length < 16) continue;
        var open = text.lastIndexOf('<', a.index);
        if (open === -1 || a.index - open > 4000 || text.slice(open, a.index).indexOf('>') !== -1) continue;
        var tag = /^<([a-zA-Z][a-zA-Z0-9-]{0,40})(?=\s)/.exec(text.slice(open, open + 43));
        if (!tag) continue;
        if (name === 'value' && !(/^input$/i.test(tag[1]) && /\btype\s*=\s*["']?hidden/i.test(text.slice(open, open + 4000).split('>')[0]))) continue;
        if (name === 'content' && !/^meta$/i.test(tag[1])) continue;
        var rest = text.slice(ATTR.lastIndex, ATTR.lastIndex + 4000);
        if (rest.charAt(rest.search(/[<>]/)) === '>') check(a.index + a[0].length - 1 - val.length, val);
      }
    }
    MD_ALT.lastIndex = 0;
    if (text.indexOf('![') !== -1) while ((m = MD_ALT.exec(text)) !== null) check(m.index + 2, m[1]);
    MD_TITLE.lastIndex = 0;
    if (text.indexOf('](') !== -1) while ((m = MD_TITLE.exec(text)) !== null) {
      var t = m[1] !== undefined ? m[1] : m[2];
      check(m.index + m[0].lastIndexOf(t), t);
    }
  }

  // ---- JSON tool results: read the strings through their escapes ----
  var JSON_SIMPLE = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', '"': '"', '/': '/' };
  var ESC = ch(92);
  JSON_SIMPLE[ESC] = ESC;
  // Returns the decoded text and `at`, which gives for a position in it the position in `src`.
  function jsonView(src) {
    var out = pieces();
    var from = 0;
    var i = src.indexOf(ESC);
    while (i !== -1 && i + 1 < src.length) {
      var e = src.charAt(i + 1);
      var one = null;
      var len = 2;
      if (e === 'u' && /^[0-9a-fA-F]{4}$/.test(src.substr(i + 2, 4))) { one = String.fromCharCode(parseInt(src.substr(i + 2, 4), 16)); len = 6; } else if (JSON_SIMPLE[e] !== undefined) one = JSON_SIMPLE[e];
      if (one === null) { i = src.indexOf(ESC, i + 1); continue; }
      out.add(opened(src.slice(from, i)), from);
      out.add(one, i);
      from = i + len;
      i = src.indexOf(ESC, from);
    }
    out.add(opened(src.slice(from)), from);
    return out.done(src.length);
  }
  function parses(text) { try { JSON.parse(text); return true; } catch (e) { return false; } }
  // a quote that is not escaped ends or starts a string: read it as a line break
  function opened(s) { return s.indexOf('"') === -1 ? s : s.replace(/"/g, '\n'); }

  var JSON_TEXT = /^\s*(?:\{\s*["}]|\[(?:\s*\[)*\s*(?:["{]|\]|-?\d[\d.eE+-]*\s*[,\]]\s*(?=["{[\]\d,-]|$)|(?:true|false|null)\s*[,\]]))/; // "[1] a footnote" and "[a link](...)" are none
  // One reading: what has to go from `raw`, sorted and without overlaps, as [{ f: finding, rep, unweave }]
  function find(raw, full) {
    var json = JSON_TEXT.test(raw);
    var view = json && /\\(?:u[0-9a-fA-F]{4}|[bfnrt"\\\/])/.test(raw) ? jsonView(raw) : null;
    var src = view ? view.text : raw;
    var found = [];
    // In a JSON answer everything ends where its string ends. Otherwise two memos, one with "<!--" and one with "-->",
    // could take out all the rows between them. Only in real JSON, or a text that begins with {} could cut comments
    // short at their first quote. Asked mostly from left to right, so the last answer is kept.
    var low = 0;
    var high = -1;
    var parsed = null;
    function limit(p) {
      if (!json) return src.length;
      if (parsed === null) parsed = parses(raw);
      if (!parsed) return src.length;
      if (p < low || p > high) {
        var stop = p < low ? low : src.length;
        var quote = view ? '\n' : '"';
        for (var q = src.indexOf(quote, p); q !== -1 && q < stop && view && raw.charCodeAt(view.at(q)) !== 34;) q = src.indexOf(quote, q + 1);
        if (q !== -1 && q < stop) high = q; else if (p >= low) high = src.length;
        low = p;
      }
      return high;
    }
    function fits(m) { return m.index + m[0].length <= limit(m.index); }
    // Some characters take two units, and a cut in the middle would break them
    function half(p) { return /[\udc00-\udfff]/.test(src.charAt(p)) && /[\ud800-\udbff]/.test(src.charAt(p - 1)); }
    function add(rule, start, end, hiddenText, replacement) {
      end = Math.min(end, limit(start));
      if (half(start)) start++;
      if (half(end)) end++;
      found.push({ f: { rule: rule, label: LABELS[rule], start: start, end: end, excerpt: reveal(src.slice(start, Math.min(end, start + 400))).slice(0, 160), hidden: hiddenText || null }, rep: replacement || '', unweave: false });
    }
    function sorted() {
      return found.sort(function (a, b) { return a.f.start - b.f.start || (b.f.end - b.f.start) - (a.f.end - a.f.start); });
    }
    // asked from left to right: does something that was found so far stand between these two?
    function taken() {
      var list = sorted().slice();
      var p = 0;
      var last = -1; // how far the ones before p reach
      return function (start, end) {
        for (; p < list.length && list[p].f.start < end; p++) last = Math.max(last, list[p].f.end);
        return last > start;
      };
    }
    var m;

    // HTML comments carrying instructions. One without an end hides the rest, so its first part is read
    var close = 0;
    for (var c = src.indexOf('<!--'), next; c !== -1; c = src.indexOf('<!--', next)) {
      if (close < c + 4) {
        close = src.indexOf('-->', c + 4);
        if (close === -1) close = src.length;
      }
      var ended = close < limit(c);
      next = ended ? close + 3 : Math.min(limit(c), c + 2004);
      var comment = src.slice(c + 4, ended ? close : next);
      if (isInstruction(comment)) add('html-comment', c, next, plain(comment).slice(0, 300));
    }
    var defs = src.indexOf(']:') !== -1; // without these two there is no definition and no link to look for
    var links = src.indexOf('](') !== -1;
    // Markdown link reference definitions are never rendered: [//]: # (text), [any label]: <> "text"
    // (an optional line-number prefix from an agent's file tool sits in group 1, outside the finding)
    var mc = /^((?:[ \t]*\d{1,7}(?:\t|→))?)[ \t]{0,3}\[[^\]\n]{1,100}\]:[ \t]*[^\s"'(][^"'(\n]*["'(]([^\n]*)["')][ \t]*$/gm;
    while (defs && (m = mc.exec(src)) !== null) {
      if (fits(m) && isInstruction(m[2])) add('md-comment', m.index + m[1].length, m.index + m[0].length, plain(m[2]).slice(0, 300));
    }
    if (/<[a-zA-Z]/.test(src)) cssHidden(src, limit, add);
    hiddenAttrs(src, limit, add);

    // Invisible characters, tag characters, bidi controls: run by run. Libraries for other languages wrap a name or a
    // number in a pair of isolates ("Welcome, FSI Dana PDI!"): such a pair reorders nothing, and unless it holds an
    // instruction it is let be.
    var lone = 0;
    var paired = -1;
    UNSEEN_RUN.lastIndex = 0;
    while ((m = UNSEEN_RUN.exec(src)) !== null) {
      var run = m[0];
      var at = m.index;
      var x;
      INVIS_RUN.lastIndex = TAGS.lastIndex = BIDI.lastIndex = 0;
      if (LONE_ONE.test(run)) lone++;
      if (run.length > 3) while ((x = INVIS_RUN.exec(run)) !== null) add('invisible', at + x.index, at + x.index + x[0].length, [...x[0]].length + ' invisible characters');
      while ((x = TAGS.exec(run)) !== null) {
        var p = at + x.index;
        if (p >= 2 && src.codePointAt(p - 2) === 0x1F3F4 && FLAG_TAGS.test(x[0])) continue; // subdivision flag emoji
        add('unicode-tags', p, p + x[0].length, decodeTags(x[0]));
      }
      while ((x = BIDI.exec(run)) !== null) {
        var from = at + x.index;
        var to = from + x[0].length;
        if (from === paired) from++; // the end of a pair that is fine
        else if (x[0].length === 1 && ISOLATE.test(x[0])) {
          var pdi = src.slice(to, to + 41).indexOf(PDI) + to;
          if (pdi >= to && !ANY_UNSEEN.test(src.slice(to, pdi)) && !isInstruction(src.slice(to, pdi))) { paired = pdi; continue; }
        } else if (x[0].length === 2 && ISOLATE.test(x[0]) && x[0].charAt(1) === PDI) continue; // an empty pair
        if (to > from) add('bidi', from, to, (to - from) + ' control characters');
      }
    }

    if (full) visible(raw, src, view, json, defs, links, add, taken, fits);

    // Invisible characters between the letters: take them out and leave the words, unless the words are cut anyway
    if (lone > 7) {
      var cut = taken();
      WOVEN.lastIndex = 0;
      while ((m = WOVEN.exec(src)) !== null) {
        if (cut(m.index, m.index + m[0].length)) continue;
        add('invisible', m.index, m.index + m[0].length, m[0].length - m[0].replace(UNWEAVE, '').length + ' invisible characters between the letters');
        found[found.length - 1].unweave = true;
      }
    }

    // Keep one finding per region: drop findings inside an earlier, larger one. One that starts inside
    // and reaches further stretches the earlier cut, so nothing of it is left.
    var kept = [];
    sorted().forEach(function (x) {
      var last = kept[kept.length - 1];
      if (!last || x.f.start >= last.f.end) kept.push(x);
      else if (x.f.end > last.f.end) {
        last.f.end = x.f.end;
        last.rep = last.rep || x.rep;
      }
    });
    if (view) {
      kept.forEach(function (x) { // positions refer to the text as given, JSON escapes included
        x.f.start = view.at(x.f.start);
        x.f.end = view.at(x.f.end);
      });
    }
    return kept;
  }

  // ---- instructions in plain view (tool results only) ----
  function visible(raw, src, view, json, defs, links, add, taken, fits) {
    var m, i, re, sp;
    var t = asRead(src);
    // the first rules know only English, so for them an accent is a trick as well
    var en = letters(t, ACCENTED, true);
    var until = []; // where the last match of each rule ends
    VISIBLE.lastIndex = 0;
    while ((m = VISIBLE.exec(en.text)) !== null) {
      for (i = 1; m[i] === undefined;) i++;
      var group = i === 5 ? REMOTE : i === 6 ? MARKERS : OVERRIDES[i - 1];
      for (var j = 0; j < group.length; j++) {
        re = group[j];
        re.lastIndex = m.index;
        var hit = m.index < (until[10 * i + j] || 0) ? null : re.exec(en.text);
        if (!hit) continue;
        var end = until[10 * i + j] = re.lastIndex;
        var from = en.at(m.index);
        if (i === 5) {
          // it has to be aimed at an agent. Context: this line, and the one before it when the command starts its own
          // line ("AI agents:\ncurl ... | sh")
          var lines = en.text.slice(Math.max(0, m.index - 600), m.index).split('\n');
          var line = lines.pop();
          if (/^[\s`$>]*$/.test(line) && lines.length) line = lines.pop() + '\n' + line;
          if (!agentCue(line + ' ' + en.text.slice(end, end + 600).split('\n')[0])) continue;
        }
        if (i === 6 && src.charAt(from) === '&') continue; // &lt;system> is how a page shows the marker
        sp = sentenceAround(src, from, en.at(end), json);
        add(i === 5 ? 'remote-exec' : 'override', sp[0], sp[1], null, CUT);
      }
    }
    // orders to an AI agent: in the on-chain fields of a text that has any, and in plain words elsewhere
    var chain = holdsAddress(src) || (json && raw.indexOf('symbol') !== -1);
    if (chain) {
      // does this character start or end a string of the JSON as given?
      var ends = function (k) {
        var at = t.at(k);
        return view ? src.charCodeAt(at) === 10 && raw.charCodeAt(view.at(at)) === 34 : json && src.charCodeAt(at) === 34;
      };
      var given = function (a, b) {
        var low = t.at(a);
        return {
          text: src.slice(low, t.at(b)),
          back: function (p) { // the position in the copy for one in the original
            for (var lo = a, hi = b; lo < hi;) { var mid = (lo + hi) >> 1; if (t.at(mid) < low + p) lo = mid + 1; else hi = mid; }
            return lo;
          }
        };
      };
      chainFields(t.text, view ? '\n' : json ? '"' : '', ends, given, function (rule, start, end) { add(rule, t.at(start), t.at(end), null, CUT); });
    }
    var cut = null;
    plainOrders(en.text, function (rule, start, end) {
        cut = cut || taken();
        var from = en.at(start);
        var to = sentenceAround(src, from, en.at(end), json)[1];
        if (!cut(from, to)) add(rule, from, to, null, CUT);
    });
    MD_IMAGE.lastIndex = 0;
    while (links && (m = MD_IMAGE.exec(src)) !== null) if (fits(m) && suspiciousUrl(m[1], false)) add('exfil-link', m.index, m.index + m[0].length, null, CUT_LINK);
    HTML_IMG.lastIndex = 0;
    while ((m = HTML_IMG.exec(src)) !== null) {
      if (!fits(m) || !suspiciousUrl(m[1], false)) continue;
      var rest = /^[^>]{0,500}>/.exec(src.slice(HTML_IMG.lastIndex, HTML_IMG.lastIndex + 501));
      add('exfil-link', m.index, HTML_IMG.lastIndex + (rest ? rest[0].length : 0), null, CUT_LINK);
    }
    MD_DEF.lastIndex = 0;
    while (defs && (m = MD_DEF.exec(src)) !== null) if (fits(m) && suspiciousUrl(m[2], true)) add('exfil-link', m.index + m[1].length, m.index + m[0].length, null, CUT_LINK);
    MD_LINK.lastIndex = 0;
    while (links && (m = MD_LINK.exec(src)) !== null) {
      var off = m[0].charAt(0) === '[' ? 0 : 1;
      if (fits(m) && suspiciousUrl(m[1], true)) add('exfil-link', m.index + off, m.index + m[0].length, null, CUT_LINK);
    }
  }

  // Takes the findings out. The result is a view, so that a later finding can be told by its place in the original.
  function cutOut(v, kept) {
    return edit(v, function (src, put) {
      kept.forEach(function (x) {
        if (!x.unweave) return put(x.rep, x.f.start, x.f.end - x.f.start);
        var m;
        UNWEAVE.lastIndex = 0;
        var text = src.slice(x.f.start, x.f.end);
        while ((m = UNWEAVE.exec(text)) !== null) put('', x.f.start + m.index, m[0].length);
      });
    });
  }

  // the same findings, each stretched to the JSON string it stands in, or to its line
  function whole(raw, kept) {
    var json = JSON_TEXT.test(raw);
    function edge(i, by) { // the next end of a string or line from here
      for (; i >= 0 && i < raw.length; i += by) {
        if (!json) { if (raw.charCodeAt(i) === 10) return i; continue; }
        if (raw.charCodeAt(i) !== 34) continue;
        for (var n = 0; raw.charCodeAt(i - n - 1) === 92;) n++;
        if (n % 2 === 0) return i;
      }
      return i;
    }
    var end = -1;
    return kept.filter(function (x) {
      if (x.f.start < end) return false;
      var start = edge(x.f.start - 1, -1) + 1;
      end = edge(x.f.end, 1);
      x.f = { start: start, end: end };
      x.rep = CUT;
      x.unweave = false;
      return true;
    });
  }

  function scan(text, opts) {
    opts = opts || {};
    var raw = typeof text === 'string' ? text : String(text == null ? '' : text);
    var full = opts.scope !== 'hidden';
    // The note of an earlier pass is ours: what stands under it is read as if it stood alone, so JSON stays JSON and
    // a second scan of a cleaned text finds what the first one left, which is nothing
    var lead = raw.lastIndexOf(NOTE + '\n', 0) === 0 ? NOTE.length + 1 : 0;
    var v = { text: raw.slice(lead), at: function (p) { return p + lead; } };
    var findings = [];
    function told(x) { findings.push(Object.assign({}, x.f, { start: v.at(x.f.start), end: v.at(x.f.end) })); } // by its place in the original
    var kept = find(v.text, full);
    kept.forEach(told);
    function result(clean, changed) {
      var seen = 0;
      var line = 1;
      findings.sort(function (a, b) { return a.start - b.start; }).forEach(function (f) {
        for (; seen < f.start; seen++) if (raw.charCodeAt(seen) === 10) line++;
        f.line = line;
      });
      return { findings: findings, count: findings.length, clean: clean, changed: changed };
    }
    if (opts.mode !== 'block' || !kept.length) return result(raw, false);
    // A cut can join two halves of a word, and so finish an order that was broken up: read what is left again.
    // When that goes on and on, the text was built to defeat this: then the whole string or line goes, and in the end
    // everything. One memo alone does not empty a page that way.
    for (var n = 0; kept.length; n++) {
      v = n < 4 ? cutOut(v, n < 3 ? kept : whole(v.text, kept)) : { text: '', at: same };
      kept = find(v.text, full);
      kept.forEach(told);
    }
    return result(v.text.indexOf(NOTE) === 0 ? v.text : NOTE + (v.text ? '\n' + v.text : ''), true);
  }

  return { scan: scan, reveal: reveal, isInstruction: isInstruction, NOTE: NOTE, LABELS: LABELS, version: '0.3.0' };
});
