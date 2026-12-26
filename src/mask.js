'use strict';
// Mask: finds secrets and personal data, swaps them for [[OBERIG_*]] placeholders
// before a request leaves, and puts the real values back into the answer.
// Everything stays in memory. Numbering is stable within a session.
//
// Most secrets have a pattern. A Solana secret key has none of its own: it is 64 bytes, and so is
// a transaction signature. So a candidate is not judged by its looks. The second half of a secret
// key is the public key of its first half, and nothing else passes that test.

const crypto = require('node:crypto');
const { publicKey } = require('./solana/keys.js');

const PLACEHOLDER_RE = /\[\[OBERIG_[A-Z]+_\d+(?:_[A-Z\d]+)?\]\]/g;
const PLACEHOLDER_PREFIX = '[[OBERIG_';

// A placeholder ends in random characters. Without them a page or a memo could hold a link with
// "[[OBERIG_SECRET_1]]" in it: the model copies the link, and the gateway would put a real key there.
const LETTERS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const randomEnd = () => Array.from(crypto.randomBytes(6), (b) => LETTERS[b % 32]).join('');

// ---- values that run over several lines ----
//
// A key can be pretty-printed, shown with line numbers, wrapped by a terminal, or all of that
// inside a JSON string, where each line break is a "\n" (or "\\n", one level further in).

const NL = '(?:\\r?\\n|(?:\\\\{1,8}r)?\\\\{1,8}n)';
const SP = '[ \\t]*(?:\\\\{1,8}t[ \\t]*){0,100}';
// What tools print in front of a line: "    12→", "12<tab>", "12: ", "00012| ", "L12: ", and
// "src/id.json-12-" from grep.
const LINE_NO = '[ \\t]{0,12}(?:(?=\\S{0,200}?[G-Zg-z_./\\\\])[^\\s,"\'`[\\]]{1,200}?[:-])?L?\\d{1,7}(?:[ \\t]{0,8}?(?:→|\\\\{1,8}u2192|\\\\{1,8}t|[\\t:|│])|-)';
// The same with only spaces after the number. Good for lists, where two numbers need a comma.
const LIST_LINE_NO = `(?:${LINE_NO}|[ \\t]{0,12}\\d{1,7}[ \\t]{1,8}(?=[\\d\\]}-]|\\\\{0,15}"))`;
// From the end of a line to where the value goes on: a "+", "\" or box border at the end, the line
// break, the line number, a diff mark, quote mark or box border, and the indentation.
const NEXT_LINE = `${SP}(?:[+\\\\|│]${SP})?(?:${NL}(?:${LINE_NO})?${SP}(?:(?:[+>|│#*]|-(?=[ \\t\\d])|//)${SP})?){1,3}`;
const BREAK = new RegExp(NL, 'g');
const NUMBERED = new RegExp(`(${NL})(${LIST_LINE_NO})( ?)`, 'g');
const LINE_START = new RegExp(`${NL}|\\\\*["']`, 'g'); // the first line can also stand behind the quote of a JSON string
const HEAD = new RegExp(LIST_LINE_NO.replace(/\\d\{1,7\}/g, '(\\d{1,7})'), 'y');

/** Where the numbers stand in front of the lines from `start` to `end`. Null without any, and when one is not the last one plus one. */
function lineNumbers(text, start, end) {
  const numberAt = (at) => { HEAD.lastIndex = at; const m = HEAD.exec(text); return m ? Number(m[1] || m[2]) : NaN; };
  const value = text.slice(start, end);
  BREAK.lastIndex = 0;
  let next = BREAK.exec(value) ? start + BREAK.lastIndex : 0; // where the next line begins
  const front = Math.max(0, start - 300);
  const places = [front, ...Array.from(text.slice(front, start).matchAll(LINE_START), (m) => front + m.index + m[0].length)];
  const first = places.reverse().find((at) => numberAt(at) >= 0 && (!next || HEAD.lastIndex < next));
  if (first === undefined) return null;
  const heads = [{ from: first, number: numberAt(first), to: HEAD.lastIndex }];
  for (; next; next = BREAK.exec(value) ? start + BREAK.lastIndex : 0) {
    const number = numberAt(next);
    if (number !== heads[heads.length - 1].number + 1) return null;
    heads.push({ from: next, number, to: HEAD.lastIndex });
  }
  return heads;
}

/**
 * A value as it stands in the file. Line numbers come from the tool that showed the file, and a
 * keypair file written back with them would be broken. Everything else stays, line breaks too.
 */
function asInFile(text, start, end, seen) {
  const raw = text.slice(start, end);
  const numbers = lineNumbers(text, start, end);
  if (!numbers || numbers[0].number === 0) return raw; // a list that is printed with its indexes begins with 0
  NUMBERED.lastIndex = 0;
  const first = NUMBERED.exec(raw);
  if (!first) return raw;
  // Some tools put a space of their own after "12:", others do not. If every numbered line of the
  // whole text has one, it is the tool's. `seen` keeps the answer for the other keys in the text.
  const mark = first[2].slice(-1);
  if (seen[mark] === undefined) {
    seen[mark] = ':|│'.includes(mark);
    if (seen[mark]) for (const m of text.matchAll(NUMBERED)) if (m[2].endsWith(mark) && !m[3]) { seen[mark] = false; break; }
  }
  return raw.replace(NUMBERED, (m, nl, no, gap) => nl + (seen[mark] ? '' : gap));
}

// ---- the text as a person sees it ----
//
// A colour code can stand between any two characters of a key, and JSON in a string writes a line
// break as "\n". In the view the codes are gone and the escapes are what they stand for. It is
// searched in addition to the text, and what is found there is mapped back.

const ESC = '(?:\\x1b|\\\\{1,8}(?:u001b|u\\{1b\\}|x1b|033|e)|\\^\\[)';
// Characters without a width, colours and cursor moves, links, character sets, and "[32m" whose ESC got lost on the way.
const CODE = `[\\u00ad\\u200b-\\u200d\\u2060\\ufeff]|${ESC}(?:\\[[\\d;:?]{0,40}[ -/]{0,2}[@-Z\\\\-~]|\\][^\\x07\\x1b\\\\^\\n]{0,500}(?:\\x07|\\^G|\\\\{1,8}(?:u0007|x07|a)|${ESC}\\\\{1,16})|[()][\\dA-Z])|\\x9b[\\d;:?]{0,40}[@-Z\\\\-~]|\\[\\d{1,3}(?:;\\d{1,3}){0,12}m`;
const CODES = new RegExp(CODE, 'gi');
const CODES_AND_ESCAPES = new RegExp(`${CODE}|\\\\{1,15}(?:([nrtbf"'\`/])|u00([0-9a-f]{2}))|%([2-7][0-9a-f]|0[ad])`, 'gi');
const ESCAPED = { n: '\n', r: '\r', t: '\t', b: ' ', f: ' ' };

/** The text without what `noise` matches, or null when there is none of it. at[i] in the view is raw[i] in the text. */
function viewOf(text, noise) {
  noise.lastIndex = 0;
  let m = noise.exec(text);
  if (!m) return null;
  const v = { text: '', at: [0], raw: [0], gone: [false] };
  let from = 0;
  for (; m; m = noise.exec(text)) {
    v.text += text.slice(from, m.index);
    if (m[1]) v.text += ESCAPED[m[1].toLowerCase()] || m[1];
    else if (m[2] || m[3]) v.text += String.fromCharCode(parseInt(m[2] || m[3], 16));
    from = noise.lastIndex;
    v.at.push(v.text.length);
    v.raw.push(from);
    v.gone.push(!m[1] && !m[2] && !m[3]);
  }
  v.text += text.slice(from);
  return v;
}

/** A place of the view in the text. A code in front of a value does not belong to it, nor does one behind it. */
function inText(view, place, isEnd) {
  let lo = 0;
  let hi = view.at.length - 1;
  while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (view.at[mid] <= place) lo = mid; else hi = mid - 1; }
  while (isEnd && lo > 0 && view.at[lo] === place && view.gone[lo]) lo--;
  return view.raw[lo] + place - view.at[lo];
}

// docker compose, kubectl, journalctl, pm2, turbo and CI logs begin every line with the same name, or
// with a time of the same shape: "api-1  | ", "[pod/api/x] ", "Dec 20 21:00:10 box node[48]: ". It
// stands between the lines of a value, so rows of such lines are also searched without it.
const MAX_HEAD = 120;
const isBlank = (c) => c === ' ' || c === '\t';
const isDigit = (x) => x >= 48 && x <= 57;
// The end of a head: a mark, or the end of a time as in "2026/12/20 21:00:00 ". Any other digit can be a value.
const endsHead = (text, at) => '|\u2502]>:Z'.includes(text[at]) || (isDigit(text.charCodeAt(at)) && text[at - 2] === ':');

/** How much the line from `a` on begins like the one from `b`, up to a mark and the blanks behind it, as in "api-1  | ". 0 for nothing. */
function headOf(text, a, b) {
  let n = 0;
  for (; n < MAX_HEAD; n++) {
    const x = text.charCodeAt(a + n);
    const y = text.charCodeAt(b + n);
    if (x === 10 || y === 10 || x !== x || y !== y) break;
    if (x !== y && !(isDigit(x) && isDigit(y))) break; // digits may differ: a time, a counter
  }
  // Up to the last mark that ends a part with a word, a border or a time in it. "00000010: " of a dump and "12 " are content.
  let head = 0;
  for (let p = 0; p < n; p++) {
    if (!endsHead(text, a + p) || !isBlank(text[a + p + 1])) continue;
    if (!/[A-Za-z|\u2502\]>]|\d:\d\d:\d\d/.test(text.slice(a + head, a + p + 1))) break;
    head = p + 1;
  }
  if (!/[A-Za-z\d]/.test(text.slice(a, a + head))) return 0; // "| " and "> " are borders, the readers know them
  while (head && isBlank(text[a + head])) head++;
  return head;
}

/** Rows of lines that begin alike, each as a view without those beginnings. */
function withoutHeads(text) {
  const starts = [0];
  for (let at = text.indexOf('\n'); at !== -1 && at + 1 < text.length; at = text.indexOf('\n', at + 1)) starts.push(at + 1);
  const heads = new Int32Array(starts.length);
  for (let k = 1; k < starts.length; k++) {
    const head = headOf(text, starts[k - 1], starts[k]);
    if (!head) continue;
    heads[k - 1] = Math.max(heads[k - 1], head);
    heads[k] = headOf(text, starts[k], starts[k - 1]);
  }
  // The first line of a row can have more in front of its head: {"output":"api-1  | [174,47,...
  for (let k = 1; k < starts.length; k++) {
    if (!heads[k] || heads[k - 1]) continue;
    for (let p = starts[k - 1] + 1, end = Math.min(starts[k] - 1, starts[k - 1] + 200); p < end; p++) {
      if (headOf(text, starts[k], p) !== heads[k]) continue;
      heads[k - 1] = p - starts[k - 1] + headOf(text, p, starts[k]);
      break;
    }
  }
  const views = [];
  for (let k = 0; k < starts.length; k++) {
    if (!heads[k]) continue;
    const v = { text: '', at: [0], raw: [starts[k]], gone: [false] };
    let from = starts[k];
    for (; k < starts.length && heads[k]; k++) {
      v.text += text.slice(from, starts[k]);
      from = starts[k] + heads[k];
      v.at.push(v.text.length);
      v.raw.push(from);
      v.gone.push(true);
    }
    v.text += text.slice(from, lineEnd(text, from));
    views.push(v);
  }
  return views;
}

// ---- Solana secret keys ----
//
// 64 bytes: a 32-byte seed and the public key it gives. They turn up as numbers, in hex, in base58
// and in base64, whole or cut off, and a candidate is never judged by its looks: the bytes behind
// the seed have to be those of its public key. Four of them are proof enough, one try in four
// billion fits by accident. A bare seed is only 32 bytes, as is every address, and nothing tells
// the two apart. So it is masked where a name says what it is, as in PRIVATE_KEY=..., and not otherwise.

const PROOF = 36;

// A derivation takes 0.03 ms, and an agent sends the whole conversation again with every request.
// So what turned out not to be a key is remembered, and never what turned out to be one.
const notKeys = new Set();
const MAX_NOT_KEYS = 100000;

function notAKey(id) {
  if (notKeys.size >= MAX_NOT_KEYS) notKeys.clear();
  notKeys.add(id);
}

/** A copy that does not keep the long text alive it was cut from. */
const detach = (s) => JSON.parse(JSON.stringify(s));

/**
 * How many derivations one request may take. `whole` is for values of exactly 64 bytes: what is
 * left over after so many is masked without a test. The others are guesses, and when they are used
 * up no more are made: `part` for values that are cut off or put together from lines, `inner` for
 * the places inside a longer value. `phrase` is how many rows of words that do not end in their checksum
 * are tested in one text, see findPhrases(). Not in one request: a page full of them would stop the search in all others.
 */
const newTries = ({ whole = 12000, part = 3000, inner = 2000, phrase = 4000 } = {}) => ({ whole, part, inner, phrase });

/** How many bytes from `at` on are a key: 36 to 64, or 0. */
function keyAt(bytes, at, tries, kind = 'part') {
  if (at + PROOF > bytes.length) return 0;
  const id = bytes.toString('latin1', at, at + PROOF);
  if (notKeys.has(id)) return 0;
  if (tries[kind]-- <= 0) return kind === 'whole' ? 64 : 0;
  const pub = publicKey(bytes.subarray(at, at + 32));
  let same = 0;
  while (same < 32 && pub[same] === bytes[at + 32 + same]) same++;
  if (same >= PROOF - 32) return 32 + same;
  notAKey(id);
  return 0;
}

// In every file with an Ed25519 key this stands in front of the seed (PKCS #8).
const DER = Buffer.from('06032b657004220420', 'hex');

const isTextByte = (b) => (b > 31 && b < 127) || b === 9 || b === 10 || b === 13;
const isText = (bytes) => bytes.every(isTextByte);

// ---- a seed and its name ----

// A name that says a value is secret, also as part of a longer one: WALLET_SEED, payerSecretKey.
// "seeds" are those of a program address, and createWithSeed() takes an address first.
const NAME = new RegExp(
  '(?:(?:[Pp]riv(?:ate)?|PRIV(?:ATE)?|[Ss]ecret|SECRET)[ _-]?(?:[Kk]ey|KEY)'
  + '|(?<![A-Za-z\\d])(?:seed|secret|priv|sk|SEED|SECRET|PRIV|SK)|(?<!With|[A-Z\\d])(?:Seed|Secret|Priv))'
  + '(?:[ _-]?(?:[Bb]ytes|BYTES|[Hh]ex|HEX|[Bb]ase(?:58|64)|BASE(?:58|64)|[Bb]s?58|B58|[Bb]64|B64|[Ss]tr(?:ing)?|[Aa]rray|[Rr]aw|[Vv]alue|[Dd]ata|\\d))*(?![A-Za-z])', 'g');
// What may stand between the name and the value: signs, types, and calls that make bytes of a text.
// Other words may not. "The private key of <address>" is followed by an address.
const BETWEEN = /\w+(?:(?:\.|::)\w+)*(?:!?\()?|\\[nrt]?|[^]/g;
const FORMAT = new RegExp('^(?:str(?:ing)?|hex(?:adecimal)?|base(?:58|64)(?:url)?|bs?58|b64|[ui]8|u?int8(?:_t|array)?|bytes?|bytearray|buffer|array|slice|vec|list|raw|value|data|text'
  + '|encod(?:ed|ing)|format|(?:secret|private|signing)?key|seed|ed25519|solana|const|static|mut|char|unsigned|new|is|in|as|the|json|0x|\\d{1,3})\\(?$', 'i');
const INTO_BYTES = /^(?!get|load|find|fetch|derive).*(?:decode|\.from|::from|hex|seed|bytes|array|buffer|vec|slice)\w*!?\($/i;

/** Does the text in front of `at` say private key, secret key or seed? */
function isNamed(text, at) {
  const front = text.slice(Math.max(0, at - 120), at).replace(NUMBERED, '$1');
  let end = -1; // of the last name
  NAME.lastIndex = 0;
  while (NAME.test(front)) end = NAME.lastIndex;
  if (end === -1) return false;
  const between = front.slice(end).replace(/\[u8; ?\d+\]|["'],\s*["']value(?=["'])/, ''); // {"name":"SEED","value":"...
  if (/\n\s*\n/.test(between) && !/[:=]/.test(between)) return false; // the next paragraph
  return (between.match(BETWEEN) || []).every((part) => (/^\w/.test(part) ? FORMAT.test(part) || INTO_BYTES.test(part) : !/[,;.]/.test(part)));
}

// ---- byte values in a row ----
//
// Every language and tool prints bytes its own way: [174, 47], [174 47], [-82, 47], "174","47",
// a YAML list, 174u8, 0xae, ae:2f, <Buffer ae 2f, {"0":174,"1":47}, a hex dump. It is always one
// value after the other with little in between. So there is one reader for all of them, and it only
// asks whether the gap between two values is short and free of words. The proof does the rest.

const DIGIT = 1, HEX_LETTER = 2, LETTER = 4, COMMA = 8, OPENS = 16, CLOSES = 32, LINE = 64, NOTE = 128, OTHER = 256, MINUS = 512;
const WORD = DIGIT | HEX_LETTER | LETTER;
const KIND = new Uint16Array(65536).fill(OTHER);
for (const [chars, kind] of [['0123456789', DIGIT], ['abcdefABCDEF', HEX_LETTER], ['ghijklmnopqrstuvwxyzGHIJKLMNOPQRSTUVWXYZ_', LETTER], [',;', COMMA], ['[({', OPENS], ['])}', CLOSES], ['\n', LINE], ['/#', NOTE], [' \t\r\u00a0', 0]]) {
  for (const c of chars) KIND[c.charCodeAt(0)] = kind;
}
const NIBBLE = Uint8Array.from({ length: 128 }, (_, c) => parseInt(String.fromCharCode(c), 16) || 0);

const MAX_MARKS = 8; // characters between two values, not counting spaces
const MAX_RUN = 8192; // a longer run is searched in parts that overlap
const OVERLAP = 1024;
const SHORT_RUN = 1100; // up to here every place in it is tried, in longer ones only some

// 174u8 and 174uy, 0xae and 0xaeu8, \xae2f of a database, and a long hex value glued to a name
const VALUE = /^(?:(\d{1,3})_?(?:[ui]8|uy?)|0x([0-9a-f]+?)(?:_?[ui]8|uy)?)$|(?<![0-9a-f])([0-9a-f]{64,})(?![0-9a-f])/i;
const FILLER = /^(?:to)?(?:byte|int|u?int8|[ui]8|ub)$/i; // (byte) 0xae, int(174)
const word = { dec: -1, hexAt: -1, hexEnd: 0, from: 0 }; // one object for readWord(), because there are many words

/** Reads a word as a decimal byte (`dec`) and as one or more bytes in hex (from `hexAt` to `hexEnd`). -1 when it is none. */
function readWord(text, start, end, mask) {
  const size = end - start;
  word.dec = word.hexAt = -1;
  word.hexEnd = end;
  word.from = start;
  if (mask & LETTER) {
    const m = KIND[text.charCodeAt(start)] === DIGIT || size > 64 ? VALUE.exec(text.slice(start, end)) : null;
    const hex = m && (m[2] || m[3]);
    if (m && m[1] && Number(m[1]) < 256) word.dec = Number(m[1]);
    if (!hex || (hex.length > 1 && hex.length % 2)) return;
    word.hexAt = m[2] ? start + 2 : start + m.index;
    word.hexEnd = word.hexAt + hex.length;
    if (hex.length > 63) word.from = word.hexAt; // the 0x or the name in front of a long one stays
  } else if (text.charCodeAt(start - 1) !== 46 || KIND[text.charCodeAt(start - 2)] !== DIGIT) { // not the 12 of 0.12
    if (size === 1 || size % 2 === 0) word.hexAt = start;
    const n = mask === DIGIT && size < 4 ? Number(text.slice(start, end)) : 256;
    if (n < 256) word.dec = n;
  }
}

const COLUMNS = ['val', 'from', 'to', 'gap']; // of a run: the values, where each begins and ends, and what stands in front
const RUNS = []; // one to collect in for every depth, because a run can be read inside another one

function newRun(depth) {
  if (!RUNS[depth]) RUNS[depth] = Object.fromEntries(COLUMNS.map((c) => [c, new Int32Array(MAX_RUN)]));
  return clear(RUNS[depth], 0);
}

function clear(run, begin) {
  run.begin = begin; // where the gap in front of it begins
  run.size = run.base = 0; // the base is 10 or 16, or 0 as long as the values fit both
  run.line = 0; // the first value of this line
  run.offset = run.lastOffset = ''; // of a dump: what stands in front of this line, and of the one before
  run.lastLine = run.step = 0;
  run.isDump = false;
  return run;
}

/** Drops the first `n` values. */
function shift(run, n) {
  if (n < run.size) run.begin = run.to[n - 1]; // else it was only a line number behind the bracket
  for (const c of COLUMNS) run[c].copyWithin(0, n, run.size);
  run.size -= n;
  run.line = Math.max(0, run.line - n);
  run.lastOffset = '';
}

/** A minus sign in front of a number, not a dash behind another one. */
const hasMinus = (text, at) => text[at - 1] === '-' && !(KIND[text.charCodeAt(at - 2)] & WORD);

/** A run turns out to be hex, or numbers. The last values that can be read like this stay, as 12 and 47 in "to be [12, 47, 174". */
function setBase(text, run, base) {
  const fits = base === 16 ? /^-?([\da-f]{1,2})$/i : /^-?(\d{1,3})$/;
  const isPart = (i) => i > 0 && i < run.size && run.from[i] === run.to[i - 1]; // of a longer word in hex
  let k = run.size;
  for (let m; k > 0 && !isPart(k) && !isPart(k - 1) && (m = fits.exec(text.slice(run.from[k - 1], run.to[k - 1]))); k--) {
    run.val[k - 1] = parseInt(m[1], base);
    if (base === 10 && text[run.from[k - 1]] !== '-' && hasMinus(text, run.from[k - 1])) { run.from[k - 1]--; run.gap[k - 1] |= MINUS; }
  }
  if (k > 0) shift(run, k);
  run.base = base;
}

// What tools put in front of a line and behind it.
// 00000010: or 0000020 or 0x7ffe4c0: of a dump. It begins with a zero or 0x, and the values behind it have another length.
const OFFSET = /(0x)?([0-9a-f]{4,16})(?:[ \t]*(?::(?![0-9a-f]{4}:)|│)|[ \t]+(?=[^\w\n]{0,9}(?:0x)?(\w{0,17}))|[ \t]*(?=\r?\n|$))/iy;
const BORDERS = ' \t|│┊:-\'"'; // between the bytes of a dump. Anything else is the text behind them
const FILE_NAME = /(?:(?=[^\s]{0,200}?[g-z./\\])[^\s,"'`[\]]{1,200}?[:-]|L)\d{1,7}[:-]/iy; // of grep, with the line number
const LINE_MARK = /^[ \t]{0,8}[:→|│\t]/; // behind a line number
const HEX_LINE = /^[ \t]{0,8}[:→|│\t](?![^\n]{0,40}?(?<!\w)\d{3}(?!\w))/; // and no numbers of three digits follow
// A list that is commented out as a whole: "//  174, 47,". After it, a comment ends with its line.
const COMMENTED_OUT = /(?:\/\/+|#+)[ \t]*(?:[-+*][ \t]+)?["'-]?(?:0x)?[0-9a-f]{1,3}["']?(?:[ \t]*,|[ \t]+["'-]?\d)/iy;
/** A comment in a list is skipped, unless it holds bytes itself. */
const hasBytesIn = (note) => /[\da-f]{32}/i.test(note) || (note.match(/(?<!\w)(?:0x)?(?:[\da-f]{1,4}|[\da-f]{8}|[\da-f]{16})(?:_?[ui]8|uy)?(?!\w)/gi) || []).length > 7;

const lineEnd = (text, at) => { const end = text.indexOf('\n', at); return end === -1 ? text.length : end; };

/** The offset in front of a line of a dump, or null. Afterwards OFFSET.lastIndex is where it ends. */
function offsetAt(text, start, end, run) {
  OFFSET.lastIndex = start;
  const m = OFFSET.exec(text);
  if (!m || !(run.lastOffset ? m[2].length === run.lastOffset.length : m[1] || m[2][0] === '0')) return null;
  const hasMark = m[3] === undefined && OFFSET.lastIndex > end;
  if (m[3] === undefined ? !run.lastOffset && !hasMark : m[3].length === m[2].length) return null;
  return run.line === 0 || run.lastOffset || hasMark || m[2].length > 6 ? m[2] : null; // in the lines before it there were other values
}

/** Two offsets say how many bytes a line has. What was read beyond them was the text behind the bytes. */
function takeOffset(run, offset) {
  if (run.lastOffset) {
    const size = run.line - run.lastLine;
    run.step = Math.max(0, ...[16, 8, 10].map((base) => parseInt(offset, base) - parseInt(run.lastOffset, base)).filter((step) => step <= size));
    if (run.step > 1 && run.step < size) { run.size = run.line = run.lastLine + run.step; run.isDump = true; }
  }
  run.offset = offset;
}

/** Splits the text into runs of byte values. Each goes to searchRun(). */
function findBytes(text, ctx) {
  const run = newRun(ctx.depth);
  let words = 0; // on this line, so far
  let gap = 0; // what stands between the last word and here, as a sum of kinds
  let marks = 0; // how many characters of it are not blank
  let noteEnd = 0; // the next end of a /* comment, and of a line
  let newline = 0;
  let listEnd = 0; // up to here a comment holds bytes
  for (let i = 0; i < text.length;) {
    let kind = KIND[text.charCodeAt(i)];
    if (!(kind & WORD)) {
      const at = i++;
      if (kind === 0) continue;
      gap |= kind;
      marks++;
      if (kind === LINE) {
        marks--;
        words = 0;
        if (run.offset) { run.lastOffset = run.offset; run.lastLine = run.line; run.offset = ''; }
        run.line = run.size;
        if ((run.size || gap & OPENS) && text.charCodeAt(i) > 32) {
          FILE_NAME.lastIndex = i;
          if (FILE_NAME.test(text)) { i = FILE_NAME.lastIndex; words = 1; }
        }
      } else if (run.offset && run.size > run.line && kind !== COMMA && !BORDERS.includes(text[at])) {
        run.isDump = true;
        i = lineEnd(text, at);
        gap = marks = 0;
      } else if (run.size && kind === NOTE) {
        const isSlash = text[at] === '/';
        let end = i; // of the comment
        if (isSlash && text[i] === '*') {
          if (noteEnd < i) noteEnd = text.indexOf('*/', i) + 1 || Infinity;
          if (noteEnd - i < 300) end = noteEnd + 1;
        } else if (isSlash ? text[i] === '/' : !(KIND[text.charCodeAt(at - 1)] & ~(COMMA | LINE))) {
          COMMENTED_OUT.lastIndex = at;
          if (words > 1 || !COMMENTED_OUT.test(text)) end = newline = newline < i ? lineEnd(text, i) : newline;
        }
        if (end > i && i >= listEnd) { if (hasBytesIn(text.slice(i, Math.min(end, i + 400)))) listEnd = i + 400; else i = end; }
      }
      continue;
    }

    const start = i;
    let mask = 0;
    do { mask |= kind; kind = KIND[text.charCodeAt(++i)]; } while (kind & WORD);
    if (run.size && marks > MAX_MARKS) {
      searchRun(text, run, gap, start, ctx);
      clear(run, run.to[run.size - 1]);
    }
    const hasBytes = run.offset !== '' && run.size > run.line; // in a line of a dump, so its text can follow
    if (hasBytes && run.step > 1 && run.size - run.line >= run.step) { run.isDump = true; i = lineEnd(text, i); gap = marks = 0; continue; }
    readWord(text, start, i, mask);
    const { dec, hexAt, hexEnd } = word;
    let { from } = word;
    const size = i - start;
    // An offset stands first in its line, at most behind a line number, or it is the first one and other text stands in front.
    // Once a dump has begun, a word of its length at the end of a line is a value, as in xxd -g 4.
    const offset = size > 3 && (run.size - run.line < 3 || (size > 6 && !run.offset && !run.lastOffset)) && (!(mask & LETTER) || text[start + 1] === 'x') ? offsetAt(text, start, i, run) : null;
    if (offset) {
      i = OFFSET.lastIndex;
      if (run.size > run.line) { gap |= run.gap[run.line]; run.size = run.line; } // a line number in front of it
      if (run.size && (!run.lastOffset || offset <= run.lastOffset)) { searchRun(text, run, gap, start, ctx); clear(run, start); } // another dump begins
      if (!run.size) run.base = 0;
      takeOffset(run, offset);
      words = 2;
      continue;
    }
    const isValue = dec >= 0 || hexAt >= 0;
    const fits = run.base === 10 ? dec >= 0 : run.base === 16 ? hexAt >= 0 : isValue;
    // A number at the beginning of a line that is no byte value can be a line number.
    if (mask === DIGIT && words === 0 && (dec < 0 || !fits) && (run.size || gap & OPENS) && (run.base === 10 || (dec < 0 ? LINE_MARK : HEX_LINE).test(text.slice(i, i + 90)))) { words = 1; continue; }
    if (!fits) {
      if (hasBytes) { run.isDump = true; i = lineEnd(text, i); gap = marks = 0; continue; }
      if (run.size && size < 8 && FILLER.test(text.slice(start, i))) continue;
      searchRun(text, run, gap, start, ctx);
      if (!isValue) {
        clear(run, i);
        words++;
        gap = marks = 0;
        continue;
      }
      setBase(text, run, dec < 0 ? 16 : 10);
    }
    if (run.base === 0 && (dec < 0 || hexAt < 0)) {
      if (dec < 0) searchRun(text, run, gap, start, ctx); // a long run of small numbers does not have to be hex because of the word behind it
      setBase(text, run, dec < 0 ? 16 : 10);
    }
    if (run.base !== 16 && dec > 0 && dec <= 128 && hasMinus(text, start)) { gap |= MINUS; from--; }
    for (let at = from, next; at < hexEnd; at = next) {
      const k = run.size++;
      if (run.base === 16) {
        const digits = at === from ? hexAt : at;
        next = Math.min(digits + 2, hexEnd);
        run.val[k] = NIBBLE[text.charCodeAt(next - 1)] | (next - digits > 1 ? NIBBLE[text.charCodeAt(digits)] << 4 : 0);
      } else { run.val[k] = dec; next = hexEnd; }
      run.from[k] = at;
      run.to[k] = next < hexEnd || from === hexAt ? next : i;
      run.gap[k] = at === from ? gap : 0;
      if (run.size === MAX_RUN) { searchRun(text, run, 0, i, ctx); shift(run, MAX_RUN - OVERLAP); }
    }
    words++;
    gap = marks = 0;
  }
  searchRun(text, run, gap, text.length, ctx);
}

/** A run without the values in `drop`. What stood in front of one now stands in front of the next. */
function without(run, drop) {
  const out = { ...run };
  for (const c of COLUMNS) out[c] = run[c].slice();
  let size = 0;
  let gap = 0;
  for (let i = 0; i < drop.length; i++) {
    gap |= run.gap[i];
    if (drop[i]) continue;
    for (const c of COLUMNS) out[c][size] = run[c][i];
    out.gap[size++] = gap;
    gap = 0;
  }
  for (const c of COLUMNS) out[c] = out[c].subarray(0, size);
  out.last |= gap;
  return out;
}

/** A run without its line numbers. */
function withoutNumbers(run, numbers) {
  const drop = new Uint8Array(run.val.length);
  for (let i = 0, k = 0; i < drop.length && k < numbers.length; i++) {
    while (k < numbers.length && numbers[k].to <= run.from[i]) k++;
    if (k < numbers.length && run.from[i] >= numbers[k].from) { drop[i] = 1; k++; }
  }
  return without(run, drop);
}

/** A run without its indexes: {"0":174,"1":47,... Every other value counts up from 0, or from 1 when the first one is cut off. */
function withoutIndexes(text, run) {
  const size = run.val.length;
  const number = (i) => (run.base === 16 ? Number(text.slice(run.from[i], run.to[i])) : run.val[i]);
  const drop = new Uint8Array(size);
  for (let i = 0; i + 32 < size; i++) {
    if (run.val[i] > 1) continue;
    let end = i;
    while (end < size && number(end) === number(i) + (end - i) / 2) end += 2;
    if (end - i < 32) continue;
    for (; i < end; i += 2) drop[i] = 1;
    i--;
  }
  return drop.includes(1) ? without(run, drop) : run;
}

/** In a list with commas, two numbers without one belong together: a line break has cut them, or od -c has spread them. */
function joined(text, run) {
  const size = run.val.length;
  let commas = 0;
  for (let i = 1; i < size; i++) if (run.gap[i] & COMMA) commas++;
  if (run.base === 16 || commas === size - 1 || commas * 4 < size) return run;
  const out = { ...run, val: run.val.slice(), to: run.to.slice() };
  const drop = new Uint8Array(size);
  let digits = '';
  let last = 0;
  for (let i = 0; i < size; i++) {
    const part = text.slice(run.from[i], run.to[i]);
    const isCut = i > 0 && !(run.gap[i] & (COMMA | OPENS | CLOSES)) && (run.gap[i] & LINE || /^ *$/.test(text.slice(out.to[last], run.from[i])));
    if (isCut && (digits + part).length < 4 && Number(digits + part) < 256) {
      digits += part;
      out.val[last] = Number(digits);
      out.to[last] = run.to[i];
      drop[i] = 1;
    } else { digits = part; last = i; }
  }
  return without(out, drop);
}

/** For every value, where the word that it is part of ends. A word in hex can hold many. */
function wordEnds(run) {
  const ends = new Int32Array(run.val.length);
  for (let i = ends.length - 1; i >= 0; i--) ends[i] = run.from[i + 1] === run.to[i] ? ends[i + 1] : i + 1;
  return ends;
}

/** The bytes of every word in reverse order, as hexdump prints them without -C. Null when every word is one byte. */
function swapped(run) {
  const ends = wordEnds(run);
  const out = { ...run, val: run.val.slice(), from: run.from.slice(), to: run.to.slice() };
  for (let a = 0; a < ends.length; a = ends[a]) {
    const b = ends[a];
    if (b - a > 8 || ends[0] === 1) return null;
    for (let i = a; i < b; i++) { out.val[i] = run.val[a + b - 1 - i]; out.from[i] = run.from[a]; out.to[i] = run.to[b - 1]; }
  }
  return out;
}

/** Looks for keys in a run. `last` is the kind of the gap behind it, which goes up to `end`. */
function searchRun(text, run, last, end, ctx) {
  if (run.size < 16) return;
  const all = { base: run.base, begin: run.begin, isDump: run.isDump, last, end };
  for (const c of COLUMNS) all[c] = run[c].slice(0, run.size);
  const hasLines = run.begin === 0 || all.gap.some((g) => g & LINE);
  const numbers = (hasLines && lineNumbers(text, all.from[0], all.from[run.size - 1] + 1)) || [];
  const isListing = numbers.length > 1; // one number alone can be a value, as 44 in "44:f8:8f"
  const clean = withoutIndexes(text, isListing ? withoutNumbers(all, numbers) : all);
  const list = joined(text, clean);
  const readings = [list, clean !== list && clean, clean !== all && joined(text, all), numbers.length === 1 && joined(text, withoutNumbers(all, numbers)), run.base === 16 && swapped(clean)];
  const before = ctx.found.length;
  for (const r of readings) if (r && searchReading(text, r, ctx) < PROOF && ctx.found.length > before) return; // else another reading can find one more
  if (ctx.found.length > before) return;
  // Nothing to prove. A list can still be a seed, or the first part of a key, when a name in front of it says so.
  const ends = wordEnds(clean);
  for (let a = 0, b; a < ends.length; a = b) {
    b = ends[a];
    const isWord = b - a > 8; // The seed of createAccountWithSeed() is public, and in hex it is shorter than 32 bytes.
    while (!isWord && b < ends.length && !(clean.gap[b] & CLOSES)) b++;
    if (b - a < (isWord ? 32 : 16) || isText(clean.val.subarray(a, b))) continue;
    const seed = spanOf(text, clean, a, b);
    if (isNamed(text, seed.start)) ctx.found.push({ ...seed, named: true });
  }
}

/** Tries every place of a run at which a key is likely to begin. Returns how many of the values are in no key. */
function searchReading(text, run, ctx) {
  const { found, tries, depth } = ctx;
  const size = run.val.length;
  if (size < PROOF) return size;
  const before = found.length;
  const signed = run.gap.some((g) => g & MINUS) && !run.val.some((v, i) => i && v > 127 && !(run.gap[i] & MINUS));
  const bytes = Buffer.from(signed ? run.val.map((v, i) => (run.gap[i] & MINUS ? 256 - v : v)) : run.val);
  const words = wordEnds(run);
  const lists = new Int32Array(size + 1).fill(size); // where the list ends that a value stands in
  for (let i = size - 1; i > 0; i--) lists[i] = run.gap[i] & CLOSES ? i : lists[i + 1];
  let left = size; // values that belong to no key
  for (let s = 0, begin = 0, opened = 0; s + PROOF <= size; s++) {
    if (s > 0 && words[s - 1] === s) begin = s; // of the word that the value is part of
    const length = words[s] - begin;
    if (s > begin && length > 8 && length < 65) continue; // inside a hash or a signature
    const isFirst = s === 0 || (run.gap[s] & (OPENS | NOTE)) !== 0 || (s === begin && length >= PROOF);
    const isWhole = isFirst && (lists[s + 1] === s + 64 || words[s] === s + 64);
    if (run.gap[s] & OPENS) opened = s;
    if (!isFirst) {
      if (tries.inner <= 0 || s + 64 > size) continue;
      // In a long word or list only some places: behind a length or a type (1, 2, 4, 8 or 16 values after
      // the bracket), at the end of a list, and at the beginning of rows of 32.
      const isLong = (length > 64 ? length : lists[s + 1] - opened) > SHORT_RUN;
      const after = s - opened;
      if (isLong && (after > 16 || after & after - 1) && s % 32 && s + 64 !== lists[s + 1] && s + 64 !== size) continue;
    }
    const n = keyAt(bytes, s, tries, isWhole ? 'whole' : isFirst ? 'part' : 'inner');
    if (n) { found.push(spanOf(text, run, s, s + n)); s += n - 1; left -= n; }
  }
  const seed = bytes.indexOf(DER) + DER.length;
  if (seed >= DER.length && size > seed + 15) found.push({ ...spanOf(text, run, seed, Math.min(size, seed + 32)), named: true });
  // A file that was printed as bytes: they are the characters of [174,47,...
  const readText = (a, b) => { if (b - a > 71 && depth < 2) for (const k of findKeys(bytes.toString('latin1', a, b), tries, depth + 1)) { found.push(spanOf(text, run, a + k.start, a + k.end)); left -= k.end - k.start; } };
  for (let a = 0, b = 0; b <= size; b++) if (b === size || !isTextByte(bytes[b])) { readText(a, b); a = b + 1; }
  if (found.length === before) for (let a = 0; words[0] !== size && a < size; a = words[a]) if (isTextByte(bytes[a])) readText(a, words[a]); // one word, without the numbers around it
  // ...,47,5,12]: the beginning is cut off. When only the first number is missing or not complete, 255 tries find it.
  if (found.length === before && (size === 63 || size === 64) && run.base === 10 && run.last & CLOSES && !(run.gap[0] & OPENS)) {
    const rest = bytes.subarray(size - 63);
    for (let v = 0; v < 256; v++) {
      if (size === 64 && run.gap[1] & COMMA && !String(v).endsWith(String(bytes[0]))) continue;
      if (keyAt(Buffer.concat([Buffer.from([v]), rest]), 0, tries)) { found.push(spanOf(text, run, 0, size)); break; }
    }
  }
  return left;
}

/** Where the values `a` to `b` stand. Their brackets go with them when nothing else is in there. */
function spanOf(text, run, a, b) {
  const size = run.val.length;
  let start = run.from[a];
  let end = run.to[b - 1];
  if (run.isDump) return { start, end: lineEnd(text, end) };
  const front = text.slice(a ? run.to[a - 1] : run.begin, start);
  const opens = b === size || run.gap[b] & CLOSES ? /[[{](?=[^[\](){}]*$)/.exec(front) : null;
  if (opens) {
    start -= front.length - opens.index;
    const closes = /^[^[\](){}]*([\]}])/.exec(text.slice(end, b < size ? run.from[b] : run.end));
    if (closes && closes[1] === (opens[0] === '[' ? ']' : '}')) end += closes[0].length;
  }
  return { start, end };
}

// ---- keys as one word: base58, base64, and hex that line breaks have cut ----

const toSet = (chars) => { const set = new Uint8Array(65536); for (const c of chars) set[c.charCodeAt(0)] = 1; return set; };
const ALNUM = toSet('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz');
const BASE64 = toSet('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz+/-_');

function runEnd(text, at, set) {
  while (set[text.charCodeAt(at)]) at++;
  return at;
}

/** Skips what is glued to the front of a word: the n of \n, u0022 of \u0022, 3D of %3D, 32m of a colour code. */
function wordStart(text, at) {
  const c = text[at - 1];
  const colour = (c === '[' || c === ';') && /^\d{1,3}m/.exec(text.slice(at, at + 4));
  if (colour && /(?:\x1b|u001b|x1b|\^\[|e|033)\[[\d;]*$/i.test(text.slice(Math.max(0, at - 30), at))) return at + colour[0].length;
  if (c === '%' && /^[0-9a-f]{2}/i.test(text.slice(at, at + 2))) at += 2;
  if (c === '\\') at += /^u[0-9a-f]{4}/i.test(text.slice(at, at + 5)) ? 5 : 'nrtbf'.includes(text[at]) ? 1 : 0;
  return at;
}

const BASE58 = new Uint8Array(128).fill(58);
[...'123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'].forEach((c, i) => { BASE58[c.charCodeAt(0)] = i; });
const ONLY_BASE58 = /^[1-9A-HJ-NP-Za-km-z]*$/;

/** The bytes of a base58 word, or null. Four characters at a time, because a list of signatures has many of them. */
function fromBase58(text) {
  const parts = []; // 24 bits each, the lowest first
  for (let i = 0; i < text.length;) {
    let carry = 0;
    let scale = 1;
    for (const end = Math.min(i + 4, text.length); i < end; i++) {
      const digit = BASE58[text.charCodeAt(i)];
      if (!(digit < 58)) return null;
      carry = carry * 58 + digit;
      scale *= 58;
    }
    for (let k = 0; k < parts.length || carry; k++) {
      carry += (parts[k] || 0) * scale;
      parts[k] = carry & 0xffffff;
      carry = (carry - parts[k]) / 0x1000000;
    }
  }
  const bytes = [];
  for (const x of parts) bytes.push(x & 255, x >> 8 & 255, x >> 16);
  while (bytes.length && !bytes[bytes.length - 1]) bytes.pop();
  for (let i = 0; text[i] === '1'; i++) bytes.push(0);
  return Buffer.from(bytes.reverse());
}

/** 32 bytes in base58: an address, or a seed. */
const isAddress = (v) => v.length > 31 && v.length < 45 && (fromBase58(v) || '').length === 32;

/** The key in one word of base58, as {start, end}, or null. */
function inBase58(text, start, end, tries) {
  const size = end - start;
  if (size < 32 || size > 100) return null;
  const v = text.slice(start, end);
  if (size < 45) return isNamed(text, start) && isAddress(v) ? { start, end, named: true } : null; // a seed
  if (size < 50 || notKeys.has(v) || !ONLY_BASE58.test(v)) return null;
  const all = size > 79 && size < 89 ? fromBase58(v) : '';
  if (all.length === 64 && keyAt(all, 0, tries, 'whole')) return { start, end };
  // A few letters can be glued to it: 87 or 88 characters of the word are the key.
  for (let at = 0; all.length !== 64 && at + 87 <= size && tries.part > 0; at++) {
    for (const n of [88, 87]) {
      const bytes = at + n <= size && fromBase58(v.slice(at, at + n));
      if (bytes && bytes.length === 64 && keyAt(bytes, 0, tries)) return { start: start + at, end: start + at + n };
    }
  }
  // The end can be cut off. 52 characters still hold the seed: they fix the first bytes once the length of the whole is guessed.
  for (const n of [88, 87, 86]) {
    if (size >= n || tries.part <= 0) continue;
    const low = fromBase58(v.padEnd(n, '1'));
    const high = fromBase58(v.padEnd(n, 'z'));
    let same = 0;
    while (same < 64 && low[same] === high[same]) same++;
    if (low.length === 64 && high.length === 64 && keyAt(low.subarray(0, same), 0, tries)) return { start, end };
  }
  if (tries.part > 0) notAKey(detach(v)); // else not everything has been tried
  return null;
}

// Lines shorter than this are not put together again.
const LINE_SIZE = 20;
const WRAP = `["'\`]?${NEXT_LINE}["'\`]?`;
const NEXT_PIECE = new RegExp(WRAP, 'y');
const PIECE_BEFORE = new RegExp(`(?<=(?<![A-Za-z0-9])([A-Za-z0-9]{1,${LINE_SIZE - 1}})${WRAP})`, 'dy');
// In a list of addresses or hashes any two lines together have the length of a key. After this many
// of them in one text it is taken for what it is: a list.
const MAX_JOINS = 2000;

/** The word from `a` to `b`, and the lines below that may belong to it. A line shorter than `size` is the last one. */
function piecesOf(text, a, b, size, set) {
  const pieces = [[a, b]];
  while (b - a >= size) {
    NEXT_PIECE.lastIndex = b;
    if (!NEXT_PIECE.test(text)) break;
    a = NEXT_PIECE.lastIndex;
    b = runEnd(text, a, set);
    if (a === b) break;
    pieces.push([a, b]);
  }
  return pieces;
}

const textOf = (text, pieces) => pieces.map(([a, b]) => text.slice(a, b)).join('');

/** A run of 20 letters and digits has one at some 20th place, so most of the text is never looked at. */
function findWords(text, { found, tries }) {
  const startOf = (at) => { const start = wordStart(text, at); return /^0x/i.test(text.slice(start, start + 2)) ? start + 2 : start; }; // base64 can begin with 0x
  let joins = 0;
  let from = 0;
  for (let p = LINE_SIZE - 1; p < text.length;) {
    if (!ALNUM[text.charCodeAt(p)]) { p += LINE_SIZE; continue; }
    let a = p;
    while (a > from && ALNUM[text.charCodeAt(a - 1)]) a--;
    let b = runEnd(text, p, ALNUM);
    if (b - a >= LINE_SIZE) {
      const pieces = piecesOf(text, startOf(a), b, LINE_SIZE, ALNUM);
      b = pieces[pieces.length - 1][1];
      // A short piece can also come first, at the end of the line before.
      if (pieces.reduce((sum, [x, y]) => sum + y - x, 0) > 80 - LINE_SIZE) {
        PIECE_BEFORE.lastIndex = pieces[0][0];
        const head = PIECE_BEFORE.exec(text);
        if (head) pieces.unshift([startOf(head.indices[1][0]), head.indices[1][1]]);
      }
      // Every row of neighbouring pieces that has the length of a key, and every piece by itself.
      for (let i = 0; i < pieces.length; i++) {
        const [start, end] = pieces[i];
        let last = i;
        for (let j = i + 1, size = end - start; j < pieces.length && size < 128 && last === i && joins < MAX_JOINS; j++) {
          size += pieces[j][1] - pieces[j][0];
          if (size !== 128 && (size < 80 || size > 88)) continue;
          joins++;
          const all = textOf(text, pieces.slice(i, j + 1));
          const bytes = size !== 128 ? fromBase58(all) : /[^0-9a-f]/i.test(all) ? null : Buffer.from(all, 'hex');
          if (bytes && bytes.length === 64 && keyAt(bytes, 0, tries)) last = j;
        }
        const key = last > i ? { start, end: pieces[last][1] } : inBase58(text, start, end, tries);
        if (key) found.push(key);
        i = last;
      }
    }
    from = b;
    p = b + LINE_SIZE;
  }
}

/** Keys in base64: the 64 bytes, or a file that holds one, such as id.json in a Kubernetes secret. */
function findBase64(text, ctx) {
  const STEP = 16; // as above, for lines of 16 characters and more: base64 -w 32 and fold make them
  let from = 0;
  for (let p = STEP - 1; p < text.length;) {
    if (!BASE64[text.charCodeAt(p)]) { p += STEP; continue; }
    let a = p;
    while (a > from && BASE64[text.charCodeAt(a - 1)]) a--;
    const b = runEnd(text, p, BASE64);
    if (b - a < STEP) { from = b; p = b + STEP; continue; }
    const pieces = piecesOf(text, wordStart(text, a), b, STEP, BASE64);
    from = pieces[pieces.length - 1][1];
    p = from + STEP;
    for (let k = 0; k < pieces.length;) k = inLines(text, pieces, k, ctx);
  }
}

// Lines are joined again after every key that was found. A text with many keys stops doing so at some point.
const MAX_JOINED = 20;

/**
 * Looks for a key in the lines from `first` on that have the same length, as a tool wraps them. The
 * last one can be shorter. Returns the next line to look at.
 *
 * "+", "-" and "/" are characters of base64, and marks in front of a line: "+" in a diff, "//" in
 * code, "src/id.b64-12-" from grep. So the value is read with such a mark and without it.
 */
function inLines(text, pieces, first, ctx) {
  const size = ([x, y]) => y - x;
  const lineStart = (at) => { while (BASE64[text.charCodeAt(at - 1)]) at--; return wordStart(text, at); }; // piecesOf() can have skipped a part of the value
  const start = lineStart(pieces[first][0]);
  const end = pieces[first][1];
  const line = text.slice(start, end);
  const fronts = new Set(); // how much of the line can stand in front of the value: nothing, a number, up to three marks
  for (const at of [0, ...Array.from(line.slice(0, 200).matchAll(/(?<=^|-)\d{1,7}-/g), (m) => m.index + m[0].length)]) {
    for (let n = at; fronts.size < 12 && (n === at || (n < at + 4 && '+/-'.includes(line[n - 1]))); n++) fronts.add(n);
  }
  let next = first + 1;
  for (const front of fronts) {
    const lines = [[start + front, end]];
    const width = size(lines[0]);
    // base64 -w 32 and fold make short lines too. A list of signatures is never one value.
    const isWrapped = width > 15 && !isSignature(line) && ctx.joined < MAX_JOINED * text.length;
    while (isWrapped && size(lines[lines.length - 1]) === width && first + lines.length < pieces.length) {
      let [x, y] = pieces[first + lines.length];
      const from = lineStart(x);
      if (front && x === from && text.startsWith(line.slice(0, front), x)) x += front;
      if (!front && y - from <= width) x = from;
      if (y - x > width) break;
      lines.push([x, y]);
    }
    if (front === 0) next = first + lines.length - (lines.length > 1 && size(lines[lines.length - 1]) < width ? 1 : 0); // a shorter line can also be the first of the next block
    if (lines.length > 1) ctx.joined += lines.length * width;
    // All of them, the first alone, or the others.
    for (const part of lines.length > 1 ? [lines, lines.slice(0, 1), lines.slice(1)] : [lines]) {
      const key = inBase64(text, part[0][0], textOf(text, part), ctx);
      if (!key) continue;
      const lineOf = (n) => { let k = 0; while (n >= size(part[k]) && k < part.length - 1) n -= size(part[k++]); return lines.indexOf(part[k]); };
      const from = lineOf(Math.floor(key.from * 4 / 3));
      const to = lineOf(Math.ceil(key.to * 4 / 3) - 1);
      ctx.found.push(inBase64Found(text, lines[from][0], lines[to][1]));
      for (let k = 0; k < from;) k = inLines(text, pieces.slice(first, first + from), k, ctx); // the lines in front of it are something else
      return first + to + 1;
    }
  }
  // Or a part of a line, in the path of an address, or one of many lines.
  const parts = line.length < 4000 && line.includes('/') ? Array.from(line.matchAll(/[\w-]{43,}/g), (m) => [start + m.index, start + m.index + m[0].length]) : [];
  if (size(pieces[first]) === 86 && next - first > 1) parts.push(...pieces.slice(first, next));
  for (const [x, y] of parts) if (inBase64(text, x, text.slice(x, y), ctx)) ctx.found.push(inBase64Found(text, x, y));
  return next;
}

/** With its "=" at the end. 43 characters are a seed that only a name proves. */
const inBase64Found = (text, start, end) => ({ start, end: end + /^={0,2}/.exec(text.slice(end, end + 2))[0].length, named: end - start < 45 });

const isSignature = (v) => (v.length === 87 || v.length === 88) && ONLY_BASE58.test(v); // in base58, so it is no base64
const MIXED = /^(?!sha\d{3}-)(?=.*\d)(?=.*[a-z])(?=.*[A-Z])/; // not a path, not a hash in hex or of a lock file

/** Which bytes of a word in base64 are a key, as {from, to}, or null. */
function inBase64(text, start, v, { tries, depth }) {
  const bytes = v.length > 42 ? Buffer.from(v, 'base64') : '';
  const size = bytes.length;
  if (size === 32) return MIXED.test(v) && isNamed(text, start) ? { from: 0, to: 32 } : null; // a seed
  if (size < PROOF) return null;
  if (size < 200 && bytes.includes(DER)) return { from: 0, to: size };
  if (isText(bytes.subarray(0, 64))) {
    const keys = depth < 2 ? findKeys(bytes.toString('latin1'), tries, depth + 1) : [];
    return keys.reduce((all, k) => ({ from: Math.min(k.start, all ? all.from : size), to: Math.max(k.end, all ? all.to : 0) }), null);
  }
  if (!MIXED.test(v) || isSignature(v)) return null;
  const at = (from, kind) => { const n = keyAt(bytes, from, tries, kind); return n ? { from, to: from + n } : null; };
  if (size === 64) return at(0, 'whole');
  // In a longer value it stands behind the length or the type of a field, or anywhere.
  for (const from of [0, 1, 2, 4, 8, Math.max(0, size - 64)]) { const key = tries.part > 0 && at(from); if (key) return key; }
  for (let from = 0; size <= SHORT_RUN && tries.inner > 0 && from + 64 <= size; from++) { const key = at(from, 'inner'); if (key) return key; }
  return null;
}

// Python, Ruby and redis-cli print bytes as characters where they can, and escaped where they must: b'\xae/\x05A'
const ESCAPED_BYTE = /\\(?:x[0-9a-f]{2}|u00[0-9a-f]{2}|[0-3][0-7]{2})/gi;
const ONE_ESCAPE = /(?:x|u00)([0-9a-f]{2})|([0-3][0-7]{2})|([^])/iy;
const SHORT = { n: 10, r: 13, t: 9, b: 8, f: 12, v: 11, a: 7, e: 27, 0: 0, '"': 34, "'": 39, '/': 47 };

function findEscaped(text, { found, tries }) {
  ESCAPED_BYTE.lastIndex = 0;
  for (let m; (m = ESCAPED_BYTE.exec(text));) {
    let n = 1;
    while (text[m.index - n] === '\\') n++;
    const unit = n & -n; // one backslash, or two or four inside JSON. More belong to the bytes in front
    const first = m.index + 1 - unit;
    // Characters that need no escape can come first. Then they stand behind a quote, and go up to the next one.
    const starts = [];
    for (let k = first - 1; k >= 0 && k > first - 150 && starts.length < 6 && text[k] >= ' '; k--) if (text[k] === '"' || text[k] === "'") starts.push([k + 1, text[k]]);
    if (!starts.length || starts[0][0] < first) starts.unshift([first, starts.length ? starts[0][1] : '']);
    for (const [start, quote] of starts) {
      const { bytes, ends, odd, isClosed } = readEscaped(text, start, unit, quote);
      if (start === first) ESCAPED_BYTE.lastIndex = Math.max(m.index + m[0].length, ends[ends.length - 1] || 0);
      const key = odd > 7 && keyAt(Buffer.from(bytes), 0, tries);
      if (key) { found.push({ start, end: ends[key - 1] }); break; }
      // A seed between quotes, with a name in front: seed = b'...'
      if (isClosed && text[start - 1] === quote && bytes.length > 15 && odd > 3 && isNamed(text, start - (text[start - 2] === 'b' ? 2 : 1))) { found.push({ start, end: ends[ends.length - 1], named: true }); break; }
    }
  }
}

/** Up to 64 bytes from `at` on, but not beyond the `quote`, and where each of them ends. `unit` is how many backslashes one stands for. */
function readEscaped(text, at, unit, quote) {
  const bytes = [];
  const ends = [];
  let odd = 0; // escapes, and characters that are no plain text
  let isClosed = false;
  while (bytes.length < 64) {
    let n = 0;
    while (text[at + n] === '\\') n++;
    isClosed = n < unit && text[at + n] === quote;
    if (isClosed) break;
    let value = text.charCodeAt(at + n);
    if (n === 0) at++;
    else if (n >= 2 * unit) { value = 92; at += 2 * unit; } else if (n < unit || (n === 2 * unit - 1 && value === 34)) at += n + 1; // the quote has the escape of the JSON around it
    else {
      ONE_ESCAPE.lastIndex = at + unit;
      const m = ONE_ESCAPE.exec(text);
      if (!m) break;
      value = m[1] ? parseInt(m[1], 16) : m[2] ? parseInt(m[2], 8) : SHORT[m[3]];
      at = ONE_ESCAPE.lastIndex;
      odd++;
    }
    if (!(value < 256) || (n === 0 && value < 32)) break;
    if (n === 0 && value > 126) odd++;
    bytes.push(value);
    ends.push(at);
  }
  return { bytes, ends, odd, isClosed };
}

// ---- seed phrases ----
//
// The seed phrase of a wallet is 12 to 24 words of the BIP39 list, and the last word holds a checksum
// of the others. A row of such words is masked when its checksum fits, whatever stands in front of it
// and however it is laid out: in a line, one per line, numbered, quoted in JSON or in code. One row of
// twelve in sixteen fits by accident, one of 24 in 256. So the words of a row must also stand apart in
// the same way, and the list itself, which is in order, is no phrase.

const BIP39 = (
  'abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid'
  + ' acoustic acquire across act action actor actress actual adapt add addict address adjust admit adult advance'
  + ' advice aerobic affair afford afraid again age agent agree ahead aim air airport aisle alarm album alcohol alert'
  + ' alien all alley allow almost alone alpha already also alter always amateur amazing among amount amused analyst'
  + ' anchor ancient anger angle angry animal ankle announce annual another answer antenna antique anxiety any apart'
  + ' apology appear apple approve april arch arctic area arena argue arm armed armor army around arrange arrest'
  + ' arrive arrow art artefact artist artwork ask aspect assault asset assist assume asthma athlete atom attack'
  + ' attend attitude attract auction audit august aunt author auto autumn average avocado avoid awake aware away'
  + ' awesome awful awkward axis baby bachelor bacon badge bag balance balcony ball bamboo banana banner bar barely'
  + ' bargain barrel base basic basket battle beach bean beauty because become beef before begin behave behind believe'
  + ' below belt bench benefit best betray better between beyond bicycle bid bike bind biology bird birth bitter black'
  + ' blade blame blanket blast bleak bless blind blood blossom blouse blue blur blush board boat body boil bomb bone'
  + ' bonus book boost border boring borrow boss bottom bounce box boy bracket brain brand brass brave bread breeze'
  + ' brick bridge brief bright bring brisk broccoli broken bronze broom brother brown brush bubble buddy budget'
  + ' buffalo build bulb bulk bullet bundle bunker burden burger burst bus business busy butter buyer buzz cabbage'
  + ' cabin cable cactus cage cake call calm camera camp can canal cancel candy cannon canoe canvas canyon capable'
  + ' capital captain car carbon card cargo carpet carry cart case cash casino castle casual cat catalog catch'
  + ' category cattle caught cause caution cave ceiling celery cement census century cereal certain chair chalk'
  + ' champion change chaos chapter charge chase chat cheap check cheese chef cherry chest chicken chief child chimney'
  + ' choice choose chronic chuckle chunk churn cigar cinnamon circle citizen city civil claim clap clarify claw clay'
  + ' clean clerk clever click client cliff climb clinic clip clock clog close cloth cloud clown club clump cluster'
  + ' clutch coach coast coconut code coffee coil coin collect color column combine come comfort comic common company'
  + ' concert conduct confirm congress connect consider control convince cook cool copper copy coral core corn correct'
  + ' cost cotton couch country couple course cousin cover coyote crack cradle craft cram crane crash crater crawl'
  + ' crazy cream credit creek crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise crumble'
  + ' crunch crush cry crystal cube culture cup cupboard curious current curtain curve cushion custom cute cycle dad'
  + ' damage damp dance danger daring dash daughter dawn day deal debate debris decade december decide decline'
  + ' decorate decrease deer defense define defy degree delay deliver demand demise denial dentist deny depart depend'
  + ' deposit depth deputy derive describe desert design desk despair destroy detail detect develop device devote'
  + ' diagram dial diamond diary dice diesel diet differ digital dignity dilemma dinner dinosaur direct dirt disagree'
  + ' discover disease dish dismiss disorder display distance divert divide divorce dizzy doctor document dog doll'
  + ' dolphin domain donate donkey donor door dose double dove draft dragon drama drastic draw dream dress drift drill'
  + ' drink drip drive drop drum dry duck dumb dune during dust dutch duty dwarf dynamic eager eagle early earn earth'
  + ' easily east easy echo ecology economy edge edit educate effort egg eight either elbow elder electric elegant'
  + ' element elephant elevator elite else embark embody embrace emerge emotion employ empower empty enable enact end'
  + ' endless endorse enemy energy enforce engage engine enhance enjoy enlist enough enrich enroll ensure enter entire'
  + ' entry envelope episode equal equip era erase erode erosion error erupt escape essay essence estate eternal'
  + ' ethics evidence evil evoke evolve exact example excess exchange excite exclude excuse execute exercise exhaust'
  + ' exhibit exile exist exit exotic expand expect expire explain expose express extend extra eye eyebrow fabric face'
  + ' faculty fade faint faith fall false fame family famous fan fancy fantasy farm fashion fat fatal father fatigue'
  + ' fault favorite feature february federal fee feed feel female fence festival fetch fever few fiber fiction field'
  + ' figure file film filter final find fine finger finish fire firm first fiscal fish fit fitness fix flag flame'
  + ' flash flat flavor flee flight flip float flock floor flower fluid flush fly foam focus fog foil fold follow food'
  + ' foot force forest forget fork fortune forum forward fossil foster found fox fragile frame frequent fresh friend'
  + ' fringe frog front frost frown frozen fruit fuel fun funny furnace fury future gadget gain galaxy gallery game'
  + ' gap garage garbage garden garlic garment gas gasp gate gather gauge gaze general genius genre gentle genuine'
  + ' gesture ghost giant gift giggle ginger giraffe girl give glad glance glare glass glide glimpse globe gloom glory'
  + ' glove glow glue goat goddess gold good goose gorilla gospel gossip govern gown grab grace grain grant grape'
  + ' grass gravity great green grid grief grit grocery group grow grunt guard guess guide guilt guitar gun gym habit'
  + ' hair half hammer hamster hand happy harbor hard harsh harvest hat have hawk hazard head health heart heavy'
  + ' hedgehog height hello helmet help hen hero hidden high hill hint hip hire history hobby hockey hold hole holiday'
  + ' hollow home honey hood hope horn horror horse hospital host hotel hour hover hub huge human humble humor hundred'
  + ' hungry hunt hurdle hurry hurt husband hybrid ice icon idea identify idle ignore ill illegal illness image'
  + ' imitate immense immune impact impose improve impulse inch include income increase index indicate indoor industry'
  + ' infant inflict inform inhale inherit initial inject injury inmate inner innocent input inquiry insane insect'
  + ' inside inspire install intact interest into invest invite involve iron island isolate issue item ivory jacket'
  + ' jaguar jar jazz jealous jeans jelly jewel job join joke journey joy judge juice jump jungle junior junk just'
  + ' kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite kitten kiwi knee knife knock'
  + ' know lab label labor ladder lady lake lamp language laptop large later latin laugh laundry lava law lawn lawsuit'
  + ' layer lazy leader leaf learn leave lecture left leg legal legend leisure lemon lend length lens leopard lesson'
  + ' letter level liar liberty library license life lift light like limb limit link lion liquid list little live'
  + ' lizard load loan lobster local lock logic lonely long loop lottery loud lounge love loyal lucky luggage lumber'
  + ' lunar lunch luxury lyrics machine mad magic magnet maid mail main major make mammal man manage mandate mango'
  + ' mansion manual maple marble march margin marine market marriage mask mass master match material math matrix'
  + ' matter maximum maze meadow mean measure meat mechanic medal media melody melt member memory mention menu mercy'
  + ' merge merit merry mesh message metal method middle midnight milk million mimic mind minimum minor minute miracle'
  + ' mirror misery miss mistake mix mixed mixture mobile model modify mom moment monitor monkey monster month moon'
  + ' moral more morning mosquito mother motion motor mountain mouse move movie much muffin mule multiply muscle'
  + ' museum mushroom music must mutual myself mystery myth naive name napkin narrow nasty nation nature near neck'
  + ' need negative neglect neither nephew nerve nest net network neutral never news next nice night noble noise'
  + ' nominee noodle normal north nose notable note nothing notice novel now nuclear number nurse nut oak obey object'
  + ' oblige obscure observe obtain obvious occur ocean october odor off offer office often oil okay old olive olympic'
  + ' omit once one onion online only open opera opinion oppose option orange orbit orchard order ordinary organ'
  + ' orient original orphan ostrich other outdoor outer output outside oval oven over own owner oxygen oyster ozone'
  + ' pact paddle page pair palace palm panda panel panic panther paper parade parent park parrot party pass patch'
  + ' path patient patrol pattern pause pave payment peace peanut pear peasant pelican pen penalty pencil people'
  + ' pepper perfect permit person pet phone photo phrase physical piano picnic picture piece pig pigeon pill pilot'
  + ' pink pioneer pipe pistol pitch pizza place planet plastic plate play please pledge pluck plug plunge poem poet'
  + ' point polar pole police pond pony pool popular portion position possible post potato pottery poverty powder'
  + ' power practice praise predict prefer prepare present pretty prevent price pride primary print priority prison'
  + ' private prize problem process produce profit program project promote proof property prosper protect proud'
  + ' provide public pudding pull pulp pulse pumpkin punch pupil puppy purchase purity purpose purse push put puzzle'
  + ' pyramid quality quantum quarter question quick quit quiz quote rabbit raccoon race rack radar radio rail rain'
  + ' raise rally ramp ranch random range rapid rare rate rather raven raw razor ready real reason rebel rebuild'
  + ' recall receive recipe record recycle reduce reflect reform refuse region regret regular reject relax release'
  + ' relief rely remain remember remind remove render renew rent reopen repair repeat replace report require rescue'
  + ' resemble resist resource response result retire retreat return reunion reveal review reward rhythm rib ribbon'
  + ' rice rich ride ridge rifle right rigid ring riot ripple risk ritual rival river road roast robot robust rocket'
  + ' romance roof rookie room rose rotate rough round route royal rubber rude rug rule run runway rural sad saddle'
  + ' sadness safe sail salad salmon salon salt salute same sample sand satisfy satoshi sauce sausage save say scale'
  + ' scan scare scatter scene scheme school science scissors scorpion scout scrap screen script scrub sea search'
  + ' season seat second secret section security seed seek segment select sell seminar senior sense sentence series'
  + ' service session settle setup seven shadow shaft shallow share shed shell sheriff shield shift shine ship shiver'
  + ' shock shoe shoot shop short shoulder shove shrimp shrug shuffle shy sibling sick side siege sight sign silent'
  + ' silk silly silver similar simple since sing siren sister situate six size skate sketch ski skill skin skirt'
  + ' skull slab slam sleep slender slice slide slight slim slogan slot slow slush small smart smile smoke smooth'
  + ' snack snake snap sniff snow soap soccer social sock soda soft solar soldier solid solution solve someone song'
  + ' soon sorry sort soul sound soup source south space spare spatial spawn speak special speed spell spend sphere'
  + ' spice spider spike spin spirit split spoil sponsor spoon sport spot spray spread spring spy square squeeze'
  + ' squirrel stable stadium staff stage stairs stamp stand start state stay steak steel stem step stereo stick still'
  + ' sting stock stomach stone stool story stove strategy street strike strong struggle student stuff stumble style'
  + ' subject submit subway success such sudden suffer sugar suggest suit summer sun sunny sunset super supply supreme'
  + ' sure surface surge surprise surround survey suspect sustain swallow swamp swap swarm swear sweet swift swim'
  + ' swing switch sword symbol symptom syrup system table tackle tag tail talent talk tank tape target task taste'
  + ' tattoo taxi teach team tell ten tenant tennis tent term test text thank that theme then theory there they thing'
  + ' this thought three thrive throw thumb thunder ticket tide tiger tilt timber time tiny tip tired tissue title'
  + ' toast tobacco today toddler toe together toilet token tomato tomorrow tone tongue tonight tool tooth top topic'
  + ' topple torch tornado tortoise toss total tourist toward tower town toy track trade traffic tragic train transfer'
  + ' trap trash travel tray treat tree trend trial tribe trick trigger trim trip trophy trouble truck true truly'
  + ' trumpet trust truth try tube tuition tumble tuna tunnel turkey turn turtle twelve twenty twice twin twist two'
  + ' type typical ugly umbrella unable unaware uncle uncover under undo unfair unfold unhappy uniform unique unit'
  + ' universe unknown unlock until unusual unveil update upgrade uphold upon upper upset urban urge usage use used'
  + ' useful useless usual utility vacant vacuum vague valid valley valve van vanish vapor various vast vault vehicle'
  + ' velvet vendor venture venue verb verify version very vessel veteran viable vibrant vicious victory video view'
  + ' village vintage violin virtual virus visa visit visual vital vivid vocal voice void volcano volume vote voyage'
  + ' wage wagon wait walk wall walnut want warfare warm warrior wash wasp waste water wave way wealth weapon wear'
  + ' weasel weather web wedding weekend weird welcome west wet whale what wheat wheel when where whip whisper wide'
  + ' width wife wild will win window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder'
  + ' wood wool word work world worry worth wrap wreck wrestle wrist write wrong yard year yellow you young youth'
  + ' zebra zero zone zoo'
).split(' ');
// A word of up to eight letters as a number, five bits a letter, so that no text has to be cut out to look it up.
const codeOf = (w) => [...w].reduce((code, c) => code * 32 + (c.charCodeAt(0) | 32) - 96, 0);
const WORD_OF = new Map(BIP39.map((w, i) => [codeOf(w), i]));
const MAX_GAP = 16; // between two words: "\n12. ", '", "', "\n    12→"
const isLetter = (c) => ((c | 32) - 97) >>> 0 < 26;

/** True when the words `from` to `to` of a row end in their checksum. */
function isPhrase(row, from, to) {
  const size = to - from + 1;
  const check = size / 3; // bits of the checksum
  let bits = 0n;
  for (let k = from; k <= to; k++) bits = (bits << 11n) | BigInt(row[k][0]);
  const entropy = Buffer.from((bits >> BigInt(check)).toString(16).padStart((size * 11 - check) / 4, '0'), 'hex');
  return crypto.createHash('sha256').update(entropy).digest()[0] >> (8 - check) === Number(bits & ((1n << BigInt(check)) - 1n));
}

/** What stands between two words, with numbers as one: "\n12. " is "\n9. ". */
const gapOf = (text, a, b) => (b - a === 1 ? text[a] : text.slice(a, b).replace(/\d+/g, '0'));
const IN_LINE = (gap) => gap.replace(/[ \t]+/g, ' '); // a line break stays one: a file of wallets has a phrase in each line
const IN_COLUMNS = (gap) => gap.replace(/\n[+-]/g, '\n').replace(/\s+/g, ' '); // or not, when a phrase is printed in columns, also in a diff

/** Seed phrases in rows of 12 words and more from the list. */
function findPhrases(text, { found, tries }) {
  let row = []; // [place in the list, start, end] of each word
  let left = tries.phrase;
  const test = () => {
    const size = row.length;
    const gaps = row.map((w, k) => (k ? gapOf(text, row[k - 1][2], w[1]) : ''));
    const rises = new Int32Array(size); // up to which word the places from here on go up, as in the list itself
    for (let k = size - 1; k >= 0; k--) rises[k] = k + 1 < size && row[k + 1][0] > row[k][0] ? rises[k + 1] : k;
    let checks = 0;
    /** Finds the phrases with the same gaps between all their words. False when the tries are used up. */
    const scan = (shape) => {
      const alike = new Int32Array(size); // up to which word the gaps from here on are the same
      for (let k = size - 1, next = ''; k > 0; k--) { const gap = shape(gaps[k]); alike[k] = k + 1 < size && gap === next ? alike[k + 1] : k; next = gap; }
      /** The last word of the longest phrase that begins at word `s`, or -1. */
      const longest = (s) => {
        let last = -1;
        for (let end = s + 11; end < s + 24 && end < size && end <= alike[s + 1]; end += 3) if (rises[s] < end && ++checks && isPhrase(row, s, end)) last = end;
        return last;
      };
      // Every word is a place where a phrase can begin. One row in 16 fits by accident, so a row that fits can begin
      // with the words of a label, or of another phrase, and the real one a little later: all that fit are joined.
      let phrase = null;
      let upTo = -1; // the last word of that phrase
      for (let s = 0; s + 12 <= size; s++) {
        const before = checks;
        const last = longest(s);
        if (last < 0) {
          if (s > upTo && (left -= checks - before) <= 0) return false; // only what does not fit counts: a text full of phrases is read to its end
        } else if (s <= upTo) {
          if (last > upTo) { upTo = last; phrase.end = row[last][2]; }
        } else {
          upTo = last;
          found.push(phrase = { start: row[s][1], end: row[last][2], name: 'seed-phrase' });
        }
      }
      return true;
    };
    // In columns, or wrapped: lines of 2 to 11 words. A phrase in each line, or a word in each, is found in the lines.
    const before = found.length;
    let inLine = 1;
    let isPart = false;
    for (let k = 1; k <= size; k++) {
      if (k < size && !gaps[k].includes('\n')) { inLine++; continue; }
      if (inLine > 1 && inLine < 12) isPart = true;
      inLine = 1;
    }
    if (scan(IN_LINE) && (isPart || found.length === before) && gaps.some((gap) => gap.includes('\n'))) scan(IN_COLUMNS);
  };
  for (let i = 0; i < text.length;) {
    let c = text.charCodeAt(i);
    if (!isLetter(c)) { i++; continue; }
    const start = i;
    let code = 0;
    do { code = code * 32 + (c | 32) - 96; c = text.charCodeAt(++i); } while (isLetter(c));
    const place = i - start > 2 && i - start < 9 ? WORD_OF.get(code) : undefined;
    if (place === undefined || (row.length && start - row[row.length - 1][2] > MAX_GAP)) {
      if (row.length >= 12) test();
      row = [];
    }
    if (place !== undefined) row.push([place, start, i]);
  }
  if (row.length >= 12) test();
}

// ---- all of them ----

const OCTAL = /(?<![\w.])[0-3][0-7]{2}(?![\w.])/g;
const OCTAL_ROW = /(?:(?<![\w.])[0-3][0-7]{2}[ \t]+){15}[0-3][0-7]{2}(?![\w.])/;

/**
 * Every Solana secret key and seed phrase in a text, as {start, end, name}. `named`: not proved, only a name says so.
 * `depth`: a key can stand in a text that is itself written in base64 or in hex.
 */
function findKeys(text, tries = newTries(), depth = 0) {
  if (text.length < 40) return [];
  // Words are read once: in the view, where colours are gone and escapes are what they stand for, if there is one.
  const search = (t, words = true) => { const ctx = { found: [], tries, depth, joined: 0 }; for (const find of [findBytes, findWords, findBase64, findEscaped, words && findPhrases]) if (find) find(t, ctx); return ctx.found; };
  const view = viewOf(text, CODES_AND_ESCAPES);
  const found = search(text, !view);
  const back = (v, k) => (v ? { ...k, start: inText(v, k.start), end: inText(v, k.end, true) } : k);
  if (view) for (const k of search(view.text)) found.push(back(view, k));
  const seen = view ? view.text : text;
  for (const rows of withoutHeads(seen)) for (const k of search(rows.text)) found.push(back(view, back(rows, k)));
  // od -b prints bytes in octal: 256 057 005. Written in decimal with as many characters, they stand where they stood.
  if (OCTAL_ROW.test(seen)) for (const k of search(seen.replace(OCTAL, (o) => String(parseInt(o, 8)).padStart(3, '0')), false)) found.push(back(view, k));
  return found;
}

/** The key in a real array with byte values, or in an object with the names 0 to 63, or a seed phrase as a list of words. `name` is what it stands under. */
function keyInArray(v, name, tries) {
  if (!v || typeof v !== 'object' || !(0 in v)) return undefined;
  const isByte = (n) => (typeof n === 'number' ? Number.isInteger(n) && n > -129 && n < 256 : typeof n === 'string' && n.length < 9); // the words of a phrase have up to eight letters
  return Object.values(v).filter(isByte).length < 12 ? undefined : findKeys(`${name || ''}: ${JSON.stringify(v)}`, tries)[0];
}

// ---- is it a value, or does it only stand where one could? ----

// Values that look like secrets but are obviously placeholders in docs and examples.
const NOT_SECRET = /^(?:true|false|null|undefined|none|change[-_]?me|password|secret|token|(?:[a-z]{2,6}[-_])?your[-_].*|<.*>|<[a-z_-]+|\$\{.*\}|\$\(.*\)|process\.env\..*|os\.environ.*|x{6,}|\*{4,}|[[\w:,-]{0,12}\.{3,}\]?|example.*|dummy.*|test|placeholder.*|\d{1,10}|0[bx][\da-f]{1,10})$/i;
// What the shell fills in: ${NAME}, ${NAME:-word}, ${NAME#pattern}, $(command), `command`. A quote
// or a "#" inside ends the match early, so the closing bracket can be missing.
const SHELL = /\$\{[^}]*(?:\}+|$)|\$\([^)]*(?:\)+|$)|`[^`]*(?:`|$)/g;
// Nothing but names: $NAME, $env:NAME, %NAME%, {name}, $HOST:$PORT. Next to anything else, a "$"
// can just as well be a character of a password.
const NAMES = /^(?:\$(?:env:)?[A-Z_][A-Z0-9_]*|%[A-Z_][A-Z0-9_]*%|\{[A-Za-z_.]+\}|[/:.-])+$/;
const FILE = /^(?:(?:~|\.{1,2}|\$\{?\w+\}?|[A-Za-z]:)[\\/]|[\\/].*\.[A-Za-z]{2,5}$)/;
const URL_START = /^[a-z][\w+.-]*:\/\//i;
// In code: a call such as os.getenv("...") or loadKey(path), and a type such as PublicKey.
const CALL = /^[A-Za-z_][\w.:]*!?\((?:\)|$|[[{&A-Za-z_])/;
const TYPE = /^(?:[A-Z][a-z0-9]+){2,}(?:<.*)?$/;
const MEMBER = /^[A-Za-z_$]+(?:(?:\??\.|::)[A-Za-z_$]+|\[[^\]]*(?:\]|$))+[!)\]}]*$/; // config.apiKey, CONFIG[type].key

// Names that say "this is secret". Under any other name what looks like an address is an address, for
// example AUTHORITY_KEY, FEE_PAYER_KEY or SIGNER_KEY. A key of 64 bytes is found by its bytes in any case.
const SECRET_NAME = /SECRET|PRIV|PASS|MNEMONIC|CREDENTIAL|(?<![A-Z])API|ACCESS(?!_?CONTROL)|AUTH(?!ORIT)|(?:^|_)BOT(?:_|$)|BEARER|REFRESH|JWT/i;
const STRONG_NAME = new RegExp(`${SECRET_NAME.source}|SESSION|SIGN(?!ATURE)|SEED|MASTER`, 'i');
const PUBLIC_NAME = /(?:^|_)(?:PUBLIC|PUB|MINT|TOKEN|PROGRAM|ADDRESS|SIGNATURE)(?:_|$)/i;
// Names that hold the key of an entry, a name, a number, or the seed of a program address.
const HARMLESS_NAME = new RegExp('(?:^|_)(?:CACHE|QUERY|STORAGE|IDEMPOTENCY|PRIMARY|FOREIGN|UNIQUE|SORT|PARTITION|SHARD|INDEX|LOOKUP|ROUTING|DEDUPE?|GROUP|ROW|MAP|OBJECT|EVENT|MESSAGE|CONFIG|FEATURE|REDIS)_KEYS?$'
  + '|_(?:NAME|SYMBOL|URI|URL|IMAGE|ICON|LOGO|DESCRIPTION|SUPPLY|DECIMALS|AMOUNT|PRICE|TYPE|KIND|SIZE|LENGTH|LEN|COUNT|LIMIT|INDEX|PREFIX|SUFFIX|LABEL|TITLE|HEADER|FIELD|PARAM|VERSION|STANDARD'
  + '|(?<!SECRET_)IDS?|EXPIRY|TTL|(?<!SECRET_|PRIVATE_)SEEDS?|ERROR|PROGRAM|MINT|ACCOUNT|ADDRESS|VAULT|POOL|METADATA|AUTHORITY|OWNER)$');

const isReference = (v) => NOT_SECRET.test(v) || (v.length < 500 && NAMES.test(v));

/** An address or a transaction signature: base58 that everybody may see. */
const isPublic = (v) => isAddress(v) || (v.length > 79 && v.length < 89 && ONLY_BASE58.test(v) && !inBase58(v, 0, v.length, newTries()));
/** Long and mixed, as keys in base64 are. A cache key or a name is not. */
const isMixed = (v) => v.length > 39 && /^[\w+/=-]+$/.test(v) && MIXED.test(v) && !isPublic(v);

/** False when what stands under a name is a reference, a file, code or an address. */
function isValue(name, value, code = false) {
  if (isReference(value) || FILE.test(value) || value.replace(SHELL, '').length < 8) return false;
  if ((code && CALL.test(value)) || (/_(?:FILE|PATH|DIR)$/.test(name) && /[\\/]/.test(value))) return false;
  if (HARMLESS_NAME.test(name)) return isMixed(value);
  if (!SECRET_NAME.test(name) && isAddress(value)) return false;
  if (STRONG_NAME.test(name)) return true;
  return !(PUBLIC_NAME.test(name) && isPublic(value)) && !(code && TYPE.test(value)) && !URL_START.test(value);
}

/** Random enough for a key: "YOUR_API_KEY" and "your-token-here" are not. */
const isRandom = (v) => !NOT_SECRET.test(v) && (/\d/.test(v) || (/[a-z]/.test(v) && /[A-Z]/.test(v) && !/^(?:your|my|api|insert|paste)/i.test(v)));

/** Long and mixed enough that meeting it somewhere else is no accident. */
function isDistinctive(v, name = '') {
  const mixed = /\d/.test(v) && /[A-Za-z]/.test(v);
  if (name && !STRONG_NAME.test(name)) return mixed && v.length >= 20;
  return !/[()]/.test(v) && (v.length >= 24 || (mixed && v.length >= 8) || (v.length >= 12 && /[A-Za-z]/.test(v) && /[^A-Za-z0-9]/.test(v)));
}

const KV_NAME = '(?:(?:api|secret|private|secret[_-]?access)[_-]?key|client[_-]?secret|(?:(?:access|refresh|auth|session)[_-]?|x[_-])token|password)';
const ENV_PREFIX = '(?:[A-Z0-9]{1,64}_){0,12}(?:API|ACCESS|PRIVATE)?';
const ENV_WORD = '(?:SECRET|TOKEN|PASSW(?:OR)?D|KEY|CREDENTIALS?|MNEMONIC)(?:_[A-Z0-9]{1,64}){0,12}';
const SECRET_NAMES = [new RegExp(`${KV_NAME}$`, 'i'), new RegExp(`^${ENV_PREFIX}${ENV_WORD}$`)];
// const API_KEY: string = "...", API_KEY: &'static str = "..."
const TYPE_NOTE = '(?:[ \\t]*:[ \\t]*[\\w&\'.<>[\\]| ]{1,40}(?==[ \\t"\']))?';
// - name: API_KEY
//   value: "..."      or {"name":"API_KEY","value":"..."}
const AS_VALUE = ',?(?:\\s|\\\\{1,8}[nrt]){0,60}\\\\{0,8}["\']?value\\\\{0,8}["\']?[ \\t]*[=:][ \\t]*';
const PHRASE = '(?:[a-z]{3,8}[ \\t]+){11,23}[a-z]{3,8}';
const PHRASE_ONLY = new RegExp(`^\\s*${PHRASE}\\s*$`);
const NO_SEED_WORD = /\b(?:the|and|are|but|for|from|has|its|not|our|was|were|which|with|your)\b/i; // no wallet uses these

/** True for a whole text that is the value of a name, as in {"password": "..."}. */
function isNamedSecret(name, text) {
  if (typeof name !== 'string' || text.length < 8) return false;
  if (/mnemonic|seed|phrase/i.test(name) && PHRASE_ONLY.test(text)) return true;
  if (text.length > 31 && text.length < 70 && isNamed(name, name.length) && findKeys(`${name}: ${text}`).length) return true; // a seed of 32 bytes
  return !/\s/.test(text) && SECRET_NAMES.some((re) => re.test(name)) && isValue(name, text);
}

// ---- rules ----
//
// A rule is a pattern with the global flag. The value is the whole match, or the `group`, or what
// `pick` returns as {start, end, name} (null: no value here). `needs` is a word without which the
// text does not have to be searched. A value that is found only because of what stands around it is
// looked for everywhere from then on, see Vault.remember.

const ENV_SIZE = 256; // enough of a value to judge it by
const ENV_REST = /[^\s"'#,;]*/y;
// In a file that stands in a JSON string, a value ends where the next line begins:
// KEY=value\nOTHER=..., KEY=value\n", KEY=value\n    12→
const NEXT_ENTRY = new RegExp(`\\\\{1,8}[nr](?:$|\\\\|[A-Za-z_][\\w.-]*\\s*[=:]|export$|[-#<[{(*/]|${LINE_NO}|\\d{1,7}$)`);

/** NAME=value. m: 1 and 2 the name, 3 the "=" or ":" with its spaces, 4 a quote, 5 the value. */
function pickEnv(m, text) {
  const name = m[1] + m[2];
  const nameAt = m.index - m[1].length;
  let start = m.index + m[0].length - m[5].length;
  let value = m[5];
  if (/\$\{[!#]?$/.test(text.slice(Math.max(0, nameAt - 3), nameAt))) {
    // ${NAME:-word} is shell syntax. Only a word that looks like a real value counts.
    const word = /^([-=]?)([^}]{8,})/.exec(value);
    if (!word || (m[3].includes(':') && !word[1]) || !isRandom(word[2]) || !isValue(name, word[2])) return null;
    start += word[1].length;
    return { start, end: start + word[2].length, name };
  }
  const next = value.search(NEXT_ENTRY);
  if (next !== -1) value = value.slice(0, next);
  else if (/["']/.test(text.charAt(start + value.length))) value = value.replace(/\\+$/, ''); // the \ of \"
  if (value.length < 8 || value === name || !isValue(name, value, m[3] !== '=' && !m[4])) return null;
  if (!m[4] && /^[ \t]+=/.test(m[3]) && MEMBER.test(value)) return null; // API_KEY = config.apiKey
  let end = start + value.length;
  if (m[3].includes(':') && /^[ \t]*=/.test(text.slice(end, end + 8))) return null; // KEY: Uint8Array = ...
  if (value.length === ENV_SIZE) { // a long one, for example a whole file in base64
    ENV_REST.lastIndex = end;
    const rest = ENV_REST.exec(text)[0];
    const stop = rest.search(NEXT_ENTRY);
    end += stop === -1 ? rest.length : stop;
  }
  return { start, end, name };
}

const QUERY_NAME = /(?:([?&]|&amp;|\\u0026|%3F|%26)|(?<![\w-]))(api[-_]?key|(?:(?:access|auth|x)[-_]?)?token|dkey)$/i;
const BARE_KEY = /^(?:[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|(?=[a-z]*\d)[a-z0-9]{20,})$/i; // a UUID, or a long mix

const QUERY_REST = /[\w.~+/=%-]*/y;

/** name = value on a line of its own, as INI, TOML and YAML files have it, also in lower case: aws_secret_access_key = ... */
function pickConf(m) {
  const value = m[2];
  // In code the same line assigns a name: token = response_token, exports.AUTH_TOKEN = AUTH_TOKEN. A value has a digit or both cases.
  if (MEMBER.test(value) || !isRandom(value) || !isValue(m[1], value, /[()]/.test(value))) return null;
  const start = m.index + m[0].length - value.length;
  return { start, end: start + value.length, name: m[1] };
}

/** ?api-key=value. Only the value goes, so the host can still be read. */
function pickQuery(m, text) {
  const name = QUERY_NAME.exec(text.slice(Math.max(0, m.index - 20), m.index) + m[1]);
  const end = m.index + m[0].length;
  if (!name) return null;
  // Without a "?" or "&" in front it can be any line of code, so the value has to look like a key.
  if (!name[1] && (!/key$/i.test(name[2]) || !BARE_KEY.test(m[2]) || text[end] === '.')) return null;
  if (!isRandom(m[2]) || (/token$/i.test(name[2]) && isPublic(m[2]))) return null; // ?token=<mint address>
  QUERY_REST.lastIndex = end;
  QUERY_REST.test(text);
  return { start: end - m[2].length, end: QUERY_REST.lastIndex };
}

/** https://name.provider.com/<key>. Endpoints have a name in front of the domain, blogs do not. */
function pickPath(m, text) {
  const host = /[\w.-]*$/.exec(text.slice(Math.max(0, m.index - 100), m.index))[0];
  if (/^(?:www|docs|blog|app|dashboard|status|support)\./.test(host) || !isRandom(m[1])) return null;
  const end = m.index + m[0].length;
  return { start: end - m[1].length, end };
}

function pickNamed(m) {
  const start = m.index + m[0].lastIndexOf(m[2]);
  return isValue(m[1], m[2]) ? { start, end: start + m[2].length, name: m[1] } : null;
}

/** From the "@" outwards. Starting at every word takes minutes on one long "a.a.a" or "%20%20". */
function pickEmail(m, text) {
  let start = m.index;
  while (/[\w.%+-]/.test(text.charAt(start - 1))) start--;
  while (/[.%+-]/.test(text[start])) start++;
  if (text[start - 1] === '\\' && /[nrt]/.test(text[start])) start++;
  return start < m.index ? { start, end: m.index + m[0].length } : null;
}

const SECRET_RULES = [
  { name: 'private-key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^-]*(?:-(?!----)[^-]*){0,2000}-----END [A-Z0-9 ]*PRIVATE KEY-----/g },
  { name: 'anthropic-key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { name: 'openai-style-key', re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}/g },
  { name: 'aws-access-key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: 'github-token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})/g },
  { name: 'stripe-key', re: /\b(?:(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9+/=]{32,})/g },
  { name: 'npm-token', re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { name: 'telegram-bot-token', re: /\b\d{8,10}:AA[A-Za-z0-9_-]{33}(?![\w-])/g },
  { name: 'slack-token', re: /\bxox[abprs]-[A-Za-z0-9-]{10,}/g },
  { name: 'google-api-key', re: /\bAIza[0-9A-Za-z_-]{35}/g },
  // Keys, public keys and signatures are all written with this prefix, so this one needs the key test too.
  { name: 'ed25519-private-key', re: /\bed25519:[1-9A-HJ-NP-Za-km-z]{60,100}\b/g, validate: (v) => !isPublic(v.slice(8)) },
  { name: 'jwt', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g },
  { name: 'db-password', re: /:\\?\/\\?\/(?<=\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\\?\/\\?\/)[^:\s/@]+:([^@\s/]+)@/g, group: 1 },
  { name: 'bearer-token', re: /\bBearer\s+([A-Za-z0-9._~+/-]{24,}=*)/g, group: 1 },
  // After "seed phrase" in the same line, or all of the next line, as solana-keygen prints it.
  { name: 'seed-phrase', re: new RegExp(`(?:\\b|(?<=_))(?:mnemonic|seed(?:[ _-]?phrase)?|(?:recovery|secret|backup)[ _-]?phrase|wallet[ _-]?words)\\b(?:[^\\n]{0,12}?\\b(?<!\\\\)|[^\\n\\\\]{0,80}${NL}(?:${LINE_NO})?[ \\t]*(?=${PHRASE}[ \\t]*(?:${NL}|["'\`]|$)))(${PHRASE})\\b`, 'gi'), group: 1, validate: (v) => !NO_SEED_WORD.test(v) },
  // "pk" is as often a public key. With 0x in front it is the private key of an EVM wallet.
  { name: 'wallet-private-key', needs: '0x', re: /\b(?:pk|wallet[ _-]?key)\b[\s"'`:=\\]{1,8}(0x[a-f0-9]{64})\b/gi, group: 1 },
  { name: 'wallet-private-key', needs: 'PK=', re: /\bPK=["']?([a-fA-F0-9]{64})\b/g, group: 1 },
  { name: 'jwk-private-key', needs: 'kty', re: /\b(?:d[pq]?|p|qi?|k)\\{0,8}["']?\s*:\s*\\{0,8}["']([\w-]{42,})/g, pick: (m, text) => (/\bkty\b/.test(text.slice(Math.max(0, m.index - 900), m.index + 900)) ? { start: m.index + m[0].length - m[1].length, end: m.index + m[0].length } : null) },
  { name: 'rpc-key', re: /(key|token)(?:=|%3D|\\u003d)((?:[\w.~+/=-]|%(?:2[BF]|3D)){8,128})/gi, pick: pickQuery },
  { name: 'rpc-path-key', re: /\.(?<=[\w-]\.(?:quiknode|rpcpool|g\.alchemy|alchemyapi|chainstack|ankr|getblock|syndica|infura|extrnode|blockpi|drpc|nownodes|blastapi)\.)(?:pro|com|io|org|network)(?::\d{1,5})?(?:(?:\\?\/|%2F)[A-Za-z0-9._-]{1,15}){0,6}(?:\\?\/|%2F)([A-Za-z0-9_-]{16,})/g, pick: pickPath },
  { name: 'api-key-header', re: /\bx-(?:api-key|token)\\{0,8}["']?\s*[:= ]\s*\\{0,8}["']?([A-Za-z0-9._~+/=-]{16,})/gi, group: 1, validate: isRandom },
  { name: 'env-secret', re: new RegExp(`(?<=(?:\\b|\\\\[nrt])(${ENV_PREFIX}))(${ENV_WORD})\\b(?:\\\\{0,8}["']\\]?)?${TYPE_NOTE}(${AS_VALUE}|[ \\t]*[=:][ \\t]*)(\\\\{0,8}["'])?([^\\s"'#,;]{8,${ENV_SIZE}})`, 'g'), pick: pickEnv },
  // The Helius SDK takes the key as it is: new Helius("<uuid>"), and people write "my Helius API key is <uuid>".
  { name: 'helius-key', re: /helius[^\n]{0,40}?(?:key|token|\()[^\n]{0,20}?\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b/gi, group: 1 },
  // The letter comes first: an older engine would look back from every blank of a long run, and take minutes.
  { name: 'conf-secret', re: new RegExp(`(?=[A-Za-z])(?<=(?:^|\\n|\\\\n)[ \\t]*(?:[-+>][ \\t]*)?)((?:[A-Za-z][\\w.-]{0,60}?)?${KV_NAME})[ \\t]*[:=][ \\t]*([^\\s"'#,;{}[\\]\\\\]{8,256})(?=[ \\t]*(?:\\r?\\n|\\\\[rn]|$|#))`, 'gi'), pick: pickConf },
  { name: 'kv-secret', re: new RegExp(`(?:key|secret|token|password)(?<=(${KV_NAME}))\\\\{0,8}["']?\\]?${TYPE_NOTE}\\s*[:=]\\s*\\\\{0,8}["']([^"'\\s]{8,}?)\\\\{0,8}["']`, 'gi'), pick: pickNamed },
];

// Token amounts, balances, prices and slots have 15 and 16 digits as well, under any name and in logs.
// So a card number written as one number counts only next to a word that says so. In groups of four it counts anyway.
const CARD_WORD = /card|visa|master|amex|american express|discover|credit|debit|payment|expir|(?<![a-z])(?:cc|pan|exp|cvc|cvv)(?![a-z])/i;

function pickCard(m, text) {
  const isGrouped = /\D/.test(m[0]);
  if (!isGrouped && !CARD_WORD.test(text.slice(Math.max(0, m.index - 40), m.index + m[0].length + 30))) return null;
  return { start: m.index, end: m.index + m[0].length };
}

const PII_RULES = [
  {
    name: 'email',
    kind: 'EMAIL',
    re: /@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+){0,60}\.[A-Za-z]{2,}\b/g,
    pick: pickEmail,
    validate: (v, cfg) => {
      const [local, domain] = v.toLowerCase().split('@');
      if (['git', 'noreply', 'no-reply'].includes(local)) return false;
      return !(cfg.allowEmails || []).some((d) => domain === d || domain.endsWith('.' + d));
    },
  },
  { name: 'phone', kind: 'PHONE', re: /(?:(?<![\w+])|(?<=\\[nrt]))\+\d{1,3}[ .-]?\(?\d{1,4}\)?(?:[ .-]?\d{2,4}){2,4}\b/g },
  {
    name: 'card-number',
    kind: 'CARD',
    // 16 digits, or 15 for American Express. Not the digits after a "0.".
    re: /\b(?<!\d\.)(?:(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6(?:011|5\d{2}))(?:[ -]?\d{4}){3}|3[47]\d{2}[ -]?\d{6}[ -]?\d{5})\b/g,
    pick: pickCard,
    validate: (v) => luhn(v.replace(/\D/g, '')),
  },
];

for (const r of [...SECRET_RULES, ...PII_RULES]) {
  r.re = new RegExp(r.re.source
    // A word also starts after a line break that is escaped, as in JSON inside a string. The "n" of
    // "\nsk-..." would otherwise count as its first letter, and the key behind it would be missed.
    // A secret can also be the last part of a name: old_ghp_...
    .replace(/^\\b/, `(?:\\b|(?<=\\\\(?:[nrt]|u[0-9a-fA-F]{4}))|(?<=%[0-9a-fA-F]{2})|(?<=\\[[\\d;]{1,20}m)${r.kind ? '' : '|(?<=_)'})`)
    // x{20,} as x{20}x*: the same, but a match of many megabytes does not run out of stack.
    .replace(/(\[[^\]]+\])\{(\d+),\}/g, '$1{$2}$1*'), r.re.flags);
}

function luhn(digits) {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

const escapeRegExp = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

const MAX_KNOWN = 1000000; // characters of remembered values: more would not fit into one pattern
// Every text of every request is searched for all of them, and each one makes that slower: 40,000 lines
// of NAME=value in one file made every later request 17 times slower.
const MAX_KNOWN_VALUES = 1000;

/** Maps real values to placeholders and back. Memory only. */
class Vault {
  /** `plain`: without the random end, for copies in which nothing is ever put back. */
  constructor({ plain = false } = {}) {
    this.plain = plain;
    this.byValue = new Map();
    this.byToken = new Map();
    this.counters = {};
    this.kinds = new Map();
    this.arrays = new Set(); // placeholders that stand for a real array, not for a text
    this.known = new Set();
    this.knownSize = 0;
    this.knownRe = null;
  }

  /** `array`: the value is the JSON of something that stood there as itself, not as a string. */
  tokenFor(kind, value, array = false) {
    const existing = this.byValue.get(array ? '\u0000' + value : value);
    if (existing) return { token: existing, isNew: false };
    const n = (this.counters[kind] = (this.counters[kind] || 0) + 1);
    const token = `[[OBERIG_${kind}_${n}${this.plain ? '' : `_${randomEnd()}`}]]`;
    const kept = detach(value);
    this.byValue.set(array ? '\u0000' + kept : kept, token);
    this.byToken.set(token, kept);
    this.kinds.set(token, kind);
    if (array) this.arrays.add(token);
    return { token, isNew: true };
  }

  valueOf(token) { return this.byToken.get(token); }

  /** The real array behind a placeholder, or null when it stands for a text. */
  arrayOf(token) { return this.arrays.has(token) ? JSON.parse(this.valueOf(token)) : null; }

  /**
   * A password is found because of the name in front of it. Once the model has used it in a
   * command or a sentence, that name is gone, and the next request brings the sentence back. So
   * such a value is looked for by itself from then on. Returns false when there is no more room.
   */
  remember(token) {
    const value = this.valueOf(token);
    if (this.knownSize + value.length > MAX_KNOWN || this.known.size >= MAX_KNOWN_VALUES) return false;
    this.known.add(value);
    this.knownSize += value.length;
    this.knownRe = null;
    return true;
  }

  /** All remembered values as one pattern, or null. */
  get pattern() {
    if (!this.knownRe && this.known.size) this.knownRe = new RegExp([...this.known].sort((a, b) => b.length - a.length).map(escapeRegExp).join('|'), 'g');
    return this.knownRe;
  }

  get size() { return this.byToken.size; }

  countKind(kind) {
    let n = 0;
    for (const k of this.kinds.values()) if (k === kind) n++;
    return n;
  }
}

/** Counts what one request masks. `limits`: see newTries(). */
function newReport(limits) {
  return { total: 0, fresh: 0, kinds: {}, types: new Set(), tries: newTries(limits) };
}

function reportToJSON(r) {
  return { total: r.total, fresh: r.fresh, kinds: { ...r.kinds }, types: [...r.types] };
}

function note(report, kind, name, isNew) {
  if (!report) return;
  report.total++;
  if (isNew) report.fresh++;
  report.kinds[kind] = (report.kinds[kind] || 0) + 1;
  report.types.add(name);
}

function rulesFor(cfg) {
  const rules = [];
  if (cfg.maskSecrets !== false) for (const r of SECRET_RULES) rules.push({ ...r, kind: 'SECRET', category: 'secret' });
  if (cfg.maskPII !== false) for (const r of PII_RULES) rules.push({ ...r, category: 'pii' });
  const terms = (cfg.customTerms || []).filter((t) => typeof t === 'string' && t.trim().length >= 2);
  if (terms.length) {
    const re = new RegExp(`(?:(?<!\\w)|(?<=\\\\[nrt]))(?:${terms.map((t) => escapeRegExp(t.trim())).join('|')})(?![\\w])`, 'gi');
    rules.push({ name: 'custom-term', kind: 'TERM', category: 'pii', re });
  }
  for (const r of cfg.extraRules || []) rules.push(r);
  return rules;
}

const ruleCache = new WeakMap();
function cachedRules(cfg) {
  let r = ruleCache.get(cfg);
  if (!r) { r = rulesFor(cfg); ruleCache.set(cfg, r); }
  return r;
}

/**
 * Finds sensitive spans in a string. Returns non-overlapping spans sorted by start. `vault` adds
 * the values it remembers, `name` is what the whole string stands under, as in {"password": "..."}.
 */
function findSpans(text, cfg, vault = null, name = null, tries = newTries()) {
  if (typeof text !== 'string' || text.length < 2) return [];
  const spans = [];
  if (cfg.maskSecrets !== false) {
    const seen = {};
    for (const { start, end: last, named, name: found = 'solana-key' } of findKeys(text, tries)) {
      const token = text.slice(start, last).indexOf(PLACEHOLDER_PREFIX); // in the same line of a dump
      const end = token === -1 ? last : start + token;
      if (end > start) spans.push({ start, end, value: asInFile(text, start, end, seen), kind: 'SECRET', category: 'secret', name: found, exact: true, keep: named });
    }
    if (name !== null && isNamedSecret(name, text) && !text.includes(PLACEHOLDER_PREFIX)) {
      spans.push({ start: 0, end: text.length, value: text, kind: 'SECRET', category: 'secret', name: 'named-secret', around: true, keep: isDistinctive(text, name) });
    }
  }
  // Between colour codes a value found by its name ends where the code begins, so the view knows better.
  const view = viewOf(text, CODES);
  const better = view ? byRules(view.text, cfg, vault) : [];
  for (const s of better) {
    s.start = inText(view, s.start);
    s.end = inText(view, s.end, true);
    s.value = text.slice(s.start, s.end);
  }
  better.sort((a, b) => a.start - b.start);
  for (const s of byRules(text, cfg, vault)) {
    const last = s.around && lastBefore(better, s.end);
    if (!last || last.end <= s.start) spans.push(s);
  }
  for (const s of better) if (!text.slice(s.start, s.end).includes(PLACEHOLDER_PREFIX)) spans.push(s); // the view leaves out a link with a placeholder in it
  return withoutOverlaps(spans, text);
}

/** The last of `sorted` that begins before `place`. */
function lastBefore(sorted, place) {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (sorted[mid].start < place) lo = mid + 1; else hi = mid; }
  return sorted[lo - 1];
}

/** What the rules find in a text, and the values that the vault remembers. */
function byRules(text, cfg, vault) {
  const spans = [];
  const known = cfg.maskSecrets !== false && vault && vault.pattern;
  if (known) for (const m of text.matchAll(known)) spans.push({ start: m.index, end: m.index + m[0].length, value: m[0], kind: 'SECRET', category: 'secret', name: 'known-secret' });
  for (const rule of cachedRules(cfg)) {
    if (rule.needs && !text.includes(rule.needs)) continue;
    rule.re.lastIndex = 0;
    let m;
    while ((m = rule.re.exec(text)) !== null) {
      if (m[0].length === 0) { rule.re.lastIndex++; continue; }
      let at = { start: m.index, end: m.index + m[0].length };
      if (rule.pick) {
        at = rule.pick(m, text);
        rule.re.lastIndex = at ? Math.max(at.end, m.index + 1) : m.index + 1; // KEY=${KEY:-value}: look inside
        if (!at) continue;
      } else if (rule.group) {
        const v = m[rule.group];
        if (v === undefined) continue;
        const start = m.index + m[0].lastIndexOf(v);
        at = { start, end: start + v.length };
      }
      const value = text.slice(at.start, at.end);
      if (value.includes(PLACEHOLDER_PREFIX)) continue;
      if (rule.category === 'secret' && rule.group && (isReference(value) || !value.replace(SHELL, ''))) continue;
      if (rule.validate && !rule.validate(value, cfg)) continue;
      const around = rule.category === 'secret' && !!(rule.pick || rule.group); // found by what stands around it
      spans.push({ start: at.start, end: at.end, value, kind: rule.kind, category: rule.category, name: rule.name, replace: rule.replace, around, keep: around && isDistinctive(value, at.name) });
    }
  }
  return spans;
}

function withoutOverlaps(spans, text) {
  if (spans.length < 2) return spans;
  // A key is exact, a match by name is not: NAME=<key>\nOTHER=... goes on too long, and
  // NAME = Uint8Array.from([12,34,... stops at the first comma.
  const byStart = (a, b) => a.start - b.start;
  const keys = spans.filter((s) => s.exact).sort(byStart);
  const starts = new Set(keys.map((k) => k.start));
  const isKey = (s) => starts.has(s.start) || (lastBefore(keys, s.end) || s).end > s.end;
  // NAME=https://host/?api-key=...: the key inside is enough, and the host stays readable.
  const inside = spans.filter((s) => /^(?:rpc|db)-/.test(s.name)).sort(byStart);
  const hasInside = (s) => { const t = URL_START.test(s.value) && lastBefore(inside, s.end); return !!t && t.start > s.start && t.end <= s.end; };
  const covered = (s) => s.around && (isKey(s) || hasInside(s));
  // Earlier first; at the same start, secrets win over personal data, then the longer match.
  const rank = (s) => (s.category === 'secret' ? 0 : 1);
  const list = spans.filter((s) => !covered(s)).sort((a, b) => a.start - b.start || rank(a) - rank(b) || (b.end - b.start) - (a.end - a.start));
  const out = [];
  let lastEnd = -1;
  for (const s of list) {
    if (s.end <= lastEnd) continue;
    if (s.start >= lastEnd) out.push(s);
    // Another match covers the beginning of this secret. Its end must not stay visible.
    else if (s.category === 'secret') out.push({ ...s, start: lastEnd, value: text.slice(lastEnd, s.end), keep: false });
    else continue;
    lastEnd = s.end;
  }
  return out;
}

/** Masks one string and updates the report. `name` is what the string stands under, if anything. */
function maskText(text, cfg, vault, report, name = null) {
  const spans = findSpans(text, cfg, vault, name, report ? report.tries : undefined);
  if (!spans.length) return text;
  let out = '';
  let pos = 0;
  let learned = false;
  for (const s of spans) {
    let token;
    let isNew = false;
    if (typeof s.replace === 'string') token = s.replace;
    else ({ token, isNew } = vault.tokenFor(s.kind, s.value));
    if (isNew && s.keep && vault.remember(token)) learned = true;
    out += text.slice(pos, s.start) + token;
    pos = s.end;
    note(report, s.kind, s.name, isNew);
  }
  out += text.slice(pos);
  return learned ? maskText(out, cfg, vault, report) : out; // the new value can stand in this text twice
}

/** The placeholder for a real array that holds a key, also when other values stand around it. Null when there is none. */
function maskArray(v, name, vault, report, json = undefined) {
  const key = keyInArray(v, name, report ? report.tries : undefined);
  if (!key) return null;
  const { token, isNew } = vault.tokenFor('SECRET', json || JSON.stringify(v), true);
  if (isNew && key.named) vault.remember(token);
  note(report, 'SECRET', key.name || 'solana-key', isNew);
  return token;
}

const parsed = (json) => { try { return JSON.parse(json); } catch { return undefined; } };

/**
 * Goes through JSON that travels as a text. Each string is decoded first, so what is found in it is
 * the real value: `onText(value, name)` gives the text to put there (name null: it is a name itself).
 * `onList(list, name, json)` can give a text for a flat list, or null. Nothing else changes, not even
 * a number that JSON.parse would round, and the result is JSON again. Null when it is none.
 */
function mapJson(raw, onText, onList) {
  if (parsed(raw) === undefined) return null;
  const next = /["[{]/g;
  const bracket = /[[\]{}]/g;
  let out = '';
  let pos = 0; // copied up to here
  let name = null;
  for (let m; (m = next.exec(raw));) {
    const start = m.index;
    let end = start + 1;
    let text = null;
    if (m[0] === '"') {
      while (raw[end] !== '"') end += raw[end] === '\\' ? 2 : 1;
      const value = JSON.parse(raw.slice(start, ++end));
      const isName = /^\s*:/.test(raw.slice(end, end + 20));
      if (isName) name = value;
      text = onText(value, isName ? null : name);
      if (text === value) text = null;
    } else if (m[0] === '[' || /^\{\s*"0"/.test(raw.slice(start, start + 40))) { // a list, or {"0":174,"1":47
      bracket.lastIndex = end;
      const close = bracket.exec(raw).index + 1;
      const isFlat = raw[close - 1] === (m[0] === '[' ? ']' : '}');
      const list = isFlat ? parsed(raw.slice(start, close)) : undefined; // undefined also with a bracket in a string
      text = list === undefined ? null : onList(list, name, raw.slice(start, close));
      if (text !== null) end = close;
    }
    next.lastIndex = end;
    if (text === null) continue;
    out += raw.slice(pos, start) + JSON.stringify(text);
    pos = end;
  }
  return out + raw.slice(pos);
}

/** Masks tool-call arguments. */
function maskJson(raw, cfg, vault, report) {
  const onList = (list, name, json) => (cfg.maskSecrets === false ? null : maskArray(list, name, vault, report, json));
  const out = mapJson(raw, (text, name) => maskText(text, cfg, vault, report, name), onList);
  return out === null ? maskText(raw, cfg, vault, report) : out;
}

// Keys whose string values never change. The answer refers to models, tools and calls by these names
// and ids, so a tool that is called after a secret key keeps its name. The rest is binary data.
const SKIP_KEYS = new Set([
  'model', 'role', 'type', 'id', 'tool_use_id', 'tool_call_id', 'name', 'media_type', 'data',
  'signature', 'cache_control', 'stop_reason', 'finish_reason', 'index', 'mime_type',
  'detail', 'format', 'encoding',
]);
const SKIP_BLOCK_TYPES = new Set(['thinking', 'redacted_thinking', 'image', 'document_base64']);
const isPicture = (url) => /^data:(?:image|audio|video)\//i.test(url); // other files in a data: address are searched, also in base64

const secretsOnlyOf = new WeakMap();
function secretsOnly(cfg) {
  if (!secretsOnlyOf.has(cfg)) secretsOnlyOf.set(cfg, { ...cfg, maskPII: false });
  return secretsOnlyOf.get(cfg);
}

/** The input of a tool call, or the metadata of a request. In there, any name can hold anything, "data" and "id" too. */
const isInput = (parent, key) => key === 'arguments' || key === 'metadata' || (key === 'input' && typeof parent.type === 'string' && parent.type.endsWith('tool_use'));

/** Masks every user-visible string inside a request body (Anthropic or OpenAI format). */
function maskDeep(value, cfg, vault, report, key = null, input = false) {
  if (typeof value === 'string') {
    if (key === 'url' && isPicture(value)) return value;
    if (!input) return key && SKIP_KEYS.has(key) ? value : maskText(value, cfg, vault, report);
    return key === 'arguments' ? maskJson(value, cfg, vault, report) : maskText(value, cfg, vault, report, key);
  }
  if (!value || typeof value !== 'object') return value;
  const token = cfg.maskSecrets === false ? null : maskArray(value, input ? key : null, vault, report);
  if (token) return token;
  if (Array.isArray(value)) return value.map((v) => maskDeep(v, cfg, vault, report, input ? key : null, input));
  // A picture is passed on as it is, but its address is a text like any other.
  if (!input && SKIP_BLOCK_TYPES.has(value.type) && !(value.source && value.source.type === 'url')) return value;
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    // What a tool server says about its tools. An address for support is no secret, a key in a default value is.
    if (!input && k === 'tools' && Array.isArray(v)) { out[k] = maskDeep(v, secretsOnly(cfg), vault, report, k); continue; }
    // {type: 'text', data: '...'} is the text of an attached document, not binary data.
    const document = k === 'data' && value.type === 'text';
    out[input ? maskText(k, cfg, vault, report) : k] = maskDeep(v, cfg, vault, report, document ? null : k, input || isInput(value, k));
  }
  return out;
}

const jsonEscape = (s) => JSON.stringify(s).slice(1, -1);

// A real array went out as a string: "key": "[[OBERIG_SECRET_1]]". Where it comes back as the value
// of a name, its quotes go away with the placeholder, and it is an array again. In raw JSON an item
// of a list counts as well.
const QUOTED = /(\\{0,15}")(\[\[OBERIG_[A-Z]+_\d+(?:_[A-Z\d]+)?\]\])\1/g;
const VALUE_NEXT = { json: /(?:^|[:,[])\s*$/, text: /:\s*$/ };
const CONTEXT = 40; // characters in front of a quote in which the ":" has to be

// These hold text, so a key that the model writes into a file or a command stays a text there.
const TEXT_FIELD = /"(?:content|contents|text|file_text|command|cmd|input|patch|diff|code|new_string|old_string|new_source)\\{0,15}"\s*:\s*$/;

/**
 * Replaces placeholders with real values. json=true when the text is raw JSON (tool arguments).
 * `before` is the text in front of it, when it is a piece of a stream.
 */
function restoreText(text, vault, json = false, before = '') {
  if (typeof text !== 'string' || !text.includes(PLACEHOLDER_PREFIX)) return text;
  if (vault.arrays.size) {
    text = text.replace(QUOTED, (all, quote, tok, at, whole) => {
      const lead = (before + whole.slice(Math.max(0, at - CONTEXT), at)).slice(-CONTEXT);
      if (!vault.arrays.has(tok) || TEXT_FIELD.test(lead) || !VALUE_NEXT[json && quote === '"' ? 'json' : 'text'].test(lead)) return all;
      let v = vault.valueOf(tok);
      for (let depth = quote.length - 1; depth > 0; depth = (depth - 1) / 2) v = jsonEscape(v);
      return v;
    });
  }
  return text.replace(PLACEHOLDER_RE, (tok) => {
    const v = vault.valueOf(tok);
    if (v === undefined) return tok;
    return json ? jsonEscape(v) : v;
  });
}

/** Restores placeholders inside a response object. */
function restoreDeep(value, vault, key = null, input = false) {
  if (typeof value === 'string') {
    if (input && vault.arrayOf(value)) return vault.arrayOf(value);
    if (!input && ['signature', 'id', 'tool_use_id', 'tool_call_id', 'type', 'role'].includes(key)) return value;
    return restoreText(value, vault, key === 'arguments' || key === 'partial_json');
  }
  if (Array.isArray(value)) return value.map((v) => restoreDeep(v, vault, null, input));
  if (value && typeof value === 'object') {
    if (!input && (value.type === 'thinking' || value.type === 'redacted_thinking')) return value;
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = restoreDeep(v, vault, k, input || (isInput(value, k) && typeof v !== 'string'));
    return out;
  }
  return value;
}

// The end of a chunk that may be the beginning of a placeholder. A real array also needs the quotes
// around it, so where a value can begin, the quote is held back as well.
const OPEN = /\[(?:\[[A-Z_\d]*\]?)?$/;
const OPEN_VALUE = /(?<=(?:^|[:,[])\s*)(?:\\{0,15}"(?:\[(?:\[[A-Z_\d]*\]{0,2}\\{0,15})?)?|\\{1,15})$/;

/** Restores placeholders in streamed text that may be split across chunks. */
class StreamRestorer {
  constructor(vault, json = false) {
    this.vault = vault;
    this.json = json;
    this.buf = '';
    this.before = '';
  }

  push(chunk) {
    const text = this.buf + (chunk || '');
    const end = (this.before + text).slice(-2 * CONTEXT);
    const open = (this.vault.arrays.size && OPEN_VALUE.exec(end)) || OPEN.exec(end);
    const safe = Math.max(0, text.length - (open ? open[0].length : 0));
    this.buf = text.slice(safe);
    return this.restore(text.slice(0, safe));
  }

  flush() {
    const rest = this.buf;
    this.buf = '';
    return this.restore(rest);
  }

  restore(text) {
    const out = restoreText(text, this.vault, this.json, this.before);
    this.before = (this.before + text).slice(-CONTEXT);
    return out;
  }
}

module.exports = {
  Vault, newReport, reportToJSON, findSpans, maskText, maskArray, maskDeep, mapJson,
  restoreText, restoreDeep, StreamRestorer, PLACEHOLDER_RE, luhn, BIP39,
};
