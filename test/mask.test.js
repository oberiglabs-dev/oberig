'use strict';
// Mask: placeholders out, real values back, including inside tool-call arguments.
// Every key in here is made at run time, so that none stands in the source.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const util = require('node:util');
const M = require('../src/mask.js');
const S = require('../src/streams.js');
const K = require('../src/solana/keys.js');
const W = require('../src/solana/wire.js');
const { fake } = require('./helpers.js');

const cfg = { maskSecrets: true, maskPII: true, customTerms: ['Project Falcon'], allowEmails: ['example.com'] };
const plain = () => new M.Vault({ plain: true }); // placeholders without the random end, to compare whole texts

test('secrets, email, phone, card and terms become [[OBERIG_*]] placeholders', () => {
  const v = plain();
  const rep = M.newReport();
  const key = fake.openai();
  const text = `key ${key}, mail ana.k@mailbox.org, call +387 61 234 567, card 4111 1111 1111 1111, about Project Falcon, docs at team@example.com`;
  const out = M.maskText(text, cfg, v, rep);
  assert.ok(!out.includes(key));
  assert.match(out, /\[\[OBERIG_SECRET_1\]\]/);
  assert.match(out, /\[\[OBERIG_EMAIL_1\]\]/);
  assert.match(out, /\[\[OBERIG_PHONE_1\]\]/);
  assert.match(out, /\[\[OBERIG_CARD_1\]\]/);
  assert.match(out, /\[\[OBERIG_TERM_1\]\]/);
  assert.ok(out.includes('team@example.com'), 'allow-listed domains stay');
  assert.equal(rep.total, 5);
  assert.equal(M.restoreText(out, v), text);
});

test('numbering is stable within a session', () => {
  const v = plain();
  const a = M.maskText(`one ${fake.github()} two ${fake.aws()}`, cfg, v, null);
  const b = M.maskText(`again ${fake.aws()} and ${fake.github()}`, cfg, v, null);
  assert.equal(a, 'one [[OBERIG_SECRET_1]] two [[OBERIG_SECRET_2]]');
  assert.equal(b, 'again [[OBERIG_SECRET_2]] and [[OBERIG_SECRET_1]]');
});

test('maskDeep leaves ids, roles and tool names alone', () => {
  const v = plain();
  const body = { model: 'x', messages: [{ role: 'user', content: [{ type: 'text', text: `token ${fake.github()}` }, { type: 'tool_result', tool_use_id: 'toolu_1', content: 'mail me: ana.k@mailbox.org' }] }], tools: [{ name: 'Bash' }] };
  const out = M.maskDeep(body, cfg, v, M.newReport());
  assert.equal(out.messages[0].content[0].text, 'token [[OBERIG_SECRET_1]]');
  assert.equal(out.messages[0].content[1].tool_use_id, 'toolu_1');
  assert.equal(out.messages[0].content[1].content, 'mail me: [[OBERIG_EMAIL_1]]');
  assert.deepEqual(out.tools, body.tools);
});

test('restores inside tool-call arguments with JSON escaping', () => {
  const v = plain();
  const secret = 'Tr0ub4dor\\' + 'battery9staple'; // a backslash must survive JSON escaping
  M.maskText(`PASSWORD=${secret}`, cfg, v, null);
  const args = JSON.stringify({ cmd: 'login --password [[OBERIG_SECRET_1]]' });
  const restored = M.restoreDeep({ function: { name: 'login', arguments: args } }, v);
  assert.equal(JSON.parse(restored.function.arguments).cmd, `login --password ${secret}`);
  assert.equal(restored.function.name, 'login');
});

test('streamed placeholders split across chunks are restored', () => {
  const v = plain();
  M.maskText('mail ana.k@mailbox.org', cfg, v, null);
  const r = new M.StreamRestorer(v);
  const parts = ['Send to [[OBE', 'RIG_EMA', 'IL_1]] now', ' ['];
  const out = parts.map((p) => r.push(p)).join('') + r.flush();
  assert.equal(out, 'Send to ana.k@mailbox.org now [');
});

test('OpenAI stream restorer fixes tool-call argument deltas', () => {
  const v = plain();
  M.maskText(`key ${fake.github()}`, cfg, v, null);
  const restore = S.openaiRestorer(v);
  const c1 = restore({ choices: [{ index: 0, delta: { tool_calls: [{ index: 0, function: { arguments: '{"token":"[[OBERIG_SE' } }] } }] });
  const c2 = restore({ choices: [{ index: 0, delta: { tool_calls: [{ index: 0, function: { arguments: 'CRET_1]]"}' } }] }, finish_reason: 'tool_calls' }] });
  const args = c1.choices[0].delta.tool_calls[0].function.arguments + c2.choices[0].delta.tool_calls[0].function.arguments;
  assert.equal(JSON.parse(args).token, fake.github());
});

test('placeholder-looking values from the model that are unknown stay as they are', () => {
  const v = plain();
  assert.equal(M.restoreText('see [[OBERIG_SECRET_9]]', v), 'see [[OBERIG_SECRET_9]]');
});

test('the default config masks example.com addresses and *_KEY= values, as the demos show', () => {
  const { loadConfig } = require('../src/config.js');
  const c = loadConfig({}, {});
  const v = plain();
  const email = ['maria', 'example.com'].join('@');
  const pass = ['Tr0ub', '4dor', '-77'].join('');
  const out = M.maskText(`  DB_PASSWORD=${pass}\n  owner ${email}`, c, v, M.newReport());
  assert.equal(out, '  DB_PASSWORD=[[OBERIG_SECRET_1]]\n  owner [[OBERIG_EMAIL_1]]');
  const stripe = 'STRIPE_KEY=' + ['sk', 'live', '51H'].join('_') + '…Q2x';
  assert.equal(M.maskText(stripe, c, v, M.newReport()), 'STRIPE_KEY=[[OBERIG_SECRET_2]]');
  assert.equal(M.maskText('MONKEY=bananas1234', c, v, M.newReport()), 'MONKEY=bananas1234');
});

// ---- Solana secret keys ----

const digest = (text) => crypto.createHash('sha256').update(text).digest();
/** A valid secret key that nobody uses, made here so that none stands in this file. */
const secretKey = (n) => { const seed = digest(`oberig test key ${n}`); return Buffer.concat([seed, K.publicKey(seed)]); };
const signer = crypto.generateKeyPairSync('ed25519').privateKey;
const signature = (n) => crypto.sign(null, digest(`oberig test message ${n}`), signer);
const address = (n) => W.b58encode(digest(`oberig test address ${n}`));
const uuid = digest('rpc').toString('hex').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12}).*/, '$1-$2-$3-$4-$5');
const hex40 = digest('token').toString('hex').slice(0, 40);

const S1 = '[[OBERIG_SECRET_1]]';
const mask = (text, v = plain()) => M.maskText(text, cfg, v, M.newReport());
/** Masks `text` and expects exactly `masked`; the first placeholder has to give `value` back. */
function masks(text, masked, value) {
  const v = plain();
  assert.equal(mask(text, v), masked);
  if (value !== undefined) assert.equal(M.restoreText(S1, v), value);
}
const stays = (text) => assert.equal(mask(text), text);

const rows = (key, n, end = '') => '[\n' + [...key].join(', ').match(new RegExp(`(?:\\d+(?:, |$)){1,${n}}`, 'g')).map((l) => '  ' + l.trim()).join('\n') + end + '\n]';
const LISTS = {
  'one line': (key) => JSON.stringify([...key]),
  'with spaces': (key) => `[ ${[...key].join(', ')} ]`,
  'one number per line': (key) => JSON.stringify([...key], null, 2),
  'indented with tabs': (key) => JSON.stringify([...key], null, '\t'),
  'several per line': (key) => rows(key, 12),
  'with a comma at the end': (key) => rows(key, 16, ','),
  'as console.log prints a Uint8Array': (key) => util.inspect(new Uint8Array(key)).slice('Uint8Array(64) '.length),
  'as JSON.stringify writes a Uint8Array': (key) => JSON.stringify(new Uint8Array(key)),
  'the same, indented': (key) => JSON.stringify(new Uint8Array(key), null, 2),
};
const TEXTS = { base58: W.b58encode, hex: (b) => Buffer.from(b).toString('hex') };
const AROUND = [['', ''], ['PRIVATE_KEY=', '\nPORT=3000\n'], ['const kp = Keypair.fromSecretKey(Uint8Array.from(', '));\n'], ['[wallet] bytes: ', '.'], ['{"secretKey":', ',"slot":12}'], ['slots 12, 13, 14\nkey: ', '\n15, 16\n'], ['```json\n', '\n```\n']];

test('a Solana secret key is masked in every form, and comes back exactly as it was', () => {
  for (let n = 0; n < 8; n++) {
    const key = secretKey(n);
    const lists = Object.values(LISTS).map((write) => [write(key), [['const SECRET_KEY: Uint8Array = Uint8Array.from(', ');\n'], ['SECRET_KEY=Uint8Array.from(', ');']]]);
    const texts = Object.values(TEXTS).map((write) => [write(key), [['export const SECRET_KEY = bs58.decode("', '");\n']]]);
    for (const [text, code] of [...lists, ...texts]) {
      for (const [before, after] of [...AROUND, ...code]) {
        masks(before + text + after, before + S1 + after, text);
        const json = (s) => JSON.stringify(s).slice(1, -1);
        masks(json(before + text + after), json(before) + S1 + json(after), json(text)); // inside a JSON string
        masks(json(json(before + text + after)), json(json(before)) + S1 + json(json(after)), json(json(text)));
      }
      masks(text.replace(/\n/g, '\r\n'), S1, text.replace(/\n/g, '\r\n'));
    }
  }
});

test('line numbers of a file tool are masked with the key, but do not come back with it', () => {
  const styles = {
    'Claude Code': (l, i) => `${i}\t${l}`, 'an arrow': (l, i) => `${String(i).padStart(6)}\u2192${l}`, 'cat -n': (l, i) => `${String(i).padStart(6)}\t${l}`,
    OpenCode: (l, i) => `${String(i).padStart(5, '0')}| ${l}`, Codex: (l, i) => `L${i}: ${l}`, 'a pipe': (l, i) => `${String(i).padStart(6)}|${l}`, 'a box': (l, i) => `${String(i).padStart(4)} \u2502 ${l}`,
    'grep -n': (l, i) => `${i}:${l}`, 'grep -A': (l, i) => (i === 7 ? `src/keys.ts:${i}:${l}` : `src/keys.ts-${i}-${l}`),
  };
  const key = secretKey(1);
  for (const number of Object.values(styles)) {
    const file = (s) => s.split('\n').map((l, i) => number(l, i + 7)).join('\n');
    for (const write of Object.values(LISTS)) {
      const text = write(key);
      const lines = file(`{\n"wallet": ${text}\n}`);
      const left = file(`{\n"wallet": ${'\n'.repeat(text.split('\n').length - 1)}\n}`).split('\n');
      const want = [left[0], left[1] + S1, left[left.length - 1]].join('\n');
      masks(lines, want, text);
      masks(JSON.stringify(lines), JSON.stringify(want), JSON.stringify(text).slice(1, -1));
    }
  }
});

test('a key that is cut by line wrapping is found, wherever the cut is', () => {
  const key = secretKey(2);
  const wrap = (s, width, join) => s.match(new RegExp(`[^]{1,${width}}`, 'g')).join(join);
  for (const [text, from] of [[W.b58encode(key), 20], [key.toString('hex'), 20], [JSON.stringify([...key]), 5]]) {
    for (let width = from; width < text.length; width++) {
      for (const join of ['\n', '\n    ', '\r\n', ' \\\n', '\\n', '\n> ', ' \u2502\n\u2502 ']) masks(`key ${wrap(text, width, join)} end`, `key ${S1} end`, wrap(text, width, join));
    }
    for (let at = 1; at < 20; at++) masks(`the key is ${text.slice(0, at)}\n${text.slice(at)}.`, `the key is ${S1}.`); // a short first piece
  }
  masks(`"${W.b58encode(key).slice(0, 50)}" +\n  "${W.b58encode(key).slice(50)}"`, `"${S1}"`);
});

test('a key whose end was cut off is masked as long as its seed is there', () => {
  const key = secretKey(3);
  const head = JSON.stringify([...key], null, 2).split('\n').slice(0, 50).join('\n').slice(0, -1);
  masks(head + ',', S1 + ',', head);
});

test('signatures, addresses, hashes and any other 64 bytes stay as they are', () => {
  const N = 10000;
  const sigs = Array.from({ length: N }, (_, n) => signature(n));
  stays(sigs.map(W.b58encode).join('\n'));
  stays(JSON.stringify(sigs.slice(0, 2000).map((s, n) => ({ signature: W.b58encode(s), slot: 483000000 + n, err: null, signer: address(n) })), null, 2));
  stays(sigs.slice(0, 2000).map((s) => s.toString('hex')).join(' '));
  stays(JSON.stringify(sigs.slice(0, 2000).map((s) => [...s])));
  stays(Array.from({ length: 2000 }, (_, n) => address(n)).join('\n')); // two lines have the length of a key
  stays(Array.from({ length: 2000 }, (_, n) => digest(`hash ${n}`).toString('hex')).join('\n'));
  const key = secretKey(4);
  const seed = key.subarray(0, 32);
  const pub = key.subarray(32);
  for (const b of [Buffer.concat([pub, seed]), Buffer.concat([pub, pub]), Buffer.concat([seed, seed]), Buffer.concat([seed, secretKey(5).subarray(32)]), Buffer.alloc(64), crypto.createHash('sha512').update('x').digest()]) {
    for (const write of [...Object.values(LISTS), ...Object.values(TEXTS)]) stays(`value: ${write(b)} end`);
  }
  stays(`seed or address: ${W.b58encode(seed)}`); // 32 bytes: nothing tells the two apart
  const body = { role: 'assistant', content: [{ type: 'tool_use', id: 'a', name: 'verify', input: { signature: [...sigs[0]], bytes: new Array(64).fill(7) } }] };
  assert.deepEqual(M.maskDeep(body, cfg, plain(), M.newReport()), body);
});

test('a key between signatures is still found, also the second time', () => {
  const key = W.b58encode(secretKey(6));
  const list = Array.from({ length: 200 }, (_, n) => W.b58encode(signature(n)));
  list.splice(120, 0, key);
  for (let i = 0; i < 2; i++) masks(list.join('\n'), list.join('\n').replace(key, S1), key);
});

test('a real array in a tool input becomes a placeholder string, and an array again', () => {
  const key = secretKey(7);
  const typed = JSON.parse(JSON.stringify(new Uint8Array(key)));
  const v = plain();
  const rep = M.newReport();
  const block = { type: 'tool_use', id: 'toolu_1', name: 'sign', input: { secretKey: [...key], data: { deep: [[...key]] }, index: typed, slots: [1, 2, 3] } };
  const out = M.maskDeep(block, cfg, v, rep);
  assert.deepEqual(out.input, { secretKey: S1, data: { deep: [S1] }, index: '[[OBERIG_SECRET_2]]', slots: [1, 2, 3] });
  assert.equal(rep.total, 3);
  assert.deepEqual(M.restoreDeep(out, v), block);
  // The same array as a text is another value: it has to come back as a text.
  assert.equal(mask(JSON.stringify([...key]), v), '[[OBERIG_SECRET_3]]');
  const args = JSON.stringify({ secretKey: S1, list: [S1, S1], index: '[[OBERIG_SECRET_2]]', content: '[[OBERIG_SECRET_3]]', command: `echo '${S1}' > id.json`, body: `{"secretKey": "${S1}"}` });
  const back = JSON.parse(M.restoreDeep({ function: { name: 'x', arguments: args } }, v).function.arguments);
  const json = JSON.stringify([...key]);
  assert.deepEqual(back, { secretKey: [...key], list: [[...key], [...key]], index: typed, content: json, command: `echo '${json}' > id.json`, body: `{"secretKey": ${json}}` });
  assert.equal(M.restoreText(`It is ${S1}. Run: echo "${S1}"`, v), `It is ${json}. Run: echo "${json}"`);
});

test('tool-call arguments stay JSON, and what is found in them is the decoded value', () => {
  const key = secretKey(8);
  const file = JSON.stringify([...key], null, 2) + '\n';
  const pem = ['-----BEGIN', 'PRIVATE KEY-----\nTUlJ\n-----END', 'PRIVATE KEY-----'].join(' ');
  const v = plain();
  const big = '18446744073709551615'; // a number that JSON.parse would round
  const raw = `{ "path": "id.json", "lamports": ${big}, "key": ${JSON.stringify([...key])}, "content": ${JSON.stringify(file)}, "env": ${JSON.stringify(`A=1\nDB_PASSWORD=${digest('pw').toString('hex').slice(0, 20)}\n`)}, "pem": ${JSON.stringify(pem)} }`;
  const call = { tool_calls: [{ id: 'c', type: 'function', function: { name: 'Write', arguments: raw } }] };
  const out = M.maskDeep(call, cfg, v, M.newReport()).tool_calls[0].function;
  assert.equal(out.name, 'Write');
  assert.equal(out.arguments, `{ "path": "id.json", "lamports": ${big}, "key": "${S1}", "content": "[[OBERIG_SECRET_2]]\\n", "env": "A=1\\nDB_PASSWORD=[[OBERIG_SECRET_3]]\\n", "pem": "[[OBERIG_SECRET_4]]" }`);
  assert.deepEqual(JSON.parse(M.restoreText(out.arguments, v, true)), JSON.parse(raw));
  const same = { function: { arguments: '{ "a" : 1.0, "b":"x" }' } };
  assert.deepEqual(M.maskDeep(same, cfg, v, M.newReport()), same);
  const broken = M.maskDeep({ function: { arguments: `{"content":"GITHUB=${fake.github()}` } }, cfg, v, M.newReport()).function.arguments;
  assert.ok(!broken.includes(fake.github()), 'arguments that are not JSON are masked as text');
});

test('streamed answers give keys and arrays back, wherever the stream is cut', () => {
  const key = secretKey(9);
  const file = JSON.stringify([...key], null, 2);
  const v = new M.Vault();
  M.maskDeep({ content: [{ type: 'tool_use', input: { secretKey: [...key] } }, { type: 'text', text: file }] }, cfg, v, M.newReport());
  const [array, asText] = [...v.byToken.keys()];
  const text = `Key ${array}, {"k": "${array}", "file": ${asText}}, a "quote" and [1]`;
  const wantText = `Key ${JSON.stringify([...key])}, {"k": ${JSON.stringify([...key])}, "file": ${file}}, a "quote" and [1]`;
  const args = `{"secretKey": "${array}", "content": "${asText}\\n", "q": "\\"x\\""}`;
  const wantArgs = { secretKey: [...key], content: file + '\n', q: '"x"' };
  const T = require('../src/translate.js');
  for (let cut = 0; cut <= Math.max(text.length, args.length); cut++) {
    const chunks = () => [
      { choices: [{ index: 0, delta: { content: text.slice(0, cut) } }] }, { choices: [{ index: 0, delta: { content: text.slice(cut) } }] },
      { choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: 'c', function: { name: 'sign', arguments: args.slice(0, cut) } }] } }] },
      { choices: [{ index: 0, delta: { tool_calls: [{ index: 0, function: { arguments: args.slice(cut) } }] } }] }, { choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }] },
    ];
    const openai = ['', ''];
    const restoreChunk = S.openaiRestorer(v);
    for (const c of chunks()) {
      const d = restoreChunk(c).choices[0].delta;
      openai[0] += d.content || '';
      for (const tc of d.tool_calls || []) openai[1] += tc.function.arguments || '';
    }
    const anthropic = ['', ''];
    const tr = T.createStreamTranslator('x');
    const restoreEvent = S.anthropicRestorer(v);
    for (const e of [...chunks().flatMap((c) => tr.push(c)), ...tr.end()].flatMap(restoreEvent)) {
      if (e.data.type !== 'content_block_delta') continue;
      anthropic[0] += e.data.delta.text || '';
      anthropic[1] += e.data.delta.partial_json || '';
    }
    for (const [t, a] of [openai, anthropic]) {
      assert.equal(t, wantText, `cut at ${cut}`);
      assert.deepEqual(JSON.parse(a), wantArgs, `cut at ${cut}`);
    }
  }
});

test('the next request, with the real values in its history, is masked to the same text', () => {
  const key = secretKey(10);
  const v = plain();
  const body = () => ({ messages: [{ role: 'user', content: [{ type: 'tool_result', tool_use_id: 't', content: JSON.stringify([...key], null, 2) }] }, { role: 'assistant', content: [{ type: 'text', text: `The key is ${W.b58encode(key)}` }, { type: 'tool_use', id: 't2', name: 'sign', input: { secretKey: [...key] } }] }] });
  const first = M.maskDeep(body(), cfg, v, M.newReport());
  const report = M.newReport();
  assert.deepEqual(M.maskDeep(body(), cfg, v, report), first);
  assert.equal(report.total, 3);
  assert.equal(report.fresh, 0);
  assert.equal(v.size, 3);
});

// How tools print the 64 bytes. « and » stand around what has to be masked, and everything else has to stay.
const hexOf = (b) => Buffer.from(b).toString('hex');
const two = (x) => x.toString(16).padStart(2, '0');
const parts = (list, n) => Array.from({ length: Math.ceil(list.length / n) }, (_, i) => list.slice(i * n, i * n + n));
const asText = (list) => list.map((x) => (x > 31 && x < 127 ? String.fromCharCode(x) : '.')).join('');
/** A dump, 16 bytes a line. The offsets stay, what stands behind the bytes goes with them. */
const dump = (b, line, n = 16) => parts([...b], n).map((r, i) => line(i * n, r)).join('\n').replace(/^([^:\n]*?(?::|(?<=\w)) +|\S+\t)(?=\S)/, '$1«') + '»';
const at = (o, size, base = 16) => o.toString(base).padStart(size, '0');
const xxd = (b) => dump(b, (o, r) => `${at(o, 8)}: ${parts(r.map(two), 2).map((x) => x.join('')).join(' ').padEnd(39)}  ${asText(r)}`);
/** b'\xae/\x05A': characters where it can, escapes where it must. */
const repr = (b, escape = (x) => `\\x${two(x)}`) => [...b].map((x) => (x === 92 || x === 39 || x === 34 ? `\\${String.fromCharCode(x)}` : x > 31 && x < 127 ? String.fromCharCode(x) : escape(x))).join('');
const idJson = (b) => Buffer.from(JSON.stringify([...b]));
const PRINTED = {
  'Go': (b) => `bytes: «[${[...b].join(' ')}]»`, 'Go, %#v': (b) => `[]byte«{${[...b].map((x) => `0x${x.toString(16)}`).join(', ')}}»`, 'Go, %x with spaces': (b) => `«${[...b].map(two).join(' ')}»`,
  'Java': (b) => `«[${[...b].map((x) => (x > 127 ? x - 256 : x)).join(', ')}]»`, 'Java, casts': (b) => `new byte[] {(byte) «${[...b].map((x) => `0x${two(x)}`).join(', (byte) ')}»};`,
  'Rust, u8': (b) => `&«[${[...b].map((x) => `${x}u8`).join(', ')}]»`, 'Rust, {:02x?}': (b) => `«[${[...b].map(two).join(', ')}]»`, 'Rust, {:x?}': (b) => `«[${[...b].map((x) => x.toString(16)).join(', ')}]»`,
  'F#': (b) => `«[|${[...b].map((x) => `${x}uy`).join('; ')}|]»`, 'Elixir': (b) => `<<«${[...b].join(', ')}»>>`, 'C#': (b) => `«${[...b].map(two).join('-').toUpperCase()}»`, 'C': (b) => `uint8_t k[64] = «{\n${parts([...b].map((x) => `0x${two(x)}`), 12).map((r) => `  ${r.join(', ')}`).join(',\n')}\n}»;`,
  'numpy': (b) => `«[${parts([...b], 19).map((r) => r.map((x) => String(x).padStart(3)).join(' ')).join('\n ')}]»`, 'YAML': (b) => `key:\n  - «${[...b].join('\n  - ')}»\nname: x`, 'one per line': (b) => `«${[...b].join('\n')}»`, 'PHP': (b) => `array(64) {\n  [0]=>\n  int(«${[...b].map((x, i) => `${i ? `  [${i}]=>\n  int(` : ''}${x}`).join(')\n')}»)\n}`,
  'strings': (b) => `«${JSON.stringify([...b].map(String))}»`, 'strings in hex': (b) => `«${JSON.stringify([...b].map(two))}»`, 'index: value': (b) => `0: «${[...b].map((x, i) => `${i ? `${i}: ` : ''}${x}`).join('\n')}»`, 'lists in a list': (b) => `[«${JSON.stringify(parts([...b], 16)).slice(1, -1)}»]`,
  'comments behind': (b) => `«[\n${parts([...b], 8).map((r, i) => `  ${r.join(', ')}, // ${i * 8}`).join('\n')}\n]»`, 'comments between': (b) => `«[\n  ${[...b].slice(0, 32).join(', ')},\n  // public key\n  /* 32 */ ${[...b].slice(32).join(', ')}\n]»`, 'commented out': (b) => `// const k = «[${parts([...b], 16).map((r) => r.join(', ')).join(',\n//   ')}]»;`,
  '<Buffer': (b) => util.inspect(b).replace(/^<Buffer ((?:\w\w ?){50})/, (m, x) => `<Buffer «${x.trim()}» `), 'openssl': (b) => `    «${parts([...b].map(two), 15).map((r) => r.join(':')).join(':\n    ')}»`, 'groups of four': (b) => `<«${hexOf(b).match(/.{8}/g).join(' ')}»>`, 'WebAssembly': (b) => `"\\«${hexOf(b).match(/../g).join('\\')}»"`, 'Postgres': (b) => `\\x«${hexOf(b)}»`, 'glued to a name': (b) => `key_«${hexOf(b)}»`,
  'xxd -g 4': (b) => dump(b, (o, r) => `${at(o, 8)}: ${parts(r.map(two), 4).map((x) => x.join('')).join(' ').padEnd(35)}  ${asText(r)}`), 'xxd -e': (b) => dump(b, (o, r) => `${at(o, 8)}: ${parts(r.map(two), 4).map((x) => x.reverse().join('')).join(' ').padEnd(35)}  ${asText(r)}`),
  'od -b': (b) => dump(b, (o, r) => `${at(o, 7, 8)} ${r.map((x) => at(x, 3, 8)).join(' ')}`),
  'xxd': xxd, 'hexdump -C': (b) => dump(b, (o, r) => `${at(o, 8)}  ${r.slice(0, 8).map(two).join(' ')}  ${r.slice(8).map(two).join(' ')}  |${asText(r)}|`), 'hexdump': (b) => dump(b, (o, r) => `${at(o, 7)} ${parts(r, 2).map(([x, y]) => two(y) + two(x)).join(' ')}`), 'od -tx1': (b) => dump(b, (o, r) => `${at(o, 7, 8)} ${r.map(two).join(' ')}`), 'od -tu1': (b) => dump(b, (o, r) => `${at(o, 7, 8)} ${r.map((x) => String(x).padStart(3)).join(' ')}`), 'gdb': (b) => dump(b, (o, r) => `0x${(0x7ffe4c0 + o).toString(16)}:\t${r.map((x) => `0x${two(x)}`).join('\t')}`, 8),
  'Python': (b) => `b'«${repr(b).replace(/\\"/g, '"')}»'`, 'Ruby': (b) => `"«${repr(b).replace(/\\'/g, "'")}»"`, 'protobuf': (b) => `"«${repr(b, (x) => `\\${at(x, 3, 8)}`)}»"`,
  'base64': (b) => `«${b.toString('base64')}»`, 'base64url': (b) => `https://x.example/import/«${b.toString('base64url')}»/go`, 'base64, wrapped': (b) => `«${b.toString('base64').replace(/.{64}/, '$&\n')}»`, 'base64, .NET': (b) => `"«${b.toString('base64').replace(/\+/g, '\\u002B')}»"`,
  'id.json in base64': (b) => `id.json: «${idJson(b).toString('base64')}»\ntype: Opaque`, 'base58 in base64': (b) => `KEY: «${Buffer.from(W.b58encode(b)).toString('base64')}»`, 'id.json in hex': (b) => `${hexOf(idJson(b))}`.replace(/^(.*)$/, '«$1»'), 'id.json as bytes': (b) => `{"type":"Buffer","data":«${JSON.stringify([...idJson(b)])}»}`, 'id.json in an address': (b) => `?k=«${encodeURIComponent(JSON.stringify([...b]))}»`,
};

test('a key is found in every notation that languages and tools print', () => {
  const json = (s) => JSON.stringify(s).slice(1, -1);
  for (const [name, print] of Object.entries(PRINTED)) {
    for (let n = 20; n < 26; n++) {
      const marked = print(secretKey(n));
      const [before, value, after] = marked.split(/[«»]/);
      assert.equal(marked.split(/[«»]/).length, 3, name);
      for (const [a, z] of [['', ''], ['It is:\n', '\nThat was all, 12 of 14.']]) {
        for (const write of [(s) => s, json, (s) => json(json(s))]) {
          const v = plain();
          assert.equal(mask(write(a + before + value + after + z), v), write(a + before) + S1 + write(after + z), name);
          assert.equal(M.restoreText(S1, v), write(value), name);
        }
      }
    }
  }
});

test('line numbers do not come back in any notation, and the indexes of a list do', () => {
  const key = secretKey(26);
  const number = (s, from = 7) => s.split('\n').map((l, i) => `${i + from}\t${l}`).join('\n');
  for (const name of ['YAML', 'numpy', 'C', 'comments behind', 'xxd', 'base64, wrapped', 'one per line']) {
    for (const from of [1, 97, 250, 998]) {
      const [before, value, after] = PRINTED[name](key).split(/[«»]/);
      const v = plain();
      const out = mask(number(before + value + after, from), v);
      assert.ok(out.includes(S1) && !out.includes('SECRET_2') && out.length < before.length + after.length + 60, `${name} from line ${from}: ${out.slice(0, 200)}`);
      assert.equal(M.restoreText(S1, v), value, `${name} from line ${from}`);
    }
  }
});

test('colour codes do not hide a key or another secret, and come back with it', () => {
  const E = '\x1b';
  const key = secretKey(27);
  const b58 = W.b58encode(key);
  const grep = `${b58.slice(0, 9)}${E}[01;31m${E}[K${b58.slice(9, 20)}${E}[m${E}[K${b58.slice(20)}`;
  const list = util.inspect(new Uint8Array(key), { colors: true }).slice('Uint8Array(64) '.length);
  for (const value of [grep, list]) for (const write of [(s) => s, (s) => JSON.stringify(s).slice(1, -1), (s) => s.replace(/\x1b/g, '^[')]) masks(write(`x ${value} y`), `x ${S1} y`, write(value));
  masks(`${E}[32m${b58}${E}[39m`, `${E}[32m${S1}${E}[39m`, b58);
  masks(`[32m${b58}[39m`, `[32m${S1}[39m`, b58); // the ESC got lost
  masks(`${E}]8;;https://x.example${E}\\${b58}${E}]8;;${E}\\`, `${E}]8;;https://x.example${E}\\${S1}${E}]8;;${E}\\`, b58);
  masks(`${b58.slice(0, 40)}\u200b${b58.slice(40)}`, S1, `${b58.slice(0, 40)}\u200b${b58.slice(40)}`); // a character without a width
  assert.equal(mask(`call ${E}[33m+387 61 234 567${E}[0m now`), `call ${E}[33m[[OBERIG_PHONE_1]]${E}[0m now`);
  const github = fake.github();
  masks(`t ${github.slice(0, 12)}${E}[1m${github.slice(12)}${E}[0m`, `t ${S1}${E}[0m`, `${github.slice(0, 12)}${E}[1m${github.slice(12)}`);
  const v = plain();
  const pass = ['Tr0ub', '4dor', '-77'].join('');
  assert.equal(mask(`${E}[36mDB_PASSWORD${E}[39m=${E}[32m${pass}${E}[39m, then ${pass}`, v), `${E}[36mDB_PASSWORD${E}[39m=${E}[32m${S1}${E}[39m, then ${S1}`, 'the value is the password, not the codes around it');
});

test('four bytes of the public key are proof enough: a key that is cut off is found', () => {
  const key = secretKey(28);
  const all = [...key];
  for (const n of [36, 39, 40, 63]) {
    masks(`[${all.slice(0, n).join(', ')}, ...`, `${S1}, ...`);
    masks(`0x${hexOf(key).slice(0, 2 * n)}...`, `0x${S1}...`);
  }
  for (const n of [53, 60, 80, 87]) masks(`${W.b58encode(key).slice(0, n)}…`, `${S1}…`);
  for (const n of [50, 60, 80]) masks(`${key.toString('base64').slice(0, n)}...`, `${S1}...`);
  stays(`[${all.slice(0, 35).join(', ')}, ...`); // three bytes are not
  const other = Buffer.from(key);
  other[33] ^= 1;
  for (const b of [other, other.subarray(0, 40)]) for (const text of [JSON.stringify([...b]), hexOf(b), W.b58encode(b), b.toString('base64')]) stays(`value: ${text}`);
  // The first number is missing, or only its end is there.
  const second = [...secretKey(29)]; // begins with a number of three digits
  assert.ok(second[0] > 99);
  masks(`${second.slice(1).join(',')}]`, `${S1}]`);
  masks(`${second.join(',').slice(1)}]`, `${S1}]`);
});

test('a key in the middle of a longer value is found', () => {
  const key = secretKey(30);
  const all = [...key];
  for (const list of [[2, ...all], [1, 2, 3, 4, 5, 6, 7, 8, 9, ...all], [...all, 7], [...secretKey(31), ...all], [...digest('a'), ...digest('b'), ...digest('c'), ...all, 1, 2]]) {
    const v = plain();
    const out = mask(`data: [${list.join(', ')}]`, v);
    assert.ok([...v.byToken.values()].some((x) => x.includes(all.slice(0, 32).join(', '))), out);
    assert.equal(M.restoreText(out, v), `data: [${list.join(', ')}]`);
  }
  for (const front of ['02', '4000000000000000']) masks(front + hexOf(key), front + S1, hexOf(key));
  masks(Buffer.concat([Buffer.from([64, 0, 0, 0]), key]).toString('base64'), S1);
  masks(`k${W.b58encode(key)}`, `k${S1}`, W.b58encode(key)); // a letter is glued to it
  stays(JSON.stringify([...Buffer.concat([key.subarray(0, 32), digest('x'), key.subarray(32)])]));
});

test('files with a private key are masked in every encoding', () => {
  const seed = digest('a seed in a file');
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
  masks(`key: ${der.toString('base64')}`, `key: ${S1}`, der.toString('base64'));
  masks(hexOf(der), `302e020100300506032b657004220420${S1}`, hexOf(seed));
  masks(`exportKey: Uint8Array(48) [${[...der].join(', ')}]`, `exportKey: Uint8Array(48) [${[...der.subarray(0, 16)].join(', ')}, ${S1}]`, [...seed].join(', '));
  const d = seed.toString('base64url');
  const x = Buffer.from(K.publicKey(seed)).toString('base64url');
  masks(`{"kty":"OKP","crv":"Ed25519","d":"${d}","x":"${x}"}`, `{"kty":"OKP","crv":"Ed25519","d":"${S1}","x":"${x}"}`, d);
  stays(`{"d":"${x}","x":1}`);
  stays('const PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");');
});

test('a seed of 32 bytes is masked when the name in front of it says what it is', () => {
  const seed = digest('a seed with a name');
  const [b58, hex, b64, list] = [W.b58encode(seed), hexOf(seed), seed.toString('base64'), `[${[...seed].join(', ')}]`];
  for (const [text, value] of [
    [`const SEED = "${hex}";`, hex], [`{"seed":"${hex}"}`, hex], [`{"log":"{\\"seed\\":\\"${hex}\\"}"}`, hex], [`SEED=0x${hex}`, hex], [`const walletSeed = "${hex}";`, hex], [`let seed = hex::decode("${hex}").unwrap();`, hex], [`const SEED: [u8; 32] = hex!("${hex}");`, hex], [`seed = bytes.fromhex('${hex}')`, hex], [`sk: ${hex}`, hex], [`payerPrivateKey: '${hex}'`, hex],
    [`WALLET_SEED=${b58}`, b58], [`seed: ${b58}`, b58], [`Private key (base58): ${b58}`, b58], [`Private key:\n  ${b58}\n`, b58], [`My private key is ${b58}.`, b58], [`**Secret key:** \`${b58}\``, b58], [`| Private key | ${b58} |`, b58], [`const secretKey = bs58.decode("${b58}");`, b58], [`<privateKey>${b58}</privateKey>`, b58], [`{"pubkey":"x","secret":"${b58}"}`, b58], [`{"name":"WALLET_SEED","value":"${b58}"}`, b58], [`12\tprivate key:\n13\t${b58}`, b58],
    [`seed = "${b64}"`, b64], [`SECRET_KEY_BASE64=${b64}`, b64],
    [`{"privateKey":${list}}`, list], [`seed: Uint8Array(32) ${list}`, list], [`Keypair.fromSeed(Uint8Array.from(${list}))`, list], [`const secretKey = new Uint8Array(${list});`, list], [`SecretKey: ${list}`, list], [`seed := []byte{${[...seed].map((x) => `0x${two(x)}`).join(', ')}}`, `{${[...seed].map((x) => `0x${two(x)}`).join(', ')}}`], [`priv:\n    ${hex.match(/../g).join(':')}\npub:`, hex.match(/../g).join(':')], [`seed = b'${repr(seed)}'`, repr(seed)],
    [`secretKey: Uint8Array(64) [\n  ${[...seed].slice(0, 20).join(', ')},`, `[\n  ${[...seed].slice(0, 20).join(', ')}`], // only a part of it: the name is enough
  ]) masks(text, text.replace(value, S1), value);
  const v = plain();
  mask(`seed: ${b58}`, v);
  assert.equal(mask(`I used ${b58} for this`, v), `I used ${S1} for this`, 'without its name it would look like an address');
});

test('a key with ed25519: in front is masked whole, a public key or a signature written the same way stays', () => {
  const key = `ed25519:${W.b58encode(secretKey(9))}`;
  for (const [before, after] of [['', ''], ['PRIVATE_KEY=', '\n'], ['{"key":"', '"}'], ['log in with ', '.']]) masks(before + key + after, before + S1 + after, key);
  for (const text of [`ed25519:${address(9)}`, `ed25519:${W.b58encode(signature(9))}`]) stays(`signed by ${text} today`);
});

test('what stands next to such a name but is no seed stays readable', () => {
  const [a, b] = [address(6), address(7)];
  const h = hexOf(digest('public'));
  const words = JSON.stringify([...Buffer.from('global-state-authority')]);
  for (const text of [
    `"seeds": ["metadata", "${a}", "${b}"]`, `seeds = [b"vault", user.key().as_ref()]`, `seeds: ["${a}", "${h}"]`, `{"kind":"const","value":[${[...digest('program')].join(', ')}]}`, `const GLOBAL_SEED = ${words};`, 'export const TOKEN_VAULT_SEED = "token_vault_v1";', `PublicKey.createWithSeed(new PublicKey("${a}"), "stake:0", ${b})`, `{"base":"${a}","newAccount":"${b}","seed":"${h.slice(0, 32)}"}`,
    `You need the private key of ${a} for this.`, `No private key found for ${a}`, `Never share your private key\n\n${a}`, `keep your private key safe. ${a} is the treasury`, `private key owner: ${a}`, `the seed account ${a}`, `const secretKey = await loadKeyFor("${a}");`, `sign(secretKey, "${a}")`, `{ secretKey, publicKey: "${a}" }`, `{"privateKey":"","address":"${a}"}`, `PRIVATE_KEY=\nPUBLIC_KEY=${a}`, `"secretHash":"${h}"`, `pk: ${h}`, `pk = ${h}`, `wallet key hash ${h}`, `${a}sk\n${b}`,
    'seed the program with three test accounts and then call the method twice with other amounts',
  ]) stays(text);
});

test('an address stays readable under a name that ends in KEY, a key does not', () => {
  const a = address(8);
  const key = W.b58encode(secretKey(32));
  for (const name of ['AUTHORITY', 'TREASURY', 'VAULT', 'POOL', 'MINT', 'FEE_PAYER', 'ACCOUNT', 'WALLET', 'ADMIN', 'SIGNER', 'SESSION', 'ORACLE', 'UPGRADE_AUTHORITY', 'MASTER_EDITION', 'ACCESS_CONTROL']) {
    for (const write of [(v) => `${name}_KEY=${v}`, (v) => `const ${name}_KEY = "${v}";`, (v) => `pub const ${name}_KEY: &str = "${v}";`, (v) => `{"${name}_KEY":"${v}"}`]) {
      stays(write(a));
      masks(write(key), write(S1), key);
    }
  }
  for (const name of ['PRIVATE_KEY', 'VAULT_SECRET_KEY', 'SECRET_SEED', 'API_KEY', 'AUTH_TOKEN', 'DB_PASSWORD']) masks(`${name}=${a}`, `${name}=${S1}`, a); // these never hold an address
});

test('names of entries, of tokens and of settings hold no secret', () => {
  for (const text of [
    'CACHE_KEY="user:profile:v2:main"', 'QUERY_KEY = "getTokenAccountsByOwner"', 'const STORAGE_KEY = "wallet-adapter-autoconnect";', 'IDEMPOTENCY_KEY=order-2026-12-20-0001', `IDEMPOTENCY_KEY=${uuid}`, 'PRIMARY_KEY=account_id_slot', 'SORT_KEY = "block_time_desc"',
    'TOKEN_NAME="FalconCoin"', 'TOKEN_SUPPLY=1000000000000000000', 'TOKEN_PROGRAM = "Token-2022"', 'API_KEY_HEADER = "x-helius-api-key"', 'const API_KEY = config.helius.apiKey;', 'exports.AUTH_TOKEN = AUTH_TOKEN', 'let ABORT_TOKEN: ReturnType<typeof setTimeout>;', 'API_KEY=fc-YOUR_API_KEY', 'PRIVATE_KEY="[12,34,...]"',
    '"uiAmountString":"0.4111111111111111"', // the digits after a "0." are no credit card
  ]) stays(text);
  const random = `${'aB3/dE5+'.repeat(10)}xY==`;
  masks(`AZURE_STORAGE_KEY=${random}`, `AZURE_STORAGE_KEY=${S1}`, random); // unless the value says otherwise
  const value = digest('value').toString('hex').slice(0, 16);
  for (const text of [`- name: API_KEY\n  value: ${value}\n`, `{"name":"API_KEY","value":"${value}"}`, `my_old_${fake.github()}`]) assert.ok(!/[0-9a-f]{16}|ghp_/.test(mask(text)), text);
});

test('real arrays in tool inputs: a key among other values, as strings, and a seed with a name', () => {
  const key = secretKey(33);
  const seed = [...digest('a seed in an array')];
  const input = { data: [2, ...key], keys: [...key].map(String), hex: [...key].map(two), nested: [{ secretKey: seed }], signature: [...signature(3)], publicKey: seed, small: [1, 2, 3] };
  for (const [block, read] of [[{ type: 'tool_use', name: 'x', input }, (o) => o.input], [{ function: { name: 'x', arguments: JSON.stringify(input, null, 1) } }, (o) => JSON.parse(o.function.arguments)]]) {
    const v = plain();
    const out = M.maskDeep(block, cfg, v, M.newReport());
    assert.deepEqual(read(out), { data: S1, keys: '[[OBERIG_SECRET_2]]', hex: '[[OBERIG_SECRET_3]]', nested: [{ secretKey: '[[OBERIG_SECRET_4]]' }], signature: input.signature, publicKey: seed, small: [1, 2, 3] });
    assert.deepEqual(read(M.restoreDeep(out, v)), input);
    assert.equal(mask(`It is ${read(M.restoreDeep(out, v)).nested[0].secretKey === undefined ? '' : JSON.stringify(seed)}`, v).includes(String(seed.slice(0, 5))), out.input === undefined, 'a seed stays masked without its name');
  }
});

test('metadata, addresses of pictures and files in base64 are masked, pictures are not', () => {
  const key = W.b58encode(secretKey(34));
  const file = `data:application/json;base64,${idJson(secretKey(34)).toString('base64')}`;
  const picture = `data:image/png;base64,${idJson(secretKey(34)).toString('base64')}`;
  const out = M.maskDeep({
    metadata: { note: key, [key]: 1 },
    messages: [{ role: 'user', content: [{ type: 'image', source: { type: 'url', url: `https://x.example/${key}.png` } }, { type: 'image', source: { type: 'base64', data: key } }, { type: 'image_url', image_url: { url: picture } }, { type: 'image_url', image_url: { url: `https://x.example/?k=${key}` } }, { type: 'file', file: { filename: 'id.json', file_data: file } }] }],
  }, cfg, plain(), M.newReport());
  assert.deepEqual(out.metadata, { note: S1, [S1]: 1 });
  assert.deepEqual(out.messages[0].content, [{ type: 'image', source: { type: 'url', url: `https://x.example/${S1}.png` } }, { type: 'image', source: { type: 'base64', data: key } }, { type: 'image_url', image_url: { url: picture } }, { type: 'image_url', image_url: { url: `https://x.example/?k=${S1}` } }, { type: 'file', file: { filename: 'id.json', file_data: 'data:application/json;base64,[[OBERIG_SECRET_2]]' } }]);
});

test('masking a text that was masked already changes nothing', () => {
  const v = plain();
  const link = `sk-\x1b]8;;${mask(fake.github(), v)}\x07${fake.openai().slice(3)}`; // the view leaves out the link, and the placeholder in it
  const texts = [...Object.values(PRINTED).map((print) => print(secretKey(36)).replace(/[«»]/g, '')), `seed = "${digest('again').toString('base64')}"`, `${xxd(secretKey(36)).replace(/[«»]/g, '')} ${fake.github()}`];
  assert.equal(mask(link, v), link);
  for (const text of texts) {
    const out = mask(text, v);
    assert.equal(mask(out, v), out);
    assert.equal(M.restoreText(out, v), text);
  }
});

test('other numbers, words and comments around a key do not hide it', () => {
  const key = [...secretKey(37)];
  const list = `[${key.join(', ')}]`;
  for (const front of ['a, b, ', 'to be ', 'add 12, 13, 14\n', '12 /* 13 */ ', '1, 2 // ', 'x = 0.12, ', '3: ', 'bad cafe ']) masks(front + list, front + S1, list);
  const spread = JSON.stringify(key, null, 2);
  for (const front of ['a, b, ', 'slots 12, 13\n']) masks(front + spread, front + S1, spread);
  for (const front of ['size 64\n', '12 13 14\n']) masks(`${front}${xxd(secretKey(37)).replace(/[«»]/g, '')}`, `${front}00000000: ${S1}`);
  assert.equal(mask(`slots 12, 13\n// const key = ${list}`), `slots 12, 13\n// const key = ${S1}`);
  // A line number is one more than the last. 48 behind 47 in a list is a value.
  for (let n = 38; n < 60; n++) { const text = `k: ${JSON.stringify([...secretKey(n)], null, 1)}`; masks(text, `k: ${S1}`, text.slice(3)); }
});

test('a key is found next to any other text', () => {
  const wrap = (t, n) => t.match(new RegExp(`.{1,${n}}`, 'g')).join('\n');
  const signed = (b) => [...b].map((x) => (x > 127 ? x - 256 : x)).join(', ');
  const od = (b, show) => `${parts([...b], 16).map((r, i) => at(i * 16, 7, 8) + r.map((x) => show(x).padStart(4)).join('')).join('\n')}\n${at(b.length, 7, 8)}`;
  const long = hexOf(digest('a long')) + hexOf(digest('line'));
  const cases = [
    ['this can be ', signed],
    ['take 12 ab [', signed, ']'],
    ['[1, 2, 3]; // [1, 2, 3] ', (b) => `[${[...b].map((x) => `${x}u8`).join(', ')}]`],
    ['1, 2 # agent ', (b) => parts([...b].map(two), 4).map((x) => x.join('')).join(' ')],
    ['1, 2 # key ', hexOf],
    ['1, 2 # key ', (b) => hexOf(W.b58encode(b))],
    [`${W.b58encode(signature(1))}\n`, (b) => wrap(idJson(b).toString('base64'), 76), '\n'],
    [`${long}\n`, (b) => wrap(b.toString('base64'), 76), '\n'],
    ['ZeroPad2d((0,0,1,-1))\n', (b) => `{\n${[...b].map((x, i) => `  '${i}': ${x}`).join(',\n')}\n}`],
    ['[{"0":5,"1":7},', (b) => JSON.stringify(new Uint8Array(b)), ']'],
    ['', (b) => od(idJson(b), (x) => String.fromCharCode(x)), '\n"a": 5, "b": 6'],
    ['amount: 2316681604 ', (b) => od(b, String)],
    ['1px solid 12, 13, 14; ', (b) => xxd(b).replace(/[«»]/g, '')],
    ['days 30\n', (b) => hexOf(W.b58encode(b)), '\n30 31'],
  ];
  for (const [front, print, back = ''] of cases) {
    for (let n = 40; n < 52; n++) {
      const text = front + print(secretKey(n)) + back;
      const v = plain();
      const out = mask(text, v);
      assert.ok(out.startsWith(front) && out.endsWith(back) && out.length < front.length + back.length + 45, out);
      assert.equal(M.restoreText(out, v), text);
    }
  }
});

test('many keys in one text are all found, in every notation', () => {
  const keys = Array.from({ length: 24 }, (_, n) => secretKey(60 + n));
  const printed = { ...Object.fromEntries(Object.entries(PRINTED).map(([name, print]) => [name, (b) => print(b).replace(/[«»]/g, '')])), 'a value in front': (b) => JSON.stringify([2, ...b]), 'nine in front': (b) => JSON.stringify([9, 8, 7, 6, 5, 4, 3, 2, 1, ...b]), 'rows without a comma at the end': (b) => parts([...b], 8).map((r) => r.join(',')).join('\n'), 'xxd, eight in front': (b) => xxd(Buffer.concat([Buffer.alloc(8, 7), b])).replace(/[«»]/g, ''), base58: W.b58encode, hex: hexOf };
  for (const [name, print] of Object.entries(printed)) {
    for (const glue of ['\n', '\n\n', ',\n', 'diff']) {
      const text = glue === 'diff' ? keys.map((k, i) => print(k).replace(/^/gm, i % 2 ? '+' : '-')).join('\n') : keys.map(print).join(glue);
      const v = plain();
      const out = mask(text, v);
      assert.equal(out.match(/OBERIG_SECRET/g).length, keys.length, `${name}: ${out.slice(0, 900)}`);
      assert.equal(M.restoreText(out, v), text);
    }
  }
});

test('a value may begin with any character that its notation has', () => {
  const find = (re, show) => { let n = 1; while (!re.test(show(digest(`oberig test key ${n}`)))) n++; return secretKey(n); };
  const base64 = find(/^0x/i, (seed) => seed.toString('base64')).toString('base64');
  masks(`k: ${base64}`, `k: ${S1}`, base64);
  for (const key of [find(/^[\x80-\xff]/, (seed) => seed.toString('latin1')), find(/^[a-z]/, (seed) => seed.toString('latin1'))]) {
    const seed = repr(key.subarray(0, 32));
    for (const text of [`seed = b'${seed}'`, `{"private_key": b'${seed}'}`]) masks(text, text.replace(seed, () => S1), seed);
  }
});

test('"+", "-" and "/" in front of a line are marks or a part of base64, and both are tried', () => {
  let n = 100;
  while (!/^[+/]/.test(secretKey(n).toString('base64'))) n++;
  const long = hexOf(digest('a long')) + hexOf(digest('line'));
  for (const key of [secretKey(n), secretKey(53)]) {
    for (const value of [key.toString('base64'), key.toString('base64url'), idJson(key).toString('base64')]) {
      for (const front of ['', '+', '-', '//', '12-', 'k8s/id.b64-12-', `${long}\n`, `+${long}\n+`, `10:${long}\n11-`]) masks(front + value, front + S1, value);
    }
    const lines = idJson(key).toString('base64').match(/.{1,76}/g);
    for (const mark of ['+', '-', '//']) masks(lines.map((l) => mark + l).join('\n'), mark + S1, lines.map((l, i) => (i ? mark : '') + l).join('\n'));
  }
});

test('a head that logs put in front of every line does not hide a key', () => {
  const key = secretKey(54);
  const time = (i) => String(10 + i).padStart(2, '0');
  const heads = {
    'docker compose': () => 'api-1  | ', 'docker compose, coloured': () => '\x1b[36mapi-1  | \x1b[0m', 'kubectl --prefix': () => '[pod/api-7d9f8c6b5-x2x4q/api] ', pm2: () => '0|api      | ', turbo: () => 'web:dev: ',
    journalctl: (i) => `Dec 20 21:00:${time(i)} box node[4821]: `, 'docker -t': (i) => `2026-12-20T21:00:${time(i)}.123456789Z `, 'Go log': (i) => `2026/12/20 21:00:${time(i)} `,
  };
  const values = [util.inspect(new Uint8Array(key)), JSON.stringify([...key], null, 2), idJson(key).toString('base64').replace(/.{76}/g, '$&\n'), xxd(key).replace(/[«»]/g, ''), PRINTED['xxd -g 4'](key).replace(/[«»]/g, '')];
  for (const [name, head] of Object.entries(heads)) {
    for (const value of values) {
      const text = `starting\n${value}\nready`.split('\n').map((l, i) => head(i) + l).join('\n');
      for (const write of [(s) => s, (s) => JSON.stringify({ output: s, metadata: { exit_code: 0 } })]) {
        const v = plain();
        const out = mask(write(text), v);
        assert.ok(out.match(/OBERIG_SECRET/g).length === 1 && out.length < write(text).length - 120, `${name}: ${out.slice(0, 400)}`);
        assert.equal(M.restoreText(out, v), write(text));
      }
    }
  }
});

test('base64 in lines narrower than 48 characters is read, as base64 -w 32 and fold make them', () => {
  const key = secretKey(55);
  for (const value of [key.toString('base64'), idJson(key).toString('base64')]) {
    for (const width of [16, 24, 32, 40, 44]) {
      const lines = value.match(new RegExp(`.{1,${width}}`, 'g')).join('\n');
      masks(`$ base64 -w ${width} id.json\n${lines}\n$ `, `$ base64 -w ${width} id.json\n${S1}\n$ `, lines);
    }
  }
});

/** A seed phrase as a wallet makes one, from entropy that nobody uses: 12 to 24 words, the last of them with its checksum. */
function phraseOf(n, size = 12) {
  const entropy = digest(`oberig test phrase ${n}`).subarray(0, size * 4 / 3);
  const check = size / 3;
  let bits = (BigInt(`0x${hexOf(entropy)}`) << BigInt(check)) | BigInt(digest(entropy)[0] >> (8 - check));
  const words = [];
  for (let i = 0; i < size; i++) { words.unshift(M.BIP39[Number(bits & 2047n)]); bits >>= 11n; }
  return words;
}

test('a seed phrase is masked in any layout and under any name, because its last word is a checksum', () => {
  assert.equal(M.BIP39.length, 2048);
  for (const size of [12, 15, 18, 21, 24]) {
    const words = phraseOf(size, size);
    const layouts = [
      ['', words.join(' '), ''], ['My wallet: ', words.join(' '), '.'], ['WALLET_PASSPHRASE="', words.join(' '), '"'], ['const wallet = Wallet.fromMnemonic("', words.join(' '), '");'],
      ['const seed = bip39.mnemonicToSeedSync("', words.join(' '), '", "");'], ['Recovery phrase:\n1. ', words.map((w, i) => `${i ? `${i + 1}. ` : ''}${w}`).join('\n'), '\n'],
      ['{"words":["', words.join('", "'), '"]}'], ['[\n  "', words.join('",\n  "'), '"\n]'], ['Words:\n', words.join('\n'), '\nDone.'],
      ['     1\u2192', words.map((w, i) => `${i ? `${String(i + 1).padStart(6)}\u2192` : ''}${w}`).join('\n'), ''], [' 1 ', words.map((w, i) => `${i ? `${String(i + 1).padStart(2)} ` : ''}${w.padEnd(9)}`).join('').trimEnd(), ''],
      ['Your phrase:\n 1. ', words.map((w, i) => `${i ? `${i % 4 ? '   ' : '\n'}${String(i + 1).padStart(2)}. ` : ''}${w}`).join(''), '\n'], // in columns
    ];
    for (const [before, value, after] of layouts) {
      const inFile = value.replace(/\n +\d+\u2192/g, '\n'); // the line numbers of a file tool do not come back
      masks(before + value + after, before + S1 + after, inFile);
      const json = JSON.stringify(before + value + after);
      masks(json, JSON.stringify(before).slice(0, -1) + S1 + JSON.stringify(after).slice(1), JSON.stringify(inFile).slice(1, -1));
    }
  }
  const words = phraseOf(1);
  const block = { type: 'tool_use', id: 'toolu_1', name: 'import_wallet', input: { mnemonic: words, tags: ['a', 'b'] } }; // a real list of words
  const v = plain();
  const out = M.maskDeep(block, cfg, v, M.newReport());
  assert.deepEqual(out.input, { mnemonic: S1, tags: ['a', 'b'] });
  assert.deepEqual(M.restoreDeep(out, v), block);
  const list = Array.from({ length: 200 }, (_, n) => phraseOf(n + 2).join(' ')).join('\n'); // a file of wallets
  assert.equal(mask(list).match(/OBERIG_SECRET/g).length, 200);
  for (let n = 0; n < 40; n++) { // words of a label in front, with the same gap: one row in 16 fits by accident, and the phrase still goes as a whole
    const label = mask(`keep this safe ${phraseOf(100 + n, n % 2 ? 24 : 12).join(' ')} here`);
    assert.match(label, /^(?:keep (?:this (?:safe )?)?)?\[\[OBERIG_SECRET_1\]\] here$/);
  }
  // A page full of rows of such words stops the search in its own text, not in the next one.
  const junk = Array.from({ length: 14000 }, (_, n) => M.BIP39[digest(`junk ${n}`).readUInt16BE(0) % 2048]).join(' ');
  const body = { messages: [{ role: 'user', content: [{ type: 'tool_result', tool_use_id: 'a', content: junk }, { type: 'tool_result', tool_use_id: 'b', content: `keep this safe ${words.join(' ')}` }] }] };
  assert.match(M.maskDeep(body, cfg, plain(), M.newReport()).messages[0].content[1].content, /^(?:keep (?:this (?:safe )?)?)?\[\[OBERIG_SECRET_\d+\]\]$/);
  stays([...words.slice(0, 11), M.BIP39[M.BIP39.indexOf(words[11]) ^ 1]].join(' ')); // the checksum does not fit
  stays(M.BIP39.slice(0, 600).join('\n')); // the list itself, in its order
  stays(JSON.stringify(M.BIP39.slice(600, 1200)));
  stays(`${words.slice(0, 6).join(' ')}\n${words.slice(6).join(', ')}`); // two rows that stand apart in other ways
});

test('cloud keys, config files in lower case, and keys with a shape of their own are masked', () => {
  const pick = (seed, size, chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789') => Array.from(digest(seed), (b) => chars[b % chars.length]).join('').repeat(3).slice(0, size);
  const awsId = ['AK', 'IA', pick('aws id', 16, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')].join('');
  const awsSecret = pick('aws secret', 40);
  const session = pick('aws session', 80);
  masks(`[default]\naws_access_key_id = ${awsId}\naws_secret_access_key = ${awsSecret}\nregion = us-east-1\n`, '[default]\naws_access_key_id = [[OBERIG_SECRET_1]]\naws_secret_access_key = [[OBERIG_SECRET_2]]\nregion = us-east-1\n');
  masks(JSON.stringify({ Credentials: { AccessKeyId: awsId, SecretAccessKey: awsSecret, SessionToken: session } }), '{"Credentials":{"AccessKeyId":"[[OBERIG_SECRET_1]]","SecretAccessKey":"[[OBERIG_SECRET_2]]","SessionToken":"[[OBERIG_SECRET_3]]"}}');
  const value = digest('value').toString('hex').slice(0, 20);
  for (const text of [`rpc:\n  helius_api_key: ${uuid}\n`, `+access_token = ${value}`, `  - api_key: ${value} # devnet`, `const helius = new Helius("${uuid}");`, `My Helius API key is ${uuid}, use it.`]) {
    const secret = text.includes(uuid) ? uuid : value;
    masks(text, text.replace(secret, S1), secret);
  }
  for (const secret of [['npm', pick('npm', 36)].join('_'), ['whsec', pick('webhook', 32)].join('_'), `${String(digest('bot').readUInt32BE(0)).padStart(10, '1')}:AA${pick('telegram', 33)}`]) {
    masks(`token: ${secret}`, `token: ${S1}`, secret);
  }
  for (const text of ['api_key = get_key(user)', 'token = response_token', 'exports.AUTH_TOKEN = AUTH_TOKEN', 'password: str', 'api_key = settings.helius_key', 'access_token: ${{ secrets.ACCESS_TOKEN }}', `helius webhook ${uuid} was created`, `token: ${address(9)}`, 'secret_key = [1, 2, 3]']) stays(text);
});

test('after twelve thousand candidates in one request the rest is masked without a test', () => {
  const list = Array.from({ length: 12050 }, (_, n) => W.b58encode(Buffer.concat([digest(`first half ${n}`), digest(`second half ${n}`)])));
  const report = M.newReport();
  const key = W.b58encode(secretKey(35));
  const text = [...list, key].join(' ');
  const v = plain();
  const out = M.maskText(text, cfg, v, report);
  assert.ok(!out.includes(key));
  assert.equal(report.total, 51);
  assert.equal(M.restoreText(out, v), text);
  assert.equal(M.maskText(text, cfg, plain(), M.newReport({ whole: Infinity })), [...list, S1].join(' '), 'without a limit only the key goes');
});

// ---- RPC addresses ----

test('the key inside an RPC address is masked, and the host stays readable', () => {
  const key = digest('alchemy').toString('base64url').slice(0, 32);
  for (const [address_, secret] of [
    [`https://mainnet.helius-rpc.com/?api-key=${uuid}`, uuid], [`wss://mainnet.helius-rpc.com/?api-key=${uuid}&x=1`, uuid], [`https://api.helius.xyz/v0/addresses/${address(1)}/transactions?limit=5&api-key=${uuid}`, uuid],
    [`https://cool-name.solana-mainnet.quiknode.pro/${hex40}/`, hex40], [`wss://cool-name.solana-devnet.quiknode.pro:8443/${hex40}`, hex40], [`https:\\/\\/cool-name.quiknode.pro\\/${hex40}\\/`, hex40],
    [`https://mine.mainnet.rpcpool.com/${uuid}`, uuid], [`https://mine.rpcpool.com/${hex40}/health`, hex40],
    [`https://solana-mainnet.g.alchemy.com/v2/${key}`, key], [`https://solana-mainnet.core.chainstack.com/${hex40}`, hex40], [`https://rpc.ankr.com/solana/${hex40}`, hex40],
    [`https://rpc.example/?apikey=${hex40}`, hex40], [`https://rpc.example/?a=1&api_key=${hex40}#x`, hex40], [`https://rpc.example/?apiKey=${hex40}`, hex40], [`https://rpc.example/?token=${hex40}`, hex40],
    [`{"url":"https://rpc.example/?a=1\\u0026api-key=${uuid}"}`, uuid], [`curl -G https://mainnet.helius-rpc.com -d api-key=${uuid}`, uuid], [`curl -H "x-token: ${hex40}" https://rpc.example`, hex40],
    [`HELIUS_API_KEY_URL=https://mainnet.helius-rpc.com/?api-key=${uuid}`, uuid],
  ]) masks(address_, address_.replace(secret, S1), secret);
});

test('public RPC addresses, placeholders and mint addresses stay', () => {
  for (const text of [
    'https://api.mainnet.solana.com', 'https://api.mainnet-beta.solana.com/', 'https://solana-rpc.publicnode.com', 'https://rpc.ankr.com/solana', 'https://docs-demo.solana-mainnet.quiknode.pro/', 'https://solana-mainnet.g.alchemy.com/v2/demo',
    'https://mainnet.helius-rpc.com/?api-key=YOUR_API_KEY', 'https://mainnet.helius-rpc.com/?api-key=<api-key>', 'https://mainnet.helius-rpc.com/?api-key=${HELIUS_API_KEY}', '`https://mainnet.helius-rpc.com/?api-key=${process.env.HELIUS_API_KEY}`',
    'https://your-endpoint-name.solana-mainnet.quiknode.pro/your-auth-token/', 'https://docs.chainstack.com/reference/solana-getblock-2026', 'https://www.ankr.com/blog/solana-rpc-guide-2026/', 'https://getblock.io/blog/solana-breakpoint-2026-recap/',
    `https://rpc.example/holders?token=${address(2)}`, `https://explorer.solana.com/address/${address(2)}?cluster=devnet`, 'client = Client(api_key=settings.helius_key_v2)',
  ]) stays(text);
});

// ---- names, values and what only looks like one ----

test('shell syntax is not a secret', () => {
  for (const text of [
    'OPENAI_API_KEY="${OPENAI_API_KEY#\\"}"', 'OPENAI_API_KEY="${OPENAI_API_KEY%\\"}"', 'TOKEN=${TOKEN%%:*}', 'echo "${TOKEN##*/}"', '${API_KEY:-default}', 'run --key "${API_KEY:-default}" --x', 'API_KEY=${API_KEY:-development}', '${API_KEY:=unset_value}',
    '${API_KEY:?please set it}', '${API_KEY:+--key=$API_KEY}', '${TOKEN:0:12345678}', '${API_KEY//\\"/}', '${#API_KEY}', 'if [ -z "${API_KEY:-}" ]; then', 'API_KEY=$(security find-generic-password -w)', 'API_KEY=`pass show openai`', 'API_KEY=$OPENAI_API_KEY', 'API_KEY=%OPENAI_API_KEY%',
    '- API_KEY=${API_KEY}\\n      - NEXT=1', 'API_KEY: ${{ secrets.OPENAI_API_KEY }}', 'API_KEY = os.getenv("OPENAI_API_KEY")', 'API_KEY: z.string().min(1)', 'const SECRET_KEY = loadKeypair(path);', 'const API_KEY: string = process.env.API_KEY!;', 'BOT_TOKEN=<telegram bot token>',
  ]) stays(text);
});

test('real NAME=value lines are still found, also next to shell syntax and inside JSON', () => {
  const value = digest('value').toString('hex').slice(0, 16);
  for (const text of [
    `API_KEY=${value}`, `export OPENAI_API_KEY='${value}'`, `API_KEY = "${value}"`, `API_KEY: ${value}`, `docker run -e API_KEY=${value} app`, `{"JWT_SECRET": "${value}"}`, `$env:API_KEY = "${value}"`, `API_KEY=${'${PREFIX}'}\nDB_PASSWORD=${value}`,
    `const API_KEY: string = '${value}';`, `pub const API_KEY: &str = "${value}";`, `private apiKey: string = "${value}";`, `os.environ["HELIUS_API_KEY"] = "${value}"`,
    `\${DB_PASSWORD:-${value}}`, `DB_PASSWORD=\${DB_PASSWORD:-${value}}`, `{"file":"A=1\\nAPI_KEY=${value}\\nPORT=3000\\n"}`, `{"file":"API_KEY=\\"${value}\\"\\nB=2"}`, `{"body":"{\\"password\\":\\"${value}\\"}"}`, `A_KEY=abc\nB_KEY=${value}`,
  ]) masks(text, text.replace(value, S1), value);
  for (const word of ['correcthorse', '$ecret1234', 'pa$$w0rd!x', 'abc()12345', 'Tr0ub4dor\\night77']) masks(`DB_PASSWORD=${word}`, `DB_PASSWORD=${S1}`, word);
  const long = digest('long').toString('hex').repeat(40);
  for (const text of [`GOOGLE_CREDENTIALS=${long}\nX=1`, `https://rpc.example/?api-key=${long}&x=1`, `x-api-key: ${long}`, `{"apiKey": "${long}"}`]) masks(text, text.replace(long, S1), long); // to its end
});

test('an empty value does not swallow the next line, and addresses under public names stay', () => {
  stays('HELIUS_API_KEY=\nSOLANA_RPC_URL=https://api.mainnet.solana.com\nANCHOR_WALLET=~/.config/solana/id.json\n');
  const a = address(3);
  for (const text of [`TOKEN_MINT=${a}`, `USDC_TOKEN_MINT="${a}"`, `const TOKEN_2022 = '${a}';`, `PUBLIC_KEY=${a}`, `TOKEN=${W.b58encode(signature(1))}`, 'export const TOKEN_PROGRAM_ID: PublicKey = new PublicKey(id);', 'DB_PASSWORD_FILE=/run/secrets/db_password', 'WALLET_KEY=./keys/id.json', 'TOKEN_URL=https://auth.example.com/oauth/token']) stays(text);
  masks(`PRIVATE_KEY=${a}`, `PRIVATE_KEY=${S1}`, a); // the name says it: a seed, not an address
});

test('every rule works right after an escaped line break', () => {
  const email = ['ana.k', 'mailbox.org'].join('@');
  for (const value of [fake.openai(), fake.github(), fake.aws(), email, '+387 61 234 567', 'Project Falcon']) {
    const v = plain();
    const out = mask(JSON.stringify({ log: `found:\n${value}\nend` }), v);
    assert.match(out, /^\{"log":"found:\\n\[\[OBERIG_[A-Z]+_1\]\]\\nend"\}$/);
    assert.equal([...v.byToken.values()][0], value);
  }
});

test('a password stays masked after the model has used it somewhere else', () => {
  const pass = ['Tr0ub', '4dor', '-77'].join('');
  const v = plain();
  assert.equal(mask(`DB_PASSWORD=${pass}`, v), `DB_PASSWORD=${S1}`);
  const answer = M.restoreText(`I found the password ${S1}. Run: mysql -p${S1} app`, v);
  assert.equal(mask(answer, v), `I found the password ${S1}. Run: mysql -p${S1} app`);
  assert.equal(mask(`first ${fake.github()} and ${pass}`, v), `first [[OBERIG_SECRET_2]] and ${S1}`);
  assert.equal(mask(`psql -W ${pass}\nDB_PASSWORD=${pass}`), `psql -W ${S1}\nDB_PASSWORD=${S1}`); // further up in the same text
  // A value that is an ordinary word is not looked for elsewhere.
  const w = plain();
  assert.equal(mask('DB_PASSWORD=postgres\nimage: postgres:16', w), `DB_PASSWORD=${S1}\nimage: postgres:16`);
});

test('the seed phrase that solana-keygen prints is masked', () => {
  const words = 'able above accident across action address adjust advice again agent airport album'; // twelve words, not a wallet
  for (const label of ['Save this seed phrase to recover your new keypair:', 'Save this seed phrase and your BIP39 passphrase to recover your new keypair:']) {
    masks(`pubkey: ${address(4)}\n=====\n${label}\n${words}\n=====\n`, `pubkey: ${address(4)}\n=====\n${label}\n${S1}\n=====\n`, words);
    masks(`${label}\\n${words}\\n===`, `${label}\\n${S1}\\n===`, words);
  }
  masks(`MNEMONIC="${words}"`, `MNEMONIC="${S1}"`, words);
  stays('Never share your seed phrase.\nThe wallet does not ask for it, and neither does anybody else who wants to help you.');
});

test('attached documents and tool inputs are masked under every name', () => {
  const v = plain();
  const gh = fake.github();
  const out = M.maskDeep({ messages: [
    { role: 'user', content: [{ type: 'document', source: { type: 'text', media_type: 'text/plain', data: `token ${gh}` } }] },
    { role: 'assistant', content: [{ type: 'tool_use', id: 'toolu_1', name: 'x', input: { data: gh, id: gh, name: [gh], metadata: { type: gh }, password: 'hunter2hunter2', mint: address(5) } }] },
  ] }, cfg, v, M.newReport());
  assert.equal(out.messages[0].content[0].source.data, `token ${S1}`);
  assert.deepEqual(out.messages[1].content[0].input, { data: S1, id: S1, name: [S1], metadata: { type: S1 }, password: '[[OBERIG_SECRET_2]]', mint: address(5) });
  assert.equal(out.messages[1].content[0].id, 'toolu_1');
});

test('token amounts and balances are not credit cards, under any name', () => {
  stays('{"amount":"4638033372952153","decimals":6},{"lamports": 375960479605067},{"preBalances":[4123456789012,5397742354991]}');
  stays('{"otherAmountThreshold":"4111111111111111","reserves":["4111111111111111","5555555555554444"],"tvl":"4012888888881881","feeGrowthGlobalA":"5105105105105100"}');
  stays('Program log: amount_in=4111111111111111 amount_out=5555555555554444');
  for (const card of ['4111 1111 1111 1111', '4111111111111111', '3782 822463 10005', '5555-5555-5555-4444']) assert.equal(mask(`card ${card}`), 'card [[OBERIG_CARD_1]]');
  for (const text of ['cc_number=4111111111111111', 'Visa: 4111111111111111', '4111111111111111 exp 12/27', '4111 1111 1111 1111']) assert.match(mask(text), /\[\[OBERIG_CARD_1\]\]/, text); // a word says so, or the groups do
});

test('a text with thousands of names and values does not make every later text slow to search', () => {
  const v = plain();
  mask(Array.from({ length: 3000 }, (_, n) => `DB_PASSWORD_${n}=${digest(`pw ${n}`).toString('base64url').slice(0, 20)}`).join('\n'), v);
  assert.ok(v.known.size <= 1000, `${v.known.size} values are looked for in every text of every request`);
});

// ---- speed ----

test('no input makes the check slow', () => {
  // Each of these took seconds to minutes, or grew with the square of its length, at some point.
  const run = 'ABCDEFGHJKLMNPQRSTUV';
  const key = JSON.stringify([...secretKey(11)]);
  const numbered = Array.from({ length: 1000 }, (_, n) => JSON.stringify([...secretKey(100 + n)], null, 1)).join('\n').split('\n').map((l, i) => `${i}: ${l}`).join('\n');
  const inputs = [
    numbered,
    '%20'.repeat(100000), 'a.'.repeat(150000), crypto.randomBytes(220000).toString('base64url'), 'KEY_'.repeat(75000), 'KEY=$A__'.repeat(37000) + '!', 'KEY=${KEY='.repeat(30000), 'KEY=a\\n'.repeat(43000), `x${'\t'.repeat(300000)}${run}`, (run + '\n').repeat(15000), (run + ' '.repeat(480)).repeat(600),
    ...['12 ', '"12",', '- 12\n', 'ae ', '0xae, ', '\\x41', '%41', 'ae 123 ', '1/*', '1 //1 ', '1 #', '"0":1,', '12,\\n', '00000000: ae\n', '\x1b[33m12\x1b[39m, ', '\x1b]8;;', 'seed ', 'seed: 1, ', "'\\x41'", '"seed":["'].map((unit) => unit.repeat(400000 / unit.length)),
    ...[(n) => `${address(n)}seed=${'hexhexhex('.repeat(10)}X`, (n) => `seed=${`${'\\'.repeat(11)}n`.repeat(9)}X ${address(n)}\n`, (n) => `seed${'1'.repeat(100)}a ${address(n)}\n`, (n) => `${signature(n).toString('base64')}\n`, (n) => `/${signature(n).toString('hex').slice(0, 60)}aZ`].map((unit) => Array.from({ length: 2500 }, (_, n) => unit(n)).join('')),
    '12,'.repeat(100000), `12,${' '.repeat(300000)}34,`, (Array(64).fill(7).join(',') + ';').repeat(2300), key.replace(',', `,${'\n'.repeat(300000)}`), '.quiknode.pro/a'.repeat(20000), Array.from({ length: 100000 }, (_, n) => digest(`line ${n}`).toString('hex')).join('\n'), '\\'.repeat(300000),
  ];
  for (const text of inputs) {
    const t = process.hrtime.bigint();
    mask(text);
    const ms = Number(process.hrtime.bigint() - t) / 1e6;
    assert.ok(ms < 3000 + text.length / 1000, `${ms.toFixed(0)} ms for ${JSON.stringify(text.slice(0, 40))}`);
  }
});

test('a value of many megabytes does not break the check', () => {
  const long = 'a1'.repeat(9e6); // the pattern engine used to run out of stack here, and the request failed
  for (const text of [`Bearer ${long}`, `API_KEY=${long}\nX=1`, `12,${' '.repeat(18e6)}34,`]) assert.equal(typeof mask(text), 'string');
  masks(`API_KEY=${long}\nX=1`, `API_KEY=${S1}\nX=1`, long);
});

// ---- streamed answers ----

test('placeholders that arrive in pieces are put back in the reasoning too, and text before a tool call stays before it', () => {
  const v = plain();
  const { token } = v.tokenFor('SECRET', 'hunter2-hunter2');
  const restore = S.openaiRestorer(v);
  const send = (delta, finish = null) => restore({ choices: [{ index: 0, delta, finish_reason: finish }] }).choices[0].delta;
  for (const field of ['reasoning_content', 'reasoning']) {
    const parts = [send({ [field]: `the key is ${token.slice(0, 9)}` }), send({ [field]: token.slice(9) + ' and [' }), send({ content: 'ok' })];
    assert.equal(parts.map((d) => d[field] || '').join(''), 'the key is hunter2-hunter2 and [', field);
  }
  const a = send({ content: 'run this [' });
  const b = send({ tool_calls: [{ index: 0, function: { name: 'sh', arguments: '{"a":1}' } }] });
  const c = send({}, 'tool_calls');
  assert.deepEqual([a.content, b.content, c.content], ['run this ', '[', undefined]);
});

test('a placeholder cannot be guessed, and comes back whole from a stream cut anywhere', () => {
  const key = fake.github();
  const v = new M.Vault();
  const out = M.maskText(`token ${key}`, cfg, v, M.newReport());
  const token = out.slice('token '.length);
  assert.match(token, /^\[\[OBERIG_SECRET_1_[A-HJ-NP-Z2-9]{6}\]\]$/);
  assert.notEqual(M.maskText(`token ${key}`, cfg, new M.Vault(), M.newReport()), out);
  assert.equal(M.maskText(`token ${key}`, cfg, v, M.newReport()), out, 'the same value keeps its placeholder');
  for (const guess of ['[[OBERIG_SECRET_1]]', token.replace(/.]]$/, '1]]'), token.toLowerCase()]) assert.equal(M.restoreText(guess, v), guess);
  const text = `a ${token} b "${token}" [[c]] ${token}`;
  for (let size = 1; size <= token.length + 1; size++) {
    const r = new M.StreamRestorer(v);
    let got = '';
    for (let i = 0; i < text.length; i += size) got += r.push(text.slice(i, i + size));
    assert.equal(got + r.flush(), text.split(token).join(key), `pieces of ${size}`);
  }
});
