'use strict';
// Scrub on a sample Claude Code JSONL transcript.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { scrubPath, createContext, scrubText, scrubContent } = require('../src/scrub.js');
const K = require('../src/solana/keys.js');
const W = require('../src/solana/wire.js');
const { fake } = require('./helpers.js');

function sampleTranscript() {
  const gh = fake.github();
  const lines = [
    { type: 'user', cwd: 'C:\\Users\\mirela\\code\\shop', sessionId: 'a1', message: { role: 'user', content: 'deploy with token ' + gh } },
    { type: 'assistant', cwd: '/Users/mirela/code/shop', message: { role: 'assistant', content: [{ type: 'tool_use', id: 'toolu_1', name: 'Bash', input: { command: 'cat /home/mirela/.ssh/config && ssh build@ci-runner.internal' } }] } },
    { type: 'user', message: { role: 'user', content: [{ type: 'tool_result', tool_use_id: 'toolu_1', content: 'Host 192.168.1.20\nUser mirela\nmail mirela.k@mailbox.org, phone +387 61 234 567' }] } },
  ];
  return { gh, text: lines.map((l) => JSON.stringify(l)).join('\n') + '\n' };
}

test('scrub masks paths, users, hosts, emails, phones and secrets in a Claude Code JSONL', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'oberig-scrub-'));
  try {
    const src = path.join(dir, 'traces');
    fs.mkdirSync(path.join(src, 'C--Users-mirela-code-shop'), { recursive: true });
    const { gh, text } = sampleTranscript();
    const file = path.join(src, 'C--Users-mirela-code-shop', 'session.jsonl');
    fs.writeFileSync(file, text);
    fs.writeFileSync(path.join(src, 'blob.bin'), Buffer.from([0, 1, 2, 3]));

    const s = scrubPath(src, { username: 'nobody-here', hostname: 'devbox-77' });
    assert.equal(fs.readFileSync(file, 'utf8'), text, 'original unchanged');
    assert.equal(s.files, 1);
    assert.equal(s.skipped.length, 1);
    const outFile = s.written[0];
    assert.ok(!outFile.toLowerCase().includes('mirela'), 'folder names are scrubbed too');
    const out = fs.readFileSync(outFile, 'utf8');
    for (const bad of ['mirela', gh, 'mailbox.org', '192.168.1.20', 'ci-runner.internal', '+387 61 234 567']) assert.ok(!out.includes(bad), `leaked: ${bad}`);
    const rows = out.trim().split('\n').map((l) => JSON.parse(l)); // still valid JSONL
    assert.equal(rows[0].cwd, '~\\code\\shop');
    assert.equal(rows[1].cwd, '~/code/shop');
    assert.match(rows[0].message.content, /\[\[OBERIG_SECRET_1\]\]/);
    assert.match(rows[2].message.content[0].content, /User \[\[OBERIG_USER_1\]\]/);
    assert.equal(rows[1].message.content[0].name, 'Bash');
    assert.ok(s.counts.PATH >= 3 && s.counts.USER >= 1 && s.counts.HOST >= 1 && s.counts.EMAIL >= 1 && s.counts.PHONE === 1 && s.counts.SECRET === 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('scrub refuses an output inside the input folder', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'oberig-scrub-'));
  try {
    fs.writeFileSync(path.join(dir, 'a.txt'), 'hello');
    assert.throws(() => scrubPath(dir, { out: path.join(dir, 'inside') }), /outside the input/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('scrubText handles the current machine name and user', () => {
  const ctx = createContext({ username: 'korra', hostname: 'korra-laptop' });
  const out = scrubText('korra@korra-laptop:~$ ls /Users/korra/Desktop', ctx);
  assert.ok(!/korra/i.test(out), out);
});

/** A valid Solana secret key that nobody uses, made here so that none stands in this file. */
function solanaKey(n) {
  const seed = crypto.createHash('sha256').update(`oberig scrub test ${n}`).digest();
  return Buffer.concat([seed, K.publicKey(seed)]);
}

test('scrub masks Solana keys in keypair files, traces and notes, and leaves signatures and addresses', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'oberig-scrub-'));
  try {
    const src = path.join(dir, 'traces');
    fs.mkdirSync(src);
    const key = solanaKey(1);
    const other = solanaKey(2);
    const signature = crypto.sign(null, Buffer.from('a transaction'), crypto.generateKeyPairSync('ed25519').privateKey);
    const address = W.b58encode(key.subarray(32));
    const pretty = JSON.stringify([...key], null, 2);
    const numbered = pretty.split('\n').map((l, i) => `${i + 1}\t${l}`).join('\n');
    const files = {
      'id.json': JSON.stringify([...key]),
      'pretty.json': pretty + '\n',
      'wallets.json': JSON.stringify({ main: { secretKey: [...key], address }, old: new Uint8Array(other), bytes: [...signature] }, null, 2) + '\n',
      'trace.jsonl': [
        { type: 'assistant', message: { content: [{ type: 'tool_use', id: 't', name: 'sign', input: { secretKey: [...key] } }] } },
        { type: 'user', message: { content: [{ type: 'tool_result', tool_use_id: 't', content: numbered }] } },
        { type: 'user', message: { content: `sent ${W.b58encode(signature)} with ${W.b58encode(other)}` } },
      ].map((l) => JSON.stringify(l)).join('\n') + '\n',
      'notes.txt': `exported: ${W.b58encode(key)}\nhex: ${key.toString('hex')}\ntx: ${W.b58encode(signature)}\n${pretty}\n`,
    };
    for (const [name, text] of Object.entries(files)) fs.writeFileSync(path.join(src, name), text);
    const s = scrubPath(src, { username: null, hostname: null });
    const read = (name) => fs.readFileSync(path.join(s.output, name), 'utf8');
    const S1 = /^\[\[OBERIG_SECRET_\d+\]\]$/;
    assert.match(JSON.parse(read('id.json')), S1);
    assert.match(JSON.parse(read('pretty.json')), S1);
    const wallets = JSON.parse(read('wallets.json'));
    assert.match(wallets.main.secretKey, S1);
    assert.match(wallets.old, S1);
    assert.equal(wallets.main.address, address);
    assert.deepEqual(wallets.bytes, [...signature], 'the bytes of a signature stay');
    const rows = read('trace.jsonl').trim().split('\n').map((l) => JSON.parse(l));
    assert.match(rows[0].message.content[0].input.secretKey, S1);
    assert.match(rows[1].message.content[0].content, /^1\t\[\[OBERIG_SECRET_\d+\]\]$/);
    assert.match(rows[2].message.content, new RegExp(`^sent ${W.b58encode(signature)} with \\[\\[OBERIG_SECRET_\\d+\\]\\]$`));
    assert.match(read('notes.txt'), new RegExp(`^exported: \\[\\[OBERIG_SECRET_\\d+\\]\\]\\nhex: \\[\\[OBERIG_SECRET_\\d+\\]\\]\\ntx: ${W.b58encode(signature)}\\n\\[\\[OBERIG_SECRET_\\d+\\]\\]\\n$`));
    assert.equal(s.counts.SECRET, 10);
    for (const [name, text] of Object.entries(files)) assert.equal(fs.readFileSync(path.join(src, name), 'utf8'), text, 'original unchanged');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('scrub masks the values of secret names in a JSON config', () => {
  const ctx = createContext({ username: null, hostname: null });
  const config = { user: 'app', password: 'hunter2hunter2', env: { DB_PASSWORD: 'Tr0ub' + '4dor-77', TOKEN_MINT: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', LOG: 'debug' } };
  const out = JSON.parse(scrubContent(JSON.stringify(config), '.json', ctx));
  assert.deepEqual(out, { user: 'app', password: '[[OBERIG_SECRET_1]]', env: { DB_PASSWORD: '[[OBERIG_SECRET_2]]', TOKEN_MINT: config.env.TOKEN_MINT, LOG: 'debug' } });
});

test('scrub changes nothing else in JSON: not the layout, not an amount that JSON.parse would round', () => {
  const ctx = () => createContext({ username: null, hostname: null });
  const key = [...solanaKey(3)];
  const file = `{\n   "lamports" : 18446744073709551615, "price": 1.0,\n   "wallet": {"secretKey": ${JSON.stringify(key, null, 1)}, "data": [2, ${key.join(', ')}]},\n   "path": "C:\\\\Users\\\\mirela\\\\x", "e": 1e3 }\n\n`;
  const want = file.replace(JSON.stringify(key, null, 1), '"[[OBERIG_SECRET_1]]"').replace(`[2, ${key.join(', ')}]`, '"[[OBERIG_SECRET_2]]"').replace('C:\\\\Users\\\\mirela', '~');
  assert.equal(scrubContent(file, '.json', ctx()), want);
  const lines = `{"n": 12345678901234567890}\nnot JSON [${key.join(',')}]\n\n[${key.join(',')}]\n`;
  assert.equal(scrubContent(lines, '.jsonl', ctx()), '{"n": 12345678901234567890}\nnot JSON [[OBERIG_SECRET_1]]\n\n"[[OBERIG_SECRET_2]]"\n');
});

test('scrub finds a key in any notation, a seed by its name, and tests every candidate', () => {
  const ctx = createContext({ username: null, hostname: null });
  const key = solanaKey(4);
  const seed = key.subarray(0, 32);
  const hex = key.toString('hex');
  const dump = hex.match(/.{32}/g).map((l, i) => `${(i * 16).toString(16).padStart(8, '0')}: ${l.match(/.{4}/g).join(' ')}  ................`).join('\n');
  for (const text of [`[${[...key].join(' ')}]`, `key:\n  - ${[...key].join('\n  - ')}`, key.toString('base64'), dump, `seed: ${W.b58encode(seed)}`]) {
    const out = scrubText(`it is\n${text}\n`, ctx);
    assert.match(out, /\[\[OBERIG_SECRET_\d+\]\]/);
    assert.ok(out.length < 60, out);
  }
  const config = JSON.parse(scrubContent(JSON.stringify({ seed: [...seed], AUTHORITY_KEY: W.b58encode(key.subarray(32)) }), '.json', ctx));
  assert.match(config.seed, /^\[\[OBERIG_SECRET_\d+\]\]$/);
  assert.equal(config.AUTHORITY_KEY, W.b58encode(key.subarray(32)));
  const sha = (t) => crypto.createHash('sha512').update(t).digest();
  const list = Array.from({ length: 12100 }, (_, n) => W.b58encode(sha(`no key ${n}`))).join('\n'); // the gateway stops to test after twelve thousand
  assert.equal(scrubText(list, createContext({ username: null, hostname: null })), list);
});

test('scrub tests every row of words for a seed phrase, also behind thousands that are none', () => {
  const { BIP39 } = require('../src/mask.js');
  const sha = (t) => crypto.createHash('sha256').update(t).digest();
  const entropy = sha('oberig scrub phrase').subarray(0, 16);
  let bits = (BigInt(`0x${entropy.toString('hex')}`) << 4n) | BigInt(sha(entropy)[0] >> 4);
  const words = [];
  for (let i = 0; i < 12; i++) { words.unshift(BIP39[Number(bits & 2047n)]); bits >>= 11n; }
  const junk = Array.from({ length: 6000 }, (_, n) => BIP39[sha(`junk ${n}`).readUInt16BE(0) % 2048]).join(' '); // the gateway stops to test in this text after four thousand
  const out = scrubText(`${junk} ${words.join(' ')}`, createContext({ username: null, hostname: null }));
  assert.ok(!out.includes(words.slice(-4).join(' ')), out.slice(-200));
});

test('scrub finds paths, hosts and names right after an escaped line break', () => {
  const ctx = createContext({ username: 'korra', hostname: 'korra-laptop' });
  const inner = JSON.stringify({ out: 'at\n/Users/korra/app\n/home/korra/app\nC:\\Users\\korra\\app\nkorra-laptop\nkorra\n192.168.1.20\nbuild.internal\n' });
  const out = scrubText(`{"log":${JSON.stringify(inner)}}`, ctx);
  assert.ok(!/korra|192\.168|build\.internal/i.test(out), out);
  assert.doesNotThrow(() => JSON.parse(JSON.parse(out).log), 'nested JSON stays JSON');
});

test('scrub stays fast on one long chain of names', () => {
  const ctx = createContext({ username: 'korra', hostname: 'korra-laptop' });
  const t = process.hrtime.bigint();
  scrubText('a.'.repeat(150000), ctx); // the host rule needed minutes for this
  assert.ok(Number(process.hrtime.bigint() - t) / 1e6 < 3000);
  assert.equal(scrubText('NO_PROXY=localhost,.corp.internal', ctx), 'NO_PROXY=localhost,.[[OBERIG_HOST_1]]');
});
