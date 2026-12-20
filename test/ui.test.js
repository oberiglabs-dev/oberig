'use strict';
// Exact terminal strings: the startup banner, the per-request line and the enclave receipt.

const test = require('node:test');
const assert = require('node:assert/strict');
const ui = require('../src/ui.js');
const { loadConfig, VERSION, COMMAND, commandIn } = require('../src/config.js');
const { configFor, MODEL_SERVICE } = require('./helpers.js');

const cfg = loadConfig({ apiKey: 'set-in-test' }, {});
const SIGNER = '3f2a' + '0'.repeat(56) + '9c1b';

test('startup banner matches the published format', () => {
  const lines = ui.banner({ cfg, attestation: { ok: true, signer: SIGNER }, address: 'http://127.0.0.1:8790' }, false).split('\n');
  assert.deepEqual(lines, [
    '  ×   ×',
    `×   ×   ×   OBERIG v${VERSION}`,
    "  ×   ×     your agent's amulet",
    'Enclave    RedPill · deepseek/deepseek-v4.1-flash-1214',
    'Verified   ✓ enclave attested · signer 0x3f2a…9c1b',
    'Guards     mask on · shield on · seals on',
    'Privacy    runs only on this computer · stores nothing · no telemetry',
    `Prove      ${COMMAND} prove · asks Solana, no wallet`,
    'Address    http://127.0.0.1:8790  (dashboard: open it in a browser)',
  ]);
});

test('a terminal is told what Oberig waits for, and the line is gone afterwards, also after an error', async () => {
  const sink = (isTTY) => ({ isTTY, text: '', write(s) { this.text += s; } });
  const out = sink(true);
  assert.equal(await ui.during(out, { NO_COLOR: '1' }, 'asking Solana…', Promise.resolve(7)), 7);
  assert.equal(out.text, `  asking Solana…\r${' '.repeat(16)}\r`);
  const failing = sink(true);
  await assert.rejects(ui.during(failing, { NO_COLOR: '1' }, 'asking Solana…', Promise.reject(new Error('no'))), /no/);
  assert.equal(failing.text, out.text);
  const file = sink(false);
  await ui.during(file, {}, 'asking Solana…', Promise.resolve());
  assert.equal(file.text, '');
});

test('a line that has to stay is written above the line that says what Oberig waits for', async () => {
  const sink = (isTTY) => ({ isTTY, text: '', write(s) { this.text += s; } });
  const line = '  waiting…';
  const gone = `\r${' '.repeat(line.length)}\r`;
  const out = sink(true);
  assert.equal(await ui.during(out, { NO_COLOR: '1' }, 'waiting…', async (keep) => { keep('  sending abc'); return 5; }), 5);
  assert.equal(out.text, `${line}${gone}  sending abc\n${line}${gone}`);
  const file = sink(false);
  await ui.during(file, {}, 'waiting…', async (keep) => keep('  sending abc'));
  assert.equal(file.text, '  sending abc\n');
});

test('the screen lets colours through and nothing that moves the cursor, clears or renames', () => {
  const seen = [];
  const out = ui.screen({ isTTY: true, write: (s) => seen.push(s) });
  assert.equal(out.isTTY, true);
  const k = ui.colors(true);
  const own = `  ${k.gold('✓')} ${k.bold('OBERIG')}\n\x1b[38;2;1;2;3;48;2;4;5;6m▀\x1b[0m`;
  out.write(own);
  out.write(`\r${' '.repeat(12)}\r`);
  out.write('a\x1b[2Jb\x1b[1;1Hc\rd\x1b]0;title\x07e\u009b2Kf\x1b[8;1Ag');
  assert.deepEqual(seen, [own, `\r${' '.repeat(12)}\r`, 'a[2Jb[1;1Hcd]0;titlee2Kf[8;1Ag']);
});

test('the commands in what Oberig prints can be copied: npx, an installed copy, a clone, another port', () => {
  assert.equal(commandIn('C:\\Users\\x\\AppData\\Local\\npm-cache\\_npx\\0a1b\\node_modules\\oberig\\src'), 'npx github:oberiglabs-dev/oberig');
  assert.equal(commandIn('/home/x/.npm/_npx/0a1b/node_modules/oberig/src'), 'npx github:oberiglabs-dev/oberig');
  assert.equal(commandIn('/usr/lib/node_modules/oberig/src'), 'oberig');
  assert.equal(commandIn('/home/x/oberig/src'), 'node bin/oberig.js');
  const other = ui.banner({ cfg: loadConfig({ apiKey: 'set-in-test', port: 9000 }, {}), attestation: { ok: true, signer: SIGNER } }, false);
  assert.ok(other.includes(`${COMMAND} prove --port 9000 · `));
});

test('the banner says when a gateway has no GPU evidence for the model', () => {
  const at = (status) => ui.banner({ cfg, attestation: { ok: true, signer: SIGNER, checks: [{ id: 'gpu-nonce', status, label: 'x' }] } }, false);
  assert.match(at('warn'), /✓ enclave attested · signer 0x3f2a…9c1b · no GPU evidence/);
  assert.doesNotMatch(at('ok'), /GPU/);
});

test('banner names the provider, its key variable, and why nothing is sent', () => {
  const failed = { ok: false, error: 'nonce bound in quote report data: failed' };
  const out = ui.banner({ cfg: loadConfig({}, {}), attestation: failed }, false);
  assert.match(out, /Verified {3}✗ not attested · nonce bound/);
  assert.match(out, /Key {8}missing · set REDPILL_AI_API_KEY before starting \(node bin\/oberig\.js setup\)/);
  assert.match(out, /nothing is sent until a check passes/);
  const ph = ui.banner({ cfg: loadConfig({ provider: 'phala' }, {}), attestation: { ok: true, signer: SIGNER, tcb: { model: null, gateway: 'UpToDate' } } }, false);
  assert.match(ph, /Enclave {4}Phala · deepseek\/deepseek-v4\.1-flash-1214/);
  assert.match(ph, /signer 0x3f2a…9c1b · Intel TCB UpToDate/);
  assert.match(ph, /set PHALA_AI_API_KEY before starting/);
  const two = configFor('model', { service: { ...MODEL_SERVICE, keys: ['ONE_API_KEY', 'OTHER_API_KEY'] } });
  assert.match(ui.banner({ cfg: two, attestation: null }, false), /set ONE_API_KEY or OTHER_API_KEY before starting/, 'a service with two names for its key');
  assert.doesNotMatch(ui.banner({ cfg: loadConfig({}, { OBERIG_SIGNING_ALGO: 'ecdsa' }), attestation: null }, false), /oberig prove/, 'ECDSA answers cannot be proved, so the banner does not offer it');
});

test('text from a service cannot move the cursor, change colours or start a new line', () => {
  const nasty = 'returned 503 \x1b[2J\x1b]0;title\x07<html>\r\n  Verified   \u009b31m✓ enclave attested';
  const b = ui.banner({ cfg, attestation: { ok: false, error: nasty } }, false);
  const r = ui.enclaveReceipt({ time: 0, hash: 'ab'.repeat(32), id: 'abab', attestation: { ok: false, checks: [{ label: 'report', status: 'fail', detail: nasty }, { label: 'x', status: 'skip', detail: nasty }] }, chat: { status: 'failed', reason: nasty } }, {});
  for (const out of [b, r]) {
    assert.doesNotMatch(out, /[\x00-\x09\x0b-\x1f\x7f-\x9f]/);
    assert.doesNotMatch(out, /^ *Verified +✓/m);
  }
});

test('per-request line matches the published format', () => {
  const r = { time: new Date(2026, 10, 13, 14, 5, 2).getTime(), client: 'claude-code', verdict: 'verified', masked: { total: 2 }, shield: { mode: 'block', stopped: 1 }, status: 200, ms: 1800, id: '7f3a' };
  assert.equal(ui.logLine(r, false), '14:05:02  claude-code → enclave ✓ verified  ◆ masked 2  ⚑ stopped 1  200  1.8s  seal 7f3a');
  assert.match(ui.logLine({ ...r, verdict: 'refused', status: 503 }, false), /enclave ✗ refused/);
  assert.match(ui.logLine({ ...r, shield: { mode: 'warn', stopped: 3 } }, false), /⚑ flagged 3/);
});

test('anchor and proof lines say which network, and that a proof sent nothing', () => {
  const time = new Date(2026, 11, 20, 14, 5, 2).getTime();
  const a = { time, network: 'mainnet', payer: 'Payer1111111111111111111111111111111111wxyz', root: 'ab12' + '0'.repeat(56) + 'cd34', tx: '5Tx1' + '1'.repeat(80) + 'z9Zz', slot: 483843891, hashes: ['a', 'b'], count: 3 };
  assert.equal(ui.anchorLine(a, false), '14:05:02  ◈ anchored 2 receipts on Solana mainnet · slot 483,843,891 · payer Paye…wxyz · root ab12…cd34 · tx 5Tx1…z9Zz');
  assert.match(ui.anchorLine({ ...a, network: 'devnet', slot: null, hashes: ['a'] }, false), /anchored 1 receipt on Solana devnet · payer/);
  const p = { id: '7f3a', accepted: true, networkName: 'Solana mainnet', slot: 483843891, solana: 'accepted' };
  assert.match(ui.proofLine(p, false), /^\d\d:\d\d:\d\d {2}✓ seal 7f3a · Solana mainnet accepts it · slot 483,843,891 · dry run, nothing sent$/);
  assert.match(ui.proofLine({ ...p, accepted: false, solana: 'Ed25519: a signature does not match' }, false), /✗ seal 7f3a · Solana mainnet refuses it: Ed25519: a signature does not match · dry run, nothing sent$/);
});

test('enclave receipt lists every check, who signs, and the seal', () => {
  const rec = {
    time: Date.UTC(2026, 10, 13, 14, 5, 2), hash: 'ab'.repeat(32), id: 'abab',
    attestation: { ok: true, model: 'm/one', mode: 'local', nonce: 'cd'.repeat(32), signer: 'ef'.repeat(32), gatewaySigner: '12'.repeat(32), algo: 'ed25519', checks: [
      { label: 'TDX quote signed by an Intel-rooted key', status: 'ok' },
      { label: 'nonce bound in quote report data', status: 'ok' },
      { label: 'GPU evidence nonce matched (reported by the gateway)', status: 'warn', detail: 'no GPU evidence for this model' },
      { label: 'Intel TCB status', status: 'skip', detail: 'not checked locally' },
    ] },
  };
  const own = ui.enclaveReceipt(rec, { service: MODEL_SERVICE, color: false });
  assert.match(own, /OBERIG · enclave receipt/);
  assert.match(own, /service {3}Model Enclaves · answers are signed by the model's own enclave/);
  assert.match(own, /mode {6}local · only Model Enclaves contacted/);
  assert.match(own, /gateway {3}0x1212…1212/);
  assert.match(own, /✓ {2}TDX quote signed by an Intel-rooted key/);
  assert.match(own, /✗ {2}GPU evidence nonce matched \(reported by the gateway\) {2}no GPU evidence for this model/, 'a warning is never shown as a tick');
  assert.match(own, /· {2}Intel TCB status: not checked locally/);
  assert.match(own, /result {4}✓ enclave attested/);
  assert.match(own, /all instances of a model share one signing key/);
  assert.match(own, /seal abab/);
  assert.ok(own.includes('×'), 'stitched seal art');
  const rp = ui.enclaveReceipt({ ...rec, attestation: { ...rec.attestation, gatewaySigner: rec.attestation.signer } }, { service: loadConfig({ provider: 'redpill' }, {}).service, color: false });
  assert.match(rp, /service {3}RedPill · answers are signed by RedPill's gateway enclave/);
  assert.doesNotMatch(rp, /^ {2}gateway /m, 'one key, shown once');
  assert.match(rp, /the gateway signs for every model/);
});
