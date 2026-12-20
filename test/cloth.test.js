'use strict';
// The cloth: one stitch per byte, in the place of the byte, and nothing that is not there.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const W = require('../src/solana/wire.js');
const Cloth = require('../src/solana/cloth.js');
const recorded = require('./fixtures/proof-tx.json');

const PROOF = W.unb64(recorded.transaction);
const MAP = W.describe(PROOF);

test('a stitch for every byte: row and column give the position, the thread says what it is', () => {
  const all = Cloth.stitches(PROOF, MAP);
  assert.equal(all.length, 3718);
  all.forEach((s, i) => {
    assert.equal(s.at, i);
    assert.equal(s.y * Cloth.SIDE + s.x, i);
    assert.equal(s.value, PROOF[i]);
    assert.ok(s.x < 64 && s.y < 64);
    assert.match(s.color, /^#[0-9a-f]{6}$/);
  });
  assert.equal(all[3717].y, 58, 'the last rows stay bare: there is room for 378 bytes more');
  assert.deepEqual([all[0].label, all[3653].id, all[3717].id], ['transaction version 1', 'answer', 'frame']);
});

test('a byte that is larger is brighter, in eight steps, up to the full colour of its thread', () => {
  const light = (hex) => [1, 3, 5].reduce((n, i) => n + parseInt(hex.slice(i, i + 2), 16), 0);
  for (const id of Object.keys(Cloth.THREADS)) {
    const shades = [...new Set(Array.from({ length: 256 }, (_, v) => Cloth.shade(id, v)))];
    assert.equal(shades.length, 8, id);
    for (let i = 1; i < 8; i++) assert.ok(light(shades[i]) > light(shades[i - 1]));
    assert.equal(shades[7], Cloth.THREADS[id].color);
  }
  assert.equal(Cloth.shade('no such thread', 255), Cloth.THREADS.other.color);
});

test('the legend adds up to the transaction', () => {
  const legend = Cloth.legend(MAP);
  assert.equal(legend.reduce((n, l) => n + l.bytes, 0), PROOF.length);
  const bytes = Object.fromEntries(legend.map((l) => [l.id, l.bytes]));
  assert.deepEqual([bytes.sig, bytes.key, bytes.signer, bytes.nonce, bytes.answer], [320, 132, 32, 32, 166]);
  assert.equal(legend[0].id, 'frame');
  for (const s of MAP) assert.ok(Cloth.THREADS[s.id], `a thread for ${s.id}`);
});

test('terminal: 32 lines of 64 half blocks, with one stitch marked', () => {
  const lines = Cloth.ansi(PROOF, MAP, { indent: '' }).split('\n');
  assert.equal(lines.length, 32);
  for (const l of lines) { assert.equal(l.replace(/\x1b\[[0-9;]*m/g, ''), '▀'.repeat(64)); assert.ok(l.endsWith('\x1b[0m')); }
  assert.ok(!lines.join('').includes('38;2;255;255;255'));
  assert.ok(Cloth.ansi(PROOF, MAP, { mark: 130 }).split('\n')[1].includes('\x1b[38;2;255;255;255;'));
  const small = W.build({ version: 'legacy', payer: recorded.payer, blockhash: recorded.blockhash, instructions: [W.memo(W.utf8('hi'))] }).bytes;
  assert.equal(Cloth.ansi(small, W.describe(small)).split('\n').length, 32, 'a small transaction on the same cloth');
});

test('SVG: two threads and a sheen per byte, the same picture every time, and a title that stays a title', () => {
  const svg = Cloth.svg(PROOF, MAP);
  assert.equal(svg, Cloth.svg(PROOF, MAP));
  assert.equal((svg.match(/M[\d.]+ [\d.]+L/g) || []).length, 3 * PROOF.length);
  assert.match(svg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" viewBox="0 0 1088 1088"/);
  const named = Cloth.svg(PROOF, MAP, { title: '</title><script>alert(1)</script> & co' });
  assert.ok(named.includes('<title>&lt;/title>&lt;script>alert(1)&lt;/script> &amp; co</title>') && !named.includes('<script'));
});

test('the file runs as it is in a browser', () => {
  const page = vm.createContext({});
  vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'src', 'solana', 'cloth.js'), 'utf8'), page);
  Object.assign(page, { bytes: PROOF, map: MAP });
  assert.equal(vm.runInContext('OberigCloth.svg(bytes, map)', page), Cloth.svg(PROOF, MAP));
});

test('the proof the dashboard shows in its demo is the recorded one', () => {
  const page = fs.readFileSync(path.join(__dirname, '..', 'dashboard', 'index.html'), 'utf8');
  const shown = /<script[^>]*id="demo-tx"[^>]*>([\s\S]*?)<\/script>/.exec(page);
  assert.ok(shown, 'the demo transaction is in the page');
  assert.equal(shown[1].replace(/[\s"]/g, ''), recorded.transaction);
});

test('the site shows the recorded proof and the recorded answer', () => {
  const window = {};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, '..', 'site', 'assets', 'proof.js'), 'utf8'), { window });
  const shown = window.OberigProof;
  const sample = require('../src/solana/sample.json');
  assert.equal(shown.transaction, recorded.transaction);
  for (const part of ['text', 'signature', 'signer', 'request', 'response']) assert.equal(shown[part], sample[part], part);
});
