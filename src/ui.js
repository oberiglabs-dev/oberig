'use strict';
// Terminal output: startup banner, per-request log line, the enclave receipt.

const Seal = require('./seal.js');
const { VERSION, COMMAND, DEFAULT_PORT } = require('./config.js');
const { shortSigner } = require('./verify.js');
const { signerOf } = require('./providers.js');

function colors(enabled) {
  const c = (code) => (s) => (enabled ? `\x1b[${code}m${s}\x1b[0m` : String(s));
  return {
    red: c('38;2;229;65;47'),
    gold: c('38;2;232;176;74'),
    linen: c('38;2;241;234;219'),
    dim: c('38;2;150;143;132'),
    bold: c('1'),
  };
}

function useColor(stream = process.stdout, env = process.env) {
  return !!(stream && stream.isTTY) && !env.NO_COLOR && env.TERM !== 'dumb';
}

/**
 * Says on one line what is going on while a task lasts, only in a terminal, and removes the line
 * after it. A task that is a function gets `keep(line)`, for something that has to stay on the
 * screen even when the person does not wait for the end.
 */
async function during(stream, env, text, task) {
  const show = !!(stream && stream.isTTY) && env.TERM !== 'dumb';
  const draw = () => { if (show) stream.write(`  ${colors(useColor(stream, env)).dim(text)}`); };
  const wipe = () => { if (show) stream.write(`\r${' '.repeat(text.length + 2)}\r`); };
  draw();
  try { return await (typeof task === 'function' ? task((line) => { wipe(); stream.write(`${line}\n`); draw(); }) : task); } finally { wipe(); }
}

// Text from a node, a provider or a file is cleaned where it is used, with plain(). This is the second
// lock, around everything the commands print: colours get through, and nothing that moves the cursor,
// clears the screen or changes the title. "\r" belongs to the line that during() wipes, and to nothing else.
const NOT_OURS = /\x1b(?!\[[\d;]{0,60}m)|[\x00-\x08\x0b-\x1a\x1c-\x1f\x7f-\x9f]/g;
const screen = (stream) => ({
  get isTTY() { return stream.isTTY; },
  write: (s) => stream.write(/^\r *\r$/.test(s) ? s : String(s).replace(NOT_OURS, '')),
});

function pad(s, n) { s = String(s); return s + ' '.repeat(Math.max(0, n - s.length)); }
const num = (n) => Number(n).toLocaleString('en-US');
/** Text that came over the network: one line, and no control codes for the terminal. */
const plain = (s) => String(s).replace(/[\u0000-\u001f\u007f-\u009f]+/g, ' ');
const ends = (s, n = 4) => `${String(s).slice(0, n)}…${String(s).slice(-n)}`;
const tcbOf = (a) => (a && a.tcb && (a.tcb.model || a.tcb.gateway)) || null; // of the enclave that signs the answers

/** The startup banner. `state` = {cfg, attestation, address}. */
function banner(state, color = false) {
  const k = colors(color);
  const { cfg, attestation: a } = state;
  const x = k.red('×');
  let verified;
  if (a && a.ok) verified = `${k.gold('✓')} enclave attested · signer ${shortSigner(a.signer)}${tcbOf(a) ? ` · Intel TCB ${tcbOf(a)}` : ''}${(a.checks || []).some((c) => c.id === 'gpu-nonce' && c.status === 'warn') ? ` · ${k.red('no GPU evidence')}` : ''}`;
  else if (a) verified = `${k.red('✗')} not attested · ${plain(a.error || 'check failed')}`;
  else verified = 'checking…';
  const guard = (name, on, word) => `${name} ${on ? 'on' : word || 'off'}`;
  const lines = [
    `  ${x}   ${x}`,
    `${x}   ${x}   ${x}   ${k.bold('OBERIG')} v${VERSION}`,
    `  ${x}   ${x}     your agent's amulet`,
    `${pad('Enclave', 11)}${cfg.service.short} · ${cfg.model}`,
    `${pad('Verified', 11)}${verified}`,
    `${pad('Guards', 11)}${[guard('mask', cfg.mask), cfg.shield === 'block' ? 'shield on' : `shield ${cfg.shield}`, 'seals on'].join(' · ')}`,
    `${pad('Privacy', 11)}runs only on this computer · stores nothing · no telemetry`,
  ];
  // Solana checks Ed25519 signatures. Answers signed with ECDSA cannot be proved.
  if (cfg.signingAlgo === 'ed25519') lines.push(`${pad('Prove', 11)}${COMMAND} prove${cfg.port === DEFAULT_PORT ? '' : ` --port ${cfg.port}`} · asks Solana, no wallet`);
  if (state.address) lines.push(`${pad('Address', 11)}${state.address}  ${k.dim('(dashboard: open it in a browser)')}`);
  if (!cfg.apiKey) lines.push(`${pad('Key', 11)}${k.red('missing')} · set ${cfg.service.keys.join(' or ')} before starting (${COMMAND} setup)`);
  if (a && !a.ok && cfg.requireAttestation) lines.push(`${pad('', 11)}${k.dim('nothing is sent until a check passes; Oberig retries on the next request')}`);
  return lines.join('\n');
}

function hhmmss(t) {
  const d = new Date(t);
  return [d.getHours(), d.getMinutes(), d.getSeconds()].map((n) => String(n).padStart(2, '0')).join(':');
}

const VERDICT = {
  verified: ['✓', 'verified'],
  attested: ['✗', 'not signed'], // the enclave was checked, but nothing shows that this answer came from it
  'bad-signature': ['✗', 'bad signature'],
  refused: ['✗', 'refused'],
  error: ['✗', 'error'],
  unverified: ['✗', 'unverified'],
};

/** One metadata-only line per request. */
function logLine(r, color = false) {
  const k = colors(color);
  const [sym, word] = VERDICT[r.verdict] || ['?', r.verdict];
  const mark = sym === '✓' ? k.gold(sym) : k.red(sym);
  const secs = ((r.ms || 0) / 1000).toFixed(1) + 's';
  return `${hhmmss(r.time)}  ${r.client} → enclave ${mark} ${word}  ${k.red('◆')} masked ${(r.masked && r.masked.total) || 0}  ${k.red('⚑')} ${r.shield && r.shield.mode === 'warn' ? 'flagged' : 'stopped'} ${(r.shield && r.shield.stopped) || 0}  ${r.status}  ${secs}  seal ${r.id}`;
}

/** Logged when "oberig anchor --send" reports a root the gateway checked. */
function anchorLine(a, color = false) {
  const k = colors(color);
  const n = a.hashes ? a.hashes.length : a.count;
  return `${hhmmss(a.time || Date.now())}  ${k.gold('◈')} anchored ${n} receipt${n === 1 ? '' : 's'} on Solana ${a.network}${a.slot ? ` · slot ${num(a.slot)}` : ''} · payer ${ends(a.payer)} · root ${ends(a.root)} · tx ${ends(a.tx)}`;
}

/** Logged when the gateway has asked Solana about an answer: the only time it contacts anyone but the provider. */
function proofLine(p, color = false) {
  const k = colors(color);
  return `${hhmmss(Date.now())}  ${p.accepted ? k.gold('✓') : k.red('✗')} seal ${p.id} · ${p.networkName} ${p.accepted ? `accepts it · slot ${num(p.slot)}` : `refuses it: ${plain(p.solana)}`} · dry run, nothing sent`;
}

/** The `oberig verify` receipt. opts: {service, color, details}. */
function enclaveReceipt(rec, opts = {}) {
  const k = colors(!!opts.color);
  const a = rec.attestation;
  const p = opts.service || {};
  const out = [];
  out.push('');
  out.push(`  ${k.bold('OBERIG · enclave receipt')}`);
  out.push('');
  const row = (key, val) => out.push(`  ${pad(key, 10)}${val}`);
  row('model', a.model || '');
  if (p.name) row('service', `${p.name} · answers are signed by ${signerOf(p)}`);
  if (a.mode) row('mode', a.mode === 'full' ? 'full · Intel PCS collateral and NVIDIA NRAS checked here' : `local · only ${p.name || 'the provider'} contacted`);
  row('time', new Date(rec.time).toISOString().replace('T', ' ').slice(0, 19) + ' UTC');
  if (a.nonce) row('nonce', `${a.nonce.slice(0, 8)}…${a.nonce.slice(-8)} · fresh, 32 bytes`);
  if (a.signer) row('signer', plain(`${shortSigner(a.signer)} · ${a.algo || ''}`));
  if (a.gatewaySigner && a.gatewaySigner !== a.signer) row('gateway', plain(shortSigner(a.gatewaySigner)));
  out.push('');
  for (const c of a.checks || []) {
    if (c.status === 'ok') out.push(`  ${k.gold('✓')}  ${c.label}${c.detail && opts.details ? k.dim('  ' + plain(c.detail)) : ''}`);
    else if (c.status === 'fail' || c.status === 'warn') out.push(`  ${k.red('✗')}  ${c.label}${c.detail ? k.dim('  ' + plain(c.detail)) : ''}`);
    else out.push(`  ·  ${c.label}: ${plain(c.detail || 'not checked locally')}`);
  }
  if (!(a.checks || []).length && a.error) out.push(`  ${k.red('✗')}  ${plain(a.error)}`);
  if (rec.chat) {
    const s = rec.chat;
    if (s.status === 'verified') out.push(`  ${k.gold('✓')}  test answer signature verified (${s.kind === 'provider_tee' ? 'model TEE key' : 'gateway key'})`);
    else if (s.status === 'failed') out.push(`  ${k.red('✗')}  test answer signature: ${plain(s.reason)}`);
    else out.push(`  ·  test answer signature: ${plain(s.reason || 'unavailable')}`);
  }
  out.push('');
  row('result', a.ok ? `${k.gold('✓')} enclave attested` : `${k.red('✗')} not attested · nothing would be sent`);
  if (a.ok) out.push(`  ${pad('', 10)}${k.dim(p.signs === 'gateway' ? 'the gateway signs for every model; a signer match does not show which machine ran the model' : 'all instances of a model share one signing key; a signer match does not show which machine answered')}`);
  out.push('');
  out.push(Seal.ascii(rec.hash, { ansi: !!opts.color, indent: '  ' }));
  out.push('');
  out.push(`  seal ${k.gold(rec.id)}`);
  out.push('');
  return out.join('\n');
}

module.exports = { banner, logLine, anchorLine, proofLine, enclaveReceipt, useColor, colors, during, screen, plain, hhmmss };
