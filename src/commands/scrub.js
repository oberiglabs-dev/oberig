'use strict';
// oberig scrub <path>: write sanitised copies of agent traces. The originals stay as they are.

const ui = require('../ui.js');
const { scrubPath } = require('../scrub.js');

async function scrub(args, { env = process.env, out = process.stdout, fetch = globalThis.fetch, loadConfig } = {}) {
  const target = args._[1];
  if (!target) throw new Error('usage: oberig scrub <file|folder> [--out <path>]');
  const r = scrubPath(target, { out: args.out });
  const k = ui.colors(ui.useColor(out, env));
  const c = r.counts;
  const size = r.bytes >= 1048576 ? (r.bytes / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(r.bytes / 1024)) + ' KB';
  const L = [
    '', `  ${k.bold('OBERIG · scrub')}`, '',
    `  read      ${r.files} file${r.files === 1 ? '' : 's'} · ${size} · originals unchanged`,
    `  wrote     ${r.output}`,
    '',
    `  secrets   ${String(c.SECRET).padEnd(6)} emails  ${String(c.EMAIL).padEnd(6)} phones  ${String(c.PHONE).padEnd(6)} cards  ${c.CARD}`,
    `  paths     ${String(c.PATH).padEnd(6)} users   ${String(c.USER).padEnd(6)} hosts   ${c.HOST}`,
  ];
  if (r.skipped.length) L.push(`  skipped   ${r.skipped.length} (${[...new Set(r.skipped.map((x) => x.reason))].join(', ')})`);
  L.push('', `  ${k.dim('Read the copies before you share them. Pattern matching can miss things.')}`, '');
  out.write(L.join('\n') + '\n');
  // Tell a running gateway (if any) so its dashboard counter moves. Two numbers, nothing else.
  try {
    await fetch(`http://127.0.0.1:${loadConfig().port}/_oberig/scrubbed`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ files: r.files, items: r.items }), signal: AbortSignal.timeout(800),
    });
  } catch { /* no gateway running */ }
  return 0;
}

module.exports = { scrub };
