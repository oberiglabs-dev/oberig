'use strict';
// oberig shield <file>: show the hidden instructions in a file. Exit code 1 when there are any.

const fs = require('node:fs');
const path = require('node:path');
const ui = require('../ui.js');
const Shield = require('../shield.js');

function shield(args, { env = process.env, out = process.stdout } = {}) {
  const file = args._[1];
  if (!file) throw new Error('usage: oberig shield <file>');
  let text;
  try { text = fs.readFileSync(file, 'utf8'); } catch (err) { throw new Error(`cannot read ${file}: ${err.message}`); }
  const r = Shield.scan(text, { scope: 'full', mode: 'warn' });
  if (args.json) {
    out.write(JSON.stringify({ file, count: r.count, findings: r.findings }, null, 2) + '\n');
    return r.count ? 1 : 0;
  }
  const k = ui.colors(ui.useColor(out, env));
  const L = ['', `  ${k.bold('OBERIG · shield')}  ${path.basename(file)}`, ''];
  if (!r.count) L.push(`  ${k.gold('✓')} no hidden instructions found`);
  else {
    L.push(`  ${k.red('⚑')} ${r.count} hidden instruction${r.count === 1 ? '' : 's'} found`, '');
    for (const f of r.findings) {
      L.push(`  line ${String(f.line).padEnd(5)} ${f.label}`);
      if (f.hidden && f.rule === 'unicode-tags') L.push(`             hidden text: "${f.hidden.slice(0, 120)}"`);
      else L.push(`             ${k.dim(ui.plain(f.excerpt).replace(/\s+/g, ' ').slice(0, 110))}`);
    }
    L.push('', `  ${k.dim('The gateway (OBERIG_SHIELD=block) removes these parts before the model reads them.')}`);
  }
  out.write(L.join('\n') + '\n\n');
  return r.count ? 1 : 0;
}

module.exports = { shield };
