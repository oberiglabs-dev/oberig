'use strict';
// oberig start: run the gateway until it is stopped.

const ui = require('../ui.js');
const { createGateway } = require('../server.js');

async function start(args, { env = process.env, out = process.stdout, fetch, loadConfig } = {}) {
  const cfg = loadConfig();
  const color = ui.useColor(out, env);
  const say = (line) => { if (!cfg.quiet) out.write(line + '\n'); };
  const gw = createGateway(cfg, { fetch, log: (rec) => say(ui.logLine(rec, color)) });
  gw.events.on('anchored', (a) => say(ui.anchorLine(a, color)));
  gw.events.on('proved', (p) => say(ui.proofLine(p, color)));
  try {
    await gw.listen();
  } catch (err) {
    if (err.code === 'EADDRINUSE') throw new Error(`port ${cfg.port} is in use. Is Oberig already running? Use --port to pick another`);
    throw err;
  }
  const attestation = await ui.during(out, env, 'checking the enclave…', gw.ensureAttestation());
  out.write('\n' + ui.banner({ cfg, attestation, address: `http://127.0.0.1:${gw.server.address().port}` }, color) + '\n\n');
  const stop = () => { gw.close().then(() => process.exit(0)); setTimeout(() => process.exit(0), 1500).unref(); };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  return 0;
}

module.exports = { start };
