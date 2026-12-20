#!/usr/bin/env node
'use strict';
// Oberig command line: reads the arguments and hands over to src/commands/.

const { VERSION, loadConfig } = require('../src/config.js');

const HELP = `oberig ${VERSION}: your agent's amulet

A small local guard between your coding agent and an AI model that runs inside a
hardware enclave. It verifies the enclave before anything is sent, masks your
secrets, removes hidden instructions, and keeps a receipt of every answer. Solana
can check an answer in one transaction.

Usage
  oberig                     start the gateway on 127.0.0.1:8790
  oberig start [--port N]    same, on another port
  oberig prove [seal]        ask Solana to check an answer: the last one of the running
                             gateway, the one with this seal, or a recorded sample when
                             there is none. A dry run: no wallet, nothing is signed, sent
                             or paid
        [--sample]           use the recorded sample, an answer with the quote made for it
                             (needs no key and no provider; for dry runs only)
        [--light]            short form: the enclave's signature only, not that its key belongs
                             to an Intel machine
        [--attach]           print one instruction to add to your own transaction instead
        [--send]             sign it with SOLANA_PRIVATE_KEY and put it on chain
        [--out <file.svg>]   draw the transaction, one stitch per byte (any other name:
                             the transaction in base64)
        [--cloth off]        do not draw it in the terminal
        [--network mainnet|devnet|edgenet] [--json]
                             (edgenet, Solana's public test cluster: the same proof with a
                             post-quantum signer. Needs Node.js 24.8. There --send needs no wallet, the cluster's
                             faucet pays with test SOL)
  oberig check <signature | file> [--answer <file>]
                             read a proof back, from the chain or from a file, and check
                             every signature and every link here
                             (--answer: is this file the response that was signed?)
        [--network mainnet|devnet] [--json]
  oberig anchor [--send]     put the Merkle root of this session's receipts on Solana, in
                             one memo. Without --send it is a dry run
        [--receipts <file>]  receipts from a file instead of the running gateway
        [--out <file>]       save the root and all leaves, to prove any receipt later
        [--network mainnet|devnet] [--json]
  oberig anchor --check <receipt hash | root> [--tx <signature>]
                             is this receipt, or this root, in that anchor on chain?
        [--proof <file> | --receipts <file>]  where its place in the tree is written
  oberig verify [--chat]     check the provider's enclave now and print a receipt. Needs no
                             key (--chat also sends one short prompt and checks the answer's
                             signature; needs a key and costs a tiny amount)
        [--details] [--json]
  oberig shield <file>       show hidden instructions found in a file
  oberig scrub <path> [--out <path>]
                             write sanitised copies of agent traces
  oberig setup               the providers, and the settings for Claude Code, Codex and
                             OpenCode
  oberig --version | --help

  --provider <id>, --model <id> and --port <n> stand in for OBERIG_PROVIDER, OBERIG_MODEL
  and OBERIG_PORT in every command.
  Without installing: npx github:oberiglabs-dev/oberig [command]

Environment
  OBERIG_PROVIDER            redpill | phala (default: the one whose key is set)
  REDPILL_AI_API_KEY         key for RedPill
  PHALA_AI_API_KEY           key for Phala
  OBERIG_MODEL               model id at that provider
  OBERIG_PORT                default 8790
  OBERIG_SHIELD              block | warn | off (default block)
  OBERIG_REQUIRE_ATTESTATION 1 | 0 (default 1: nothing is sent unless the check passes)
  OBERIG_VERIFY              local | full (full adds Intel TCB status, QE identity
                             and CRLs from Intel PCS, and the NVIDIA GPU verdict)
  OBERIG_REQUIRE_TCB         warn | uptodate (full mode: refuse unless UpToDate)
  SOLANA_PRIVATE_KEY         your key, only for --send; never read from a file
  SOLANA_RPC_URL             your own Solana RPC address (default: public endpoints)
  More in the README.
`;

// Options that take a value, and options that do not. Anything else is refused, so a
// mistyped --network can never end up on mainnet.
const VALUES = ['port', 'provider', 'model', 'network', 'out', 'answer', 'cloth', 'receipts', 'proof', 'check', 'tx'];
const SWITCHES = ['help', 'version', 'json', 'details', 'chat', 'sample', 'light', 'attach', 'send'];

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h') { out.help = true; continue; }
    if (a === '-v') { out.version = true; continue; }
    if (!a.startsWith('-') || a === '-') { out._.push(a); continue; }
    const eq = a.indexOf('=');
    const name = a.slice(2, eq === -1 ? undefined : eq);
    if (a.startsWith('--') && VALUES.includes(name)) {
      const value = eq === -1 ? argv[++i] : a.slice(eq + 1);
      if (!value || (eq === -1 && value.startsWith('--'))) throw new Error(`--${name} needs a value`);
      out[name] = value;
    } else if (a.startsWith('--') && SWITCHES.includes(name) && eq === -1) out[name] = true;
    else throw new Error(`unknown option ${a}. Try oberig --help`);
  }
  return out;
}

const COMMANDS = {
  start: () => require('../src/commands/start.js').start,
  prove: () => require('../src/commands/prove.js').prove,
  check: () => require('../src/commands/prove.js').check,
  anchor: () => require('../src/commands/anchor.js').anchor,
  verify: () => require('../src/commands/verify.js').verify,
  shield: () => require('../src/commands/shield.js').shield,
  scrub: () => require('../src/commands/scrub.js').scrub,
  setup: () => require('../src/commands/setup.js').setup,
};

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const name = args._[0] || 'start';
  if (args.version) { process.stdout.write(`oberig ${VERSION}\n`); return 0; }
  if (args.help || name === 'help') { process.stdout.write(HELP); return 0; }
  if (!Object.hasOwn(COMMANDS, name)) throw new Error(`unknown command "${name}". Try oberig --help`);
  const load = (more = {}) => loadConfig({ port: args.port, provider: args.provider, model: args.model, ...more });
  return COMMANDS[name]()(args, { env: process.env, out: require('../src/ui.js').screen(process.stdout), loadConfig: load });
}

main().then((code) => { process.exitCode = code; }, (err) => {
  process.stderr.write(`oberig: ${require('../src/ui.js').plain(err.message)}\n`);
  process.exitCode = 1;
});
