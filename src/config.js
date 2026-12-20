'use strict';
// Oberig settings. Everything comes from the environment; nothing is read from or written to disk.

const { PROVIDERS } = require('./providers.js');

const VERSION = '0.3.0';
const DEFAULT_PORT = 8790;

/** How a copy in this folder is started. The commands that Oberig prints are meant to be copied. */
function commandIn(dir) {
  if (/[\\/]_npx[\\/]/.test(dir)) return 'npx github:oberiglabs-dev/oberig';
  return /[\\/]node_modules[\\/]/.test(dir) ? 'oberig' : 'node bin/oberig.js';
}
const COMMAND = commandIn(__dirname);

const isSet = (v) => v !== undefined && v !== null && String(v).trim() !== '';

function flag(v, def) {
  if (!isSet(v)) return def;
  return !/^(0|false|off|no)$/i.test(String(v).trim());
}

function oneOf(name, v, allowed, def) {
  if (!isSet(v)) return def;
  const s = String(v).trim().toLowerCase();
  if (!allowed.includes(s)) throw new Error(`${name} must be one of ${allowed.join(', ')} (got "${v}")`);
  return s;
}

/** The provider that was named, else the first one whose key is set, else the first of the table (verify and prove need no key). */
function pickProvider(named, env) {
  const ids = Object.keys(PROVIDERS);
  const id = oneOf('the provider', named, ids) || oneOf('OBERIG_PROVIDER', env.OBERIG_PROVIDER, ids)
    || ids.find((x) => PROVIDERS[x].keys.some((k) => isSet(env[k]))) || ids[0];
  return PROVIDERS[id];
}

/**
 * Builds the config. `overrides` is for the command line and for tests: provider, model,
 * port and so on win over the environment, and baseUrl points the provider at a test server.
 * The key is looked for only in the variables of the chosen provider, so one service never
 * gets the key of another.
 */
function loadConfig(overrides = {}, env = process.env) {
  const { provider, baseUrl, ...own } = Object.fromEntries(Object.entries(overrides).filter(([, v]) => v !== undefined));
  const service = pickProvider(provider, env);
  const keyVar = service.keys.find((k) => isSet(env[k])) || null;
  const port = Number(own.port !== undefined ? own.port : env.OBERIG_PORT || DEFAULT_PORT);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('the port (--port or OBERIG_PORT) must be a number from 0 to 65535');
  const cfg = {
    host: '127.0.0.1',
    provider: service.id,
    service: baseUrl ? { ...service, base: baseUrl } : service,
    model: isSet(env.OBERIG_MODEL) ? env.OBERIG_MODEL.trim() : service.model,
    apiKey: keyVar ? env[keyVar].trim() : null,
    keyVar,
    requireAttestation: flag(env.OBERIG_REQUIRE_ATTESTATION, true),
    verifyMode: oneOf('OBERIG_VERIFY', env.OBERIG_VERIFY, ['local', 'full'], 'local'),
    requireTcb: oneOf('OBERIG_REQUIRE_TCB', env.OBERIG_REQUIRE_TCB, ['warn', 'uptodate'], 'warn'),
    signingAlgo: oneOf('OBERIG_SIGNING_ALGO', env.OBERIG_SIGNING_ALGO, ['ed25519', 'ecdsa'], 'ed25519'),
    attestTtlMs: Math.max(60, Number(env.OBERIG_ATTEST_TTL || 600)) * 1000,
    shield: oneOf('OBERIG_SHIELD', env.OBERIG_SHIELD, ['block', 'warn', 'off'], 'block'),
    mask: flag(env.OBERIG_MASK, true),
    maskPII: flag(env.OBERIG_MASK_PII, true),
    terms: String(env.OBERIG_TERMS || '').split(',').map((s) => s.trim()).filter((s) => s.length >= 2),
    allowEmails: ['users.noreply.github.com', 'noreply.github.com'],
    upstreamStream: flag(env.OBERIG_UPSTREAM_STREAM, false),
    maxTokens: Number(env.OBERIG_MAX_TOKENS || 32768),
    solanaRpcUrl: isSet(env.SOLANA_RPC_URL) ? env.SOLANA_RPC_URL.trim() : null, // used only when you ask for a proof
    quiet: flag(env.OBERIG_QUIET, false),
    timeoutMs: 600000,
    ...own,
    port,
  };
  cfg.customTerms = cfg.terms;
  cfg.maskSecrets = cfg.mask;
  if (!cfg.mask) cfg.maskPII = false;
  return cfg;
}

module.exports = { VERSION, DEFAULT_PORT, loadConfig, COMMAND, commandIn };
