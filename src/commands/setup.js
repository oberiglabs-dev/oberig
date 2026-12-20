'use strict';
// oberig setup: the providers to choose from, and the settings for each agent. Contacts nobody.

const { DEFAULT_PORT } = require('../config.js');
const { PROVIDERS, signerOf } = require('../providers.js');

const RUN = 'npx github:oberiglabs-dev/oberig';

/** Breaks a sentence into lines of at most `width` columns, all but the first one indented. */
function wrap(text, indent, width = 84) {
  const lines = [''];
  for (const word of text.split(' ')) {
    const last = lines[lines.length - 1];
    if (last && indent + last.length + 1 + word.length > width) lines.push(word);
    else lines[lines.length - 1] = last ? `${last} ${word}` : word;
  }
  return lines.join('\n' + ' '.repeat(indent));
}

function setup(args, { out = process.stdout, loadConfig } = {}) {
  const cfg = loadConfig();
  const base = `http://127.0.0.1:${cfg.port}`;
  const { model, service } = cfg;
  const key = service.keys[0];
  const at = cfg.port === DEFAULT_PORT ? '' : ` --port ${cfg.port}`;
  const start = `${RUN}${at}${model === service.model ? '' : ` --model ${model}`}`;
  const all = Object.values(PROVIDERS);
  const cells = [['OBERIG_PROVIDER', 'service', 'key variable', 'answers are signed by'], ...all.map((p) => [p.id, p.name, p.keys[0], signerOf(p)])];
  const widths = [0, 1, 2].map((i) => Math.max(...cells.map((r) => r[i].length)) + 2);
  const table = cells.map((r) => `     ${r.map((c, i) => (i < 3 ? c.padEnd(widths[i]) : c)).join('')}`).join('\n');
  const notes = all.map((p) => `     ${p.id.padEnd(9)}${wrap(`key from ${p.keyAt} · ${p.tested}`, 14)}`).join('\n');

  out.write(`
  OBERIG · setup

  1. Choose a provider

${table}

${notes}

     Oberig uses the provider whose key is in the environment. If there is more than one,
     set OBERIG_PROVIDER. OBERIG_MODEL picks another of its models.
     Check its enclave first, that needs no key:  ${RUN} verify

  2. Start Oberig with the key in the environment (here for ${service.name})

     PowerShell        $env:${key} = "<your key>"; ${start}
     macOS / Linux     ${key}="<your key>" ${start}

     From a clone of the repo, use node bin/oberig.js instead of ${RUN}.
     If PowerShell says running scripts is disabled, type npx.cmd instead of npx.

  3. Point your agent at it (any model name works; Oberig always asks ${service.name}
     for ${model})

  Claude Code
     PowerShell        $env:ANTHROPIC_BASE_URL = "${base}"; $env:ANTHROPIC_AUTH_TOKEN = "oberig"; claude
     macOS / Linux     ANTHROPIC_BASE_URL=${base} ANTHROPIC_AUTH_TOKEN=oberig claude

  Codex (~/.codex/config.toml; the first two lines go above any [section])
     model = "${model}"
     model_provider = "oberig"

     [model_providers.oberig]
     name = "Oberig"
     base_url = "${base}/v1"

     Codex speaks the Responses API. Oberig serves it at /v1/responses.

  OpenCode (opencode.json)
     {
       "$schema": "https://opencode.ai/config.json",
       "model": "oberig/${model}",
       "providers": {
         "oberig": {
           "name": "Oberig",
           "package": "@opencode/ai/providers/openai-compatible",
           "settings": { "baseURL": "${base}/v1" },
           "models": { "${model}": {} }
         }
       }
     }

     OpenCode 1.x uses the older shape: "provider" with
     "npm": "@ai-sdk/openai-compatible" and "options": { "baseURL": "${base}/v1" }.

  Any other OpenAI-compatible tool: base URL ${base}/v1 (Chat Completions or Responses).
  The agent's own API key is ignored and never forwarded.

  4. Have Solana check the last answer (a dry run: no wallet, nothing is signed, sent or paid)

     ${RUN} prove${at}
     ${RUN} prove --sample     (a recorded answer, no key needed)

  Dashboard: ${base}/

`);
  return 0;
}

module.exports = { setup };
