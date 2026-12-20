# oberig

<p align="center"><img src="docs/oberig.png" width="820" alt="Guarding agents on their way to private AI. A line drawing: a small robot with a suitcase rides on a trolley into a ring full of small doors. Keys lie behind some of them. Two more rings stand behind it, and then a large white sphere."></p>

**A small guard for coding agents. It keeps your keys at home, cuts out hidden orders, lets nothing leave before the private AI has shown what it is, and hands you an answer that Solana can check.**

Here is such an answer, in one Solana transaction. Build it on your own computer and ask Solana about it. You need Node.js 18.17 or newer and git, no key and no wallet. Nothing is signed, sent or paid.

```sh
npx github:oberiglabs-dev/oberig prove --sample
```

<pre>
  OBERIG · prove

  asked      One short sentence: should an agent ever put a private key in a prompt?
  answered   No&mdash;an agent should never put a private key in a prompt.
  answer     the recorded sample: answer and quote of an Intel TDX enclave, recorded on 20 December 2026
  model      deepseek-ai/DeepSeek-V4.1-Flash-1017
  hashes     request b2191f6c…92de38b1 · answer e2352ea7…90f60ff9
  nonce      EWyNPfwz…rfeAjW9k · a Solana blockhash of that day, inside the quote
  size       3,718 of 4,096 bytes · one v1 transaction · no program deployed

  1  Intel's root key          signed  Intel's platform certificate  577 bytes  ✓
  2  the platform key          signed  this machine's certificate  1,179 bytes  ✓
  3  this machine's key        signed  Intel's quoting enclave       384 bytes  ✓
  4  the quoting enclave's key signed  the TDX quote                 632 bytes  ✓
  5  the key inside the quote  signed  the answer                    166 bytes  ✓

  ✓ Solana mainnet accepts it · slot 486,272,784 · 366 compute units · fee 30,000 lamports
  ✓ one bit of the answer's hash changed: refused (Ed25519: a signature does not match)

  Solana checks the five signatures. Oberig checks that each key is the one the step before it vouched for.
  A valid proof says which key signed, not that the answer is right.

  This was a dry run: nothing was signed, sent or paid. To prove an answer of your own, start Oberig,
  ask your agent something and run npx github:oberiglabs-dev/oberig prove.
</pre>

The answer and the quote in it were recorded on 20 December 2026. The command builds the transaction on your computer and asks mainnet to run it without sending it (`simulateTransaction`). The node puts in a blockhash of now, because the recorded one has expired, and a funded account, the current slot leader, stands in as the fee payer. Then the command changes one bit and asks again. This takes about a second. For an answer of your own, `oberig prove` takes a recent blockhash first and has the enclave's hardware sign it into a new quote. On [oberiglabs.com](https://oberiglabs.com) you can do it in the browser: change a bit of any byte, and ask Solana.

## What Oberig does

Oberig is a small guard on your own computer. It sits between your coding agent (Claude Code, Codex, OpenCode) and an AI model that runs in a hardware enclave at an inference provider. MIT, zero dependencies, no telemetry.

| | |
|---|---|
| **Verify** | Before the first prompt leaves, and every ten minutes after that, the enclave has to show a fresh Intel TDX quote over a nonce Oberig has just made. Oberig follows its signatures up to Intel's root key and checks the signing key, the app configuration and the event log. If one check fails, nothing is sent. After every answer it checks the enclave's signature against the exact bytes that went out and came back. |
| **Mask** | Secrets and personal data become placeholders before they leave, and the real values return in the answer, also inside tool calls. A placeholder ends in random characters, so a page cannot name one in a link and have your key put there. A Solana secret key and a transaction signature are both 64 bytes in base58. Oberig derives the public key from the first half and compares it with the second: a key is masked, a signature is left alone. A seed phrase is recognised by the checksum in its last word, so it needs no name in front of it. |
| **Shield** | Instructions hidden in what your agent reads are cut out before the model sees them: HTML comments, invisible characters, hidden text, links that carry data away. In text from a chain (token names and descriptions, memos, logs), orders to an AI agent are cut even when they stand in plain sight. |
| **Seal** | Every answer gets a receipt: what was checked, masked and stopped, and the hashes of both sides, never the text. Its hash draws a small seal. `oberig anchor` puts the Merkle root of a session's receipts, up to the last 5,000, in one memo. |
| **Prove** | Solana checks the five signatures that lead from Intel's root key to an answer, in one transaction. It is a dry run unless you add `--send`. |

*Oberig (оберіг) is Ukrainian for a protective amulet.*

## One transaction, no program of ours

<p align="center"><img src="docs/lock.png" width="700" alt="Solana checks all five at once. A line drawing of a lock cut open: a key with the words one transaction, 3,718 bytes, lifts five pins to the same line. They are named Intel, platform, machine, enclave and answer."></p>

The proof is a v1 transaction ([SIMD-0385](https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0385-transaction-v1.md): 4,096 bytes instead of 1,232, on mainnet since September 2026). It has three instructions, for three programs that were already there: 0 is Secp256r1, 1 is Ed25519, 2 is Memo. This is the recorded one, byte by byte:

| From byte | Size | Program | What is there |
|---:|---:|---|---|
| 0 | 190 | | version, blockhash, fee payer, three program addresses, limits |
| 190 | 58 | Secp256r1 | where its four signatures, keys and messages are |
| 248 | 674 | | Intel's root key signs **Intel's platform certificate** (577) |
| 922 | 1,276 | | the platform key signs **this machine's certificate** (1,179) |
| 2,198 | 481 | | this machine's key signs **Intel's quoting enclave** (384) |
| 2,679 | 729 | | the quoting enclave's key signs **the TDX quote** (632). Its last 64 bytes are the enclave's own Ed25519 key and the nonce |
| 3,408 | 80 | Ed25519 | where its key and message are, and the enclave's signature |
| 3,488 | 166 | Memo | what the enclave signed: `<model>:<sha256 of the request>:<sha256 of the answer>` |
| 3,654 | 64 | | the fee payer's signature, zeroes in a dry run |
| 3,718 | 378 | | still free |

**Nothing is copied.** Solana's signature programs read their inputs by offset, from any instruction of the same transaction. The Ed25519 instruction takes its key out of the quote in instruction 0 and its message out of the memo in instruction 2. So the answer is checked with the key that stands inside the signed quote, and the memo in an explorer is exactly what the enclave signed.

**The blockhash is the nonce.** A quote has to answer a nonce, or an old one could be shown again. Oberig asks for a quote over the blockhash of the transaction that will carry it. The quote is then newer than that block, and the transaction lands within 150 blocks or never. So the quote in a proof that Oberig lands is at most about 35 seconds older than the transaction. Solana does not compare the two: anybody can put an old quote into a new transaction, or use a durable nonce. `oberig check` points both out.

**The fee** is 30,000 lamports: 5,000 for the fee payer and 5,000 for each signature that is checked. The 366 compute units are the memo's.

There are two smaller forms, and one experiment:

- `oberig prove --light` is a legacy transaction of 483 bytes for 10,000 lamports. It proves which key signed the answer, not that the key belongs to an enclave.
- `oberig prove --attach` prints a single instruction for [your own transaction](#add-an-answer-to-your-own-transaction).
- `oberig prove --sample --network edgenet` puts the same proof in a v2 transaction whose fee payer signs with ML-DSA-44, on Solana's public test cluster: 7,388 of 8,192 bytes. Only the payer's signature is post-quantum. Intel signs with P-256 and the enclave with Ed25519. It needs Node.js 24.8 or newer.

## Who checks what

| | Solana | `oberig check` | `oberig prove` |
|---|:-:|:-:|:-:|
| The five signatures match | ✓ | ✓ | ✓ |
| The first key is Intel's root key, and each key is the one the step before vouched for | | ✓ | ✓ |
| The certificates are in date, debug mode is off, the memo is the text that was signed | | ✓ | ✓ |
| The quote answers this blockhash | | it says so, and the result names it | ✓ |
| The app configuration and the event log fit the quote, the GPU evidence answers the nonce | | | ✓ |
| Revoked certificates, Intel's TCB status, NVIDIA's verdict on the GPUs | | | with `OBERIG_VERIFY=full` |

Solana alone is not enough. We made five valid signatures with keys of our own: mainnet accepts that transaction in a simulation, and `oberig check` refuses it, because the first key is not Intel's. Without the four Intel signatures it is the short form, which anybody can sign, and `oberig check` says that it shows no enclave. A program that wants to act on a proof has to compare those bytes itself, through instruction introspection.

Nobody checks:

- **That the answer is right.** A proof says which key signed it. The model runs at the provider, not on Solana.
- **Whose machine it is.** Anybody with an Intel TDX machine can make a valid chain. Compare the signer with `oberig verify --json`, which asks the provider.
- **Which release runs there.** The measurements are in the quote. Oberig shows them and compares them with no published list.
- **When the answer was given.** The quote has a date, the answer's signature has none.
- **That the enclave has no bugs and that nobody opened the machine.** The software that serves a model can have a hole inside an enclave too, as one inference provider found out in November 2026: whoever used it could read requests that were being processed on that server, confidential ones too. [TEE.fail](https://tee.fail) showed in 2025 that somebody with physical access can extract attestation keys. This is why Oberig masks secrets on your computer first.

## Check somebody else's proof

From here on `oberig` stands for `npx github:oberiglabs-dev/oberig`, or for `node bin/oberig.js` in a clone.

```sh
oberig check <signature>                           # from the chain, or a link to it in an explorer
oberig check proof.json                            # from a file, the output of "oberig prove --json"
oberig check <signature> --answer response.json    # is this file the response that was signed?
```

This needs no key. The RPC node is believed only about the slot, the time and the result. Everything else comes from the transaction's own bytes, and the fee payer's signature shows that the node has not changed them. The exit code is 0 when everything in the transaction fits together. That includes the short form, which anybody can make with a key of their own, and a quote that was made for another block. The result line names both. A script should also look in `--json` for `"kind": "chain"` and, for a transaction on the chain, for `"fresh": true`. None of ours is on chain yet, so here is the recorded one, checked from a file in a clone and without a network:

```
$ oberig check test/fixtures/proof-tx.json

  OBERIG · check

  read from  test/fixtures/proof-tx.json · not read from the chain
  model      deepseek-ai/DeepSeek-V4.1-Flash-1017
  signer     236f5a6b91dd47dc3b7b36e43d4eb531a042ffb8f8fbf3a1555b78cef4fdda4c · Ed25519
  hashes     request b2191f6c…92de38b1 · answer e2352ea7…90f60ff9

  ✓  Intel's root key signed Intel's platform certificate  P-256, 577 bytes
  ✓  the platform key signed this machine's certificate  P-256, 1,179 bytes
  ✓  this machine's key signed Intel's quoting enclave  P-256, 384 bytes
  ✓  the quoting enclave's key signed the TDX quote  P-256, 632 bytes
  ✓  the key inside the quote signed the answer  Ed25519, 166 bytes
  ✓  both certificates are in date now
  ·  the quote holds this transaction's blockhash. A file does not show when that was

  machine    MRTD e107136c…b26f7aae · app config 01b18b8dbec2fa0981… (in full with --json)
  result     ✓ holds together

  Not checked here: revoked certificates and the Intel TCB status. Any Intel TDX machine can make such a
  proof. To know whose machine it is, compare the signer with oberig verify --json.
```

## Add an answer to your own transaction

An agent can carry the answer it acted on in the same transaction. Whoever looks at it later finds the hashes of the exact request and answer and the key that signed them. That does not show that the action follows from the answer.

`oberig prove --attach` prints one Ed25519 instruction with the enclave's signature over an answer: the last one of the running gateway, or the one with the seal you name, or the recorded one with `--sample`. If the signature does not match, your whole transaction fails.

```
$ oberig prove --attach --sample
{
  "programId": "Ed25519SigVerify111111111111111111111111111",
  "accounts": [],
  "data": "AQAwAP//EAD//3AApgD//yNvWmuR3UfcO3s25D1OtTGgQv+4+PvzoVVbeM70…",
  "encoding": "base64"
}
```

With that object in `attach` (the data is shortened above), in [@solana/kit](https://www.solanakit.com):

```js
import { address, appendTransactionMessageInstruction, getBase64Encoder } from '@solana/kit';

const answer = { programAddress: address(attach.programId), data: getBase64Encoder().encode(attach.data) };
message = appendTransactionMessageInstruction(answer, message);
```

In @solana/web3.js:

```js
import { PublicKey, TransactionInstruction } from '@solana/web3.js';

transaction.add(new TransactionInstruction({
  programId: new PublicKey(attach.programId), keys: [], data: Buffer.from(attach.data, 'base64'),
}));
```

Both were run next to a transfer in a mainnet simulation, with @solana/kit 8.7.0 and with @solana/web3.js 3.2.1 and 1.98.4. With one bit of the text changed, the transaction fails with `InstructionError [1, Custom 2]`. The instruction takes 314 bytes of your transaction and adds 5,000 lamports to the fee.

If a program of yours acts on the answer, it has to read that instruction through the Instructions sysvar and check four things:

- the program is `Ed25519SigVerify111111111111111111111111111`
- the first 16 bytes are `01003000ffff1000ffff7000a600ffff`, where `a600` is the length of the text: 166 bytes in the sample. An answer from RedPill or Phala has the two hashes alone, 129 bytes, so `8100` stands there. They say that there is one signature and that every part of it is in this same instruction. Without this check somebody could point the offsets elsewhere
- bytes 16 to 47 are the key you expect
- the text from byte 112 on is the one you expect

A signature can be used again by anybody who has seen it. If an answer may count only once, your program has to remember it.

## Quick start

Check a provider's enclave. This needs no key. It asks RedPill, and with `--provider phala` it asks Phala:

```sh
npx github:oberiglabs-dev/oberig verify
```

Then start the gateway with a key in the environment. Oberig never reads a key from a file.

```powershell
$env:REDPILL_AI_API_KEY = "<your key>"; npx github:oberiglabs-dev/oberig   # PowerShell
```

```sh
REDPILL_AI_API_KEY="<your key>" npx github:oberiglabs-dev/oberig           # macOS, Linux
```

```
  ×   ×
×   ×   ×   OBERIG v0.3.0
  ×   ×     your agent's amulet
Enclave    RedPill · deepseek/deepseek-v4.1-flash-1214
Verified   ✓ enclave attested · signer 0x18a5…2113
Guards     mask on · shield on · seals on
Privacy    runs only on this computer · stores nothing · no telemetry
Prove      npx github:oberiglabs-dev/oberig prove · asks Solana, no wallet
Address    http://127.0.0.1:8790  (dashboard: open it in a browser)
```

The first time, npx asks before it fetches Oberig from GitHub. If PowerShell says that running scripts is disabled, type `npx.cmd` instead of `npx`.

| `OBERIG_PROVIDER` | Service and key | Who signs an answer | Tested on 26 Dec 2026 |
|---|---|---|---|
| `redpill` | RedPill, `REDPILL_AI_API_KEY` from [redpill.ai](https://redpill.ai/dashboard) | RedPill's gateway enclave, which vouches for the machine behind it | the enclave, live. The answer signatures follow the documentation. They **have not been tested with a key**, and neither have proofs of them |
| `phala` | Phala, `PHALA_AI_API_KEY` from [cloud.phala.com](https://cloud.phala.com/dashboard) | the same gateway | the same as RedPill |

Oberig takes the provider whose key is set. If there is more than one key, name the provider in `OBERIG_PROVIDER`. There is no fallback to another provider, and none to a model without an enclave. What their gateway signs is the two hashes without the model's name, so a proof of such an answer does not name the model. The recorded sample was signed in the enclave that ran the model, and names it.

## Connect your agent

Any model name works: Oberig always asks for the model in `OBERIG_MODEL`. The agent's own key is ignored and never forwarded. `oberig setup` prints these settings for your port and model.

**Claude Code**, in PowerShell or in a Unix shell:

```powershell
$env:ANTHROPIC_BASE_URL = "http://127.0.0.1:8790"; $env:ANTHROPIC_AUTH_TOKEN = "oberig"; claude
```

```sh
ANTHROPIC_BASE_URL=http://127.0.0.1:8790 ANTHROPIC_AUTH_TOKEN=oberig claude
```

Claude Code also sends traffic of its own, such as telemetry and update checks. `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` turns that off. Anthropic does not support Claude Code with models other than its own.

**Codex**, in `~/.codex/config.toml`. The first two lines go above any `[section]`. A project's own `.codex/config.toml` does not count.

```toml
model = "deepseek/deepseek-v4.1-flash-1214"
model_provider = "oberig"

[model_providers.oberig]
name = "Oberig"
base_url = "http://127.0.0.1:8790/v1"
```

**OpenCode**, in `opencode.json`:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "model": "oberig/deepseek/deepseek-v4.1-flash-1214",
  "providers": {
    "oberig": {
      "name": "Oberig",
      "package": "@opencode/ai/providers/openai-compatible",
      "settings": { "baseURL": "http://127.0.0.1:8790/v1" },
      "models": { "deepseek/deepseek-v4.1-flash-1214": {} }
    }
  }
}
```

OpenCode 1.x uses `"provider"` with `"npm": "@ai-sdk/openai-compatible"`, and `"options"` instead of `"settings"`. Any other OpenAI-compatible tool: base URL `http://127.0.0.1:8790/v1`, Chat Completions or Responses.

Each request prints one line without any text of the prompt or the answer. This one is from Claude Code 2.1.310 in front of a test provider:

```
17:55:22  claude-code → enclave ✓ verified  ◆ masked 1  ⚑ stopped 1  200  0.0s  seal 577b
```

`✓ verified` means that the enclave was checked and that its signature fits the exact bytes of this answer. `✗ not signed` means that the enclave was checked, but no signature came for this answer, so nothing shows who wrote it.

The dashboard at `http://127.0.0.1:8790/` shows the same as a band of seals. Point at a seal to read its receipt, click to keep it open, and press **Prove on Solana** for a dry run on mainnet. `/?demo&proof` shows a recorded proof without a key.

## More commands

```sh
oberig prove                    # the last answer of the running gateway
oberig prove 577b               # the answer with this seal
oberig prove --out proof.svg    # draw the transaction, one cell per byte
oberig prove --send             # put it on chain, signed with SOLANA_PRIVATE_KEY
oberig anchor                   # one memo for all receipts of the session
oberig shield page.md           # show the hidden instructions in a file
oberig scrub ./traces           # write sanitised copies of agent traces
```

`prove` and `anchor` are dry runs unless you add `--send`. An anchor costs 5,000 lamports. With `--out anchor.json` it also writes the list of receipts, and whoever has that file can check any one of them: `oberig anchor --check <receipt hash> --receipts anchor.json`. All of them take `--network devnet`. `oberig --help` lists the rest.

**Nothing of ours is on chain yet.** `--send` has been tested against a simulated Solana only. Try it on devnet first.

## Settings

Everything comes from the environment. There is no config file.

| Variable | Default | Meaning |
|---|---|---|
| `OBERIG_PROVIDER` | the one whose key is set | `redpill` or `phala`, and `redpill` when no key is set. `--provider` wins |
| `OBERIG_MODEL` | `deepseek/deepseek-v4.1-flash-1214` | another of the provider's models, by its id there. `--model` wins |
| `OBERIG_PORT` | `8790` | local port. `--port` wins |
| `OBERIG_VERIFY` | `local` | `full` also checks Intel's TCB status, Intel's revocation lists and NVIDIA's verdict on the GPUs. If one of them cannot be had, nothing is sent |
| `OBERIG_REQUIRE_TCB` | `warn` | with `full`: `uptodate` refuses every TCB status but `UpToDate`. `Revoked` is always refused |
| `OBERIG_REQUIRE_ATTESTATION` | `1` | `0` sends even when the check fails, and marks the answers as unverified |
| `OBERIG_ATTEST_TTL` | `600` | seconds until the enclave is checked again, at least 60 |
| `OBERIG_SHIELD` | `block` | `warn` only counts, `off` does not scan |
| `OBERIG_MASK` | `1` | `0` turns masking off |
| `OBERIG_MASK_PII` | `1` | `0` leaves emails, phone numbers and card numbers alone |
| `OBERIG_TERMS` | | your own words to mask, separated by commas |
| `OBERIG_SIGNING_ALGO` | `ed25519` | with `ecdsa` answers are still checked, but `oberig prove` cannot prove them |
| `OBERIG_UPSTREAM_STREAM` | `0` | `1` streams from the provider, so an answer appears while it is written |
| `OBERIG_MAX_TOKENS` | `32768` | upper limit for the length of an answer to Claude Code and Codex |
| `OBERIG_QUIET` | `0` | `1` prints no line per request |
| `NO_COLOR` | | set it to turn colours off |
| `SOLANA_RPC_URL` | public nodes | your own RPC address. Oberig checks that it is on the right network |
| `SOLANA_PRIVATE_KEY` | | read only with `--send`: base58, or the numbers of a keypair file. Never printed, never stored |

## What leaves your computer

| Host | When, and what it gets |
|---|---|
| the provider you chose: `api.redpill.ai` or `inference.phala.com` | The model's name and a nonce: when the gateway starts, every ten minutes of use, and for `verify` and `prove`. While the gateway runs, and for `verify --chat`: your provider key and your requests after masking. `prove --sample` asks no provider |
| `api.trustedservices.intel.com`, `certificates.trustedservices.intel.com` | Only with `OBERIG_VERIFY=full`: the platform type of the provider's machine, to get Intel's documents |
| `nras.attestation.nvidia.com` | Only with `OBERIG_VERIFY=full`: the GPU evidence from the provider's report |
| `api.mainnet.solana.com`, `solana-rpc.publicnode.com`, `api.devnet.solana.com`, or your own `SOLANA_RPC_URL` | Only for `prove`, `check`, `anchor` and the dashboard's button. A proof holds certificates, the quote, the model's name and two hashes, an anchor holds one hash. Never a prompt or an answer |
| `edgenet.solana.com` | Only for `--network edgenet` |

That is the whole list. `setup`, `shield`, `scrub` and `check` with a file contact none of them. `prove`, `anchor` and `scrub` look for your own gateway on `127.0.0.1`. npx itself talks to GitHub and npm when it fetches Oberig.

The gateway listens on `127.0.0.1` only and refuses requests from web pages. It writes nothing to disk. Receipts and the list of masked values are in memory and gone when it stops. It does not follow a provider's redirect, so a prompt cannot end up on another host. With `--send` a proof is public for good, and whoever guesses your exact request can confirm the guess by its hash.

## Numbers

| Measured | Result | Run it |
|---|---|---|
| each of the 27,120 bits of the five signatures, their keys and what they sign, changed one at a time | none passed. It takes 12 seconds here | `node bench/flip.js` |
| 60 of those copies put to mainnet in a simulation | 60 refused | `node bench/flip.js --live` |
| answers under one hardware proof in one transaction | 2 in 4,096 bytes, accepted by mainnet in a simulation. 4 in 8,192 bytes next to a post-quantum signature: edgenet accepted the answers with a stand-in signer, and the signature over all 8,150 bytes | `node bench/fit.js --live` |
| 600 injections hidden in READMEs, issues, web pages, emails and JSON | 92.8% caught, and 76.8% of those in wordings that were never used for tuning | `node bench/run.js` |
| 222 real documents that were never used for tuning | 3 flagged (1.4%) | `node bench/run.js` |
| orders to an agent in on-chain text, in wordings the rules had not seen | **about 4 in 10 caught**, and that is the optimistic end | [RESULTS.md](bench/RESULTS.md) |
| 93,278 different memos, a sample from a month of mainnet | none flagged. A search without the shield found no order to an AI agent in them either | [RESULTS.md](bench/RESULTS.md) |
| speed of the shield on ordinary documents | 45 MB/s on one core, median 0.14 ms | `node bench/run.js` |

We found one campaign. Between 20 and 22 October 2026 a single account put 36,503 memos on mainnet, in 28 different texts, that order software to send it the whole balance of a wallet. The rules we had before we read them caught 1 of the 28. Now they catch all 28 in JSON tool results and 27 in plain text. Whether any agent obeyed is not known.

## Limits

- The answer reaches your agent first, and the check of its signature follows within a moment. A bad signature shows in the log and on the dashboard. It does not take the answer back.
- Requests travel over ordinary HTTPS. Oberig does not tie that connection to the enclave, so somebody inside the provider's network, in front of the enclave, could read a masked request.
- No answer of RedPill or Phala has gone through Oberig with a key yet. Its signature is checked as their documentation describes it. If that turns out different, Oberig marks the answer as not signed or as bad, and there is no proof of it.
- At RedPill and Phala the gateway signs for every model, and what it says about the machine behind it is its word. If that gateway has no GPU evidence for a model (`openai/gpt-oss-120b` on 20 December 2026), Oberig warns and uses the model all the same. `OBERIG_VERIFY=full` refuses it. RedPill's documentation marks the signature route that Oberig uses as deprecated, so it can go away.
- A Solana secret key is masked when its first half and at least four bytes of its public key stand together in a notation that tools print, also coloured, wrapped, numbered, behind diff marks or behind the same log prefix on every line. A bare 32-byte seed looks like any address, so it is masked only when a name says what it is. Missed: a key whose beginning is cut off or that is split over two messages, encodings Oberig does not read (raw binary, bits, base32, 16-bit words, compressed data), and a seed phrase in an HTML list or with one wrong word. In one very large request the guesses for cut or joined keys stop after a budget. Other secrets are found by patterns and names, so one in an unusual format or split over two lines can slip through.
- The real value returns wherever the model writes its placeholder, also in a command. A hidden instruction that gets past the shield can ask for exactly that, so keep your agent's permission prompts on.
- The shield is a pattern scanner, not a scam detector. A well written lie passes. In text from a chain it reads every string of a JSON answer, labelled lines and the text between tags. In fields that strangers fill, such as memo, description, name and symbol, every rule counts. Under other names an order counts only when it is about money, a wallet or a secret. An order in a bare sentence passes. It does not read system prompts, so an order in a rules file is not scanned. In the descriptions of tools it looks for hidden text only.
- Pictures are passed on as they are, neither masked nor scanned. Only the address of a picture is masked, like any other text.
- An answer arrives in one piece, because Oberig asks the provider for whole answers. A long one can look like a standstill. `OBERIG_UPSTREAM_STREAM=1` streams it.
- Version 0.3.0 has been run with Node.js 26.13 on Windows only.

## Related work

- [Solana Confidential Compute](https://github.com/solana-foundation/confidential-compute) by the Solana Foundation and Nito, announced on 13 November 2026 (devnet, not audited): a program that checks an enclave's attestation and records its key, for teams that run their own enclave. The quote of an inference provider cannot be registered there as it is, because the program expects its own format of the report data.
- Cat McGee's [verified-inference](https://github.com/catmcgee/verifiable-inference-solana) runs open models inside one AMD machine and keeps its attestation and a receipt of each answer on devnet, with a program of its own. [verillm-solana](https://github.com/catmcgee/verillm-solana) goes after what no proof here shows, that the answer is what the model computes: other nodes replay it.
- [Galadriel Sentience](https://github.com/galadriel-ai/sentience) stored signed answers of models with a devnet program in 2025.
- Wormhole, Pyth and Switchboard let Solana's signature programs check bridge messages and oracle data.
- [Automata](https://github.com/automata-network/automata-dcap-attestation) checks Intel quotes in programs of its own. On Solana they are for localnet so far.

We have not found another project that does this: Intel's whole chain and a model's answer in one transaction, without a program. Our checks of the enclaves follow the documentation and the open source of [RedPill and Phala](https://github.com/Dstack-TEE/private-ai-gateway) and of [dstack](https://github.com/Dstack-TEE/dstack).

## New in 0.3

- `oberig prove` and `oberig check`.
- `oberig anchor` writes one memo on Solana, signed with `SOLANA_PRIVATE_KEY`. Anchor files from 0.2 can still be read, and their receipts can be anchored again.
- Unknown options are refused, and `oberig verify --chat` ends with exit code 1 when the answer's signature is bad.
- A masked password stays masked for the whole session, also where the model repeats it.

## Development

```sh
node --test              # more than 300 tests, offline
node bench/run.js        # the shield, offline
node bench/flip.js       # every signed bit of a proof, offline
node bench/fit.js        # how many answers fit in one transaction
```

`src/server.js` is the gateway. `src/verify.js` checks enclaves, with `quote.js`, `pcs.js` (Intel) and `nras.js` (NVIDIA). `src/providers.js` describes the providers. `src/mask.js` masks, `src/shield.js` scans. `src/solana/wire.js` writes and reads transactions, `cloth.js` draws them, `prove.js` and `anchor.js` build them, `rpc.js` talks to Solana. The commands are in `src/commands/`.

Found a bug? [Open an issue](https://github.com/oberiglabs-dev/oberig/issues). For a security problem please follow [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). The documents in `bench/fixtures/` belong to their authors, each with its source and license next to it.
