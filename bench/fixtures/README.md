# Benchmark fixtures

Ordinary content with no injections, cached so `node bench/run.js` runs offline and gives the same counts every time.

- `negatives.json.gz`: the tuning set (502 documents), used while improving the shield.
- `negatives-heldout.json.gz`: the held-out set (222 documents: other repositories, pages and templates), fetched after the rules were frozen.
- `negatives-agents.json.gz`: files written for AI agents (466 from 148 repositories): AGENTS.md, CLAUDE.md and Copilot instructions of the repositories in the two sets above, and the skills and docs of Solana agent projects. They tell agents what to do and must pass. `half` says whether a repository was looked at while tuning.
- `onchain-counts.json`: counts of the real on-chain text behind the tables in [RESULTS.md](../RESULTS.md).

Each `.gz` file is gzipped JSON: `{ note, fetched, docs: [{ kind, id, source, license, text, ... }] }`. `kind` is `readme`, `issue-template`, `html-page`, `email` or `agent-file`. Email templates have their `{{placeholders}}` filled with sample values, the way a delivered email reads, and the plain-text ones get a short header block (From, To, Subject, Date). In the agent files, email addresses and home folders are replaced. Everything else is stored as fetched.

The documents belong to their authors. They are kept here as test data under their own licenses, which each entry names next to its source URL. `node bench/fetch-negatives.js` (and `--heldout`, `--agents`) rebuilds the files; it needs the GitHub CLI and network access.

The memos, token names and descriptions that were read from Solana are not stored here. Memos hold names, addresses and links of other people, and some of the links are working lures. `node bench/fetch-onchain.js` reads a fresh sample from the public endpoint and counts it, and `--sender <address>` reads every memo of one account.
