---
name: Bug report
about: Something does not work the way the README says
title: ""
labels: bug
assignees: ""
---

> Never paste a real secret: no provider key, no Solana secret key, no seed phrase. If you paste logs or agent traces, run `oberig scrub` on them first. For a security problem, please follow https://github.com/oberiglabs-dev/oberig/security/policy instead of opening an issue.

### What happened

### What you expected

### Steps to reproduce

1.
2.
3.

### Environment

- OS and version:
- Node.js version (`node --version`):
- Oberig version (`oberig --version`) and how you run it (npx or a clone):
- Provider and model (RedPill, Phala):
- Agent and its version (Claude Code, Codex, OpenCode, other):
- Oberig settings you changed (names and values, never keys):

### If it is about the gateway or an enclave

The whole output of `npx github:oberiglabs-dev/oberig verify`. It needs no key. Below it the lines that Oberig printed for the failing requests, and any error text.

```text

```

### If it is about a proof or an anchor

The command, the network, and its whole output. If there is a transaction: its signature, or the file that `oberig prove --json` printed. A proof holds the model's name and two hashes, never a prompt or an answer.

```text

```
