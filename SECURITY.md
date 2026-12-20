# Security policy

Oberig decides whether an enclave can be trusted before your prompts leave, keeps your secrets on your computer, and says whether a proof holds. A security bug in it matters. Thank you for reporting one.

## How to report

Please do not open a public issue for a security problem.

Open a private security advisory on GitHub: on the repository's **Security** tab, choose **Report a vulnerability**. Only you and the maintainers can read it, and the fix can be prepared there before anything is public.

If you cannot use that form, open an issue that says only that you have a security report, with no details, and we will set up a private channel with you.

Please include:

- what an attacker can do, and what they need first
- steps to reproduce, or a small proof of concept
- for a proof: the transaction in base64, or its signature and network
- the output of `oberig --version`, your OS and your Node.js version

Never send a real secret: no provider key, no Solana secret key, no seed phrase. Test values are enough. Never try an attack on mainnet with other people's funds or against a provider's machines. A simulation or devnet shows it as well.

## What counts

**Proofs**

- `oberig check` or the dashboard accepts a proof it should refuse: the first key is not Intel's root key, a key is not the one the step before vouched for, a signature does not match, a certificate is out of date, debug mode is on.
- A transaction reads one way in Oberig and another way on Solana, or its memo shows another answer than the one the enclave signed and `oberig check` does not say so.
- An old quote is called fresh.
- `oberig anchor --check` finds a receipt or a root that is not in that anchor.

**Keys and money**

- A secret in a covered format reaches the provider unmasked, a Solana secret key above all.
- A key is printed, logged, written to a file, or repeated in an error message. This includes the provider key and `SOLANA_PRIVATE_KEY`.
- A page, a memo or a tool description names a placeholder itself, and Oberig puts a real value there.
- One provider gets the key of another.
- Oberig signs or sends anything without `--send`, signs something else than it shows, or sends it to another network than the one you named.

**The gateway**

- A prompt is sent although a check of the enclave failed, or it is sent to another host than the chosen provider.
- An answer with a bad or foreign signature is reported as verified.
- A web page in your browser reaches the gateway past the Host and Origin checks, or runs code in the dashboard.
- Text from a provider, an RPC node or a transaction runs code, or controls your terminal.
- The gateway writes prompts, answers or keys to disk, or Oberig contacts a host that the README does not list.

## What is known

These are limits, not secrets. The README describes them, and ideas to close them are welcome as ordinary issues:

- Solana checks the signatures of a proof and not how the keys hang together. Anybody can make five valid signatures with keys of their own, and anybody with an Intel TDX machine can make a valid chain.
- The connection to the provider is not tied to the enclave, and the release that runs there is compared with no published list.
- The shield misses wordings it does not know, and masking can miss a secret in an unusual format. Please report examples as ordinary issues, with made-up secrets.

A flaw in a provider's service, in Intel TDX or in Solana itself belongs to them first. Tell us too if Oberig should react to it.

## Supported versions

Fixes go into the latest release only, currently 0.3.x.
