'use strict';
// How many answers fit in one transaction? The proof of the enclave's key is needed once; every
// further answer under the same quote adds its signature and its text. This builds the largest
// transaction for each size and asks Solana about it. Nothing is signed for or sent to anyone.
// Answer and quote are the recorded ones.
//
//   node bench/fit.js            sizes only, no network
//   node bench/fit.js --live     the same, with a blockhash of now, checked by mainnet and by edgenet

const W = require('../src/solana/wire.js');
const PQ = require('../src/solana/pq.js');
const { cluster, connect } = require('../src/solana/rpc.js');
const sample = require('../src/solana/sample.json');

const num = (n) => n.toLocaleString('en-US');

/** One chain of four Intel signatures, then `n` answers signed by the key inside the quote. */
function instructions(quote, n) {
  const text = W.utf8(sample.text);
  const signature = W.unhex(sample.signature);
  const [chain] = W.chainInstructions({ quote, signature, text: sample.text });
  const keyAt = W.readTable(chain.program, chain.data)[3].msg.at + W.SIGNER_AT;
  const out = [chain];
  for (let i = 0; i < n; i++) out.push(W.ed25519({ key: { ix: 0, at: keyAt, length: 32 }, sig: signature, msg: { ix: out.length + 1, at: 0, length: text.length } }), W.memo(text));
  return out;
}

const build = (quote, n, payer, blockhash, limit) => W.build({ payer, blockhash, instructions: instructions(quote, n), cu: 100000, limit });

async function main() {
  const live = process.argv.includes('--live');
  const recorded = require('../test/fixtures/proof-tx.json');
  const quote = W.unhex(recorded.quote);
  const cases = [
    { name: 'v1, Ed25519 signer', where: 'mainnet', limit: W.LIMIT.v1, signature: 64, net: cluster('mainnet', {}) },
    { name: 'v2, ML-DSA-44 signer', where: 'edgenet', limit: PQ.EDGENET.limit, signature: PQ.TYPED, net: { ...PQ.EDGENET, own: true } },
    { name: 'v2, ML-DSA-44 signer', where: 'if 12 KB comes', limit: 12288, signature: PQ.TYPED, net: null },
  ];
  console.log('\n  limit    answers   bytes   transaction              Solana');
  for (const c of cases) {
    const size = (n) => build(quote, n, recorded.payer, recorded.blockhash, 1e6).bytes.length - 64 + c.signature;
    let n = 1;
    while (size(n + 1) <= c.limit) n++;
    let verdict = c.net ? `${c.where} (not asked, add --live)` : c.where;
    if (live && c.net) {
      const rpc = connect(c.net);
      const { blockhash } = await rpc.blockhash();
      const v1 = build(quote, n, await rpc.slotLeader(), blockhash, c.limit);
      const r = await rpc.simulate(c.signature === 64 ? v1.bytes : PQ.toV2(v1).bytes);
      verdict = r.err ? `${c.where} refuses it: ${JSON.stringify(r.err)}` : `${c.where} accepts it, slot ${num(r.slot)}, fee ${num(r.fee)} lamports`;
      if (c.signature !== 64 && !r.err) {
        // The whole size, with a real post-quantum signature. A new key holds nothing, so the cluster
        // stops at the account. It gets that far only when the size and the signature are good.
        const signer = PQ.createSigner();
        const full = PQ.toV2(build(quote, n, signer.address, blockhash, c.limit), signer).bytes;
        const broken = Uint8Array.from(full);
        broken[full.length - 100] ^= 1;
        const [good, bad] = await Promise.all([PQ.ask(rpc, full, true), PQ.ask(rpc, broken, true)]);
        const fits = full.length === size(n) && good.err !== 'SignatureFailure' && bad.err === 'SignatureFailure';
        verdict += fits ? `. Its signature over all ${num(full.length)} bytes is good (${JSON.stringify(good.err)}), with one bit changed it is refused` : `. Its signature: ${JSON.stringify(good.err)}, with one bit changed: ${JSON.stringify(bad.err)}`;
      }
    }
    console.log(`  ${num(c.limit).padStart(6)} ${String(n).padStart(8)} ${num(size(n)).padStart(8)}   ${c.name.padEnd(22)}   ${verdict}`);
  }
  console.log(`\n  Every further answer: ${num(instructions(quote, 2).slice(3).reduce((s, ix) => s + ix.data.length + 4, 0))} bytes. On edgenet a funded stand-in pays in the dry run, and the real signature is asked about by itself.\n`);
}

main().catch((err) => { console.error(`fit: ${err.message}`); process.exitCode = 1; });
