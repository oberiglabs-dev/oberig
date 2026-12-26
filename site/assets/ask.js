/*
 * Oberig ask: everything this page says to the outside world, and to whom.
 *
 *   https://solana-rpc.publicnode.com   Solana mainnet: simulateTransaction, getLatestBlockhash, getSlotLeader
 *   https://api.devnet.solana.com       Solana devnet, when mainnet does not answer
 *
 * Nothing is signed and nothing is sent to the chain. The page's Content-Security-Policy lists
 * the same two hosts, so the browser refuses every other one.
 *
 * Classic script: window.OberigAsk. Needs wire.js.
 */
(function () {
  'use strict';

  const W = window.OberigWire;
  if (!W || !window.fetch) return;

  const NETS = [
    { id: 'mainnet', name: 'Solana mainnet', url: 'https://solana-rpc.publicnode.com' },
    { id: 'devnet', name: 'Solana devnet', url: 'https://api.devnet.solana.com' },
  ];

  const host = (net) => new URL(net.url).host;
  const trouble = (kind, message, more) => Object.assign(new Error(message), { kind }, more);

  async function get(url, options, ms) {
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(), ms);
    try {
      const res = await fetch(url, { credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer', signal: stop.signal, ...options });
      return { res, text: await res.text() };
    } finally {
      clearTimeout(timer);
    }
  }

  // ---- Solana ----

  const BUSY = [403, 429, -32005, -32429]; // blocked, too many requests, node behind: another node may do better
  let id = 0;

  /** One JSON-RPC call. A node that says no throws with `.rpc`; a node that says nothing throws with `.kind`. */
  async function call(net, method, params = []) {
    if (net.rest > Date.now()) throw trouble('busy', `${host(net)} asked for a pause`);
    let got;
    try {
      got = await get(net.url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) }, 12000);
    } catch {
      throw trouble('away', `${host(net)} did not answer`);
    }
    const { res, text } = got;
    let body = null;
    try { body = JSON.parse(text); } catch { /* not a node's answer */ }
    if (body && 'result' in body) return body.result;
    if (BUSY.includes(res.status) || (body && body.error && BUSY.includes(body.error.code))) {
      const after = Number(res.headers.get('retry-after'));
      net.rest = Date.now() + Math.min(30, after > 0 ? after : 8) * 1000;
      throw trouble('busy', `${host(net)} asked for a pause`);
    }
    if (body && body.error && res.status < 500) throw Object.assign(new Error(body.error.message), { rpc: body.error });
    throw trouble('away', `${host(net)} returned ${res.status}`);
  }

  /** Runs `work(net)` on mainnet, and on devnet when no mainnet answer comes. */
  async function onSolana(work) {
    const heard = [];
    for (const net of NETS) {
      try { return await work(net); } catch (err) {
        if (!err.kind) throw err; // the node did answer, or the fault is ours
        heard.push(err);
      }
    }
    const busy = heard.every((e) => e.kind === 'busy');
    const wait = Math.max(1, Math.ceil((Math.min(...NETS.map((n) => n.rest || 0)) - Date.now()) / 1000));
    throw trouble(busy ? 'busy' : 'away', busy ? 'the public nodes ask for a short pause' : `no answer from ${NETS.map(host).join(' or ')}`, { wait: busy ? wait : 0 });
  }

  /** A funded system account that can stand in as the fee payer. Asked for once per network. */
  async function payer(net) {
    if (!net.payer) net.payer = W.b58decode(await call(net, 'getSlotLeader'), 32);
    return net.payer;
  }

  async function blockhash(net) {
    const r = await call(net, 'getLatestBlockhash', [{ commitment: 'finalized' }]);
    return { blockhash: r.value.blockhash, slot: r.context.slot };
  }

  const HOW = { encoding: 'base64', sigVerify: false, replaceRecentBlockhash: true, commitment: 'confirmed' };

  /**
   * What a node says about these bytes, without sending them. The node may put a current
   * blockhash in, so an old proof can still be run.
   * {net, ms, slot, node, err, units, fee} or {net, ms, rpc} when it could not read them.
   */
  async function simulate(net, bytes) {
    const t = performance.now();
    const ms = () => Math.round(performance.now() - t);
    try {
      const r = await call(net, 'simulateTransaction', [W.b64(bytes), HOW]);
      return { net, ms: ms(), slot: r.context.slot, node: r.context.apiVersion, err: r.value.err, units: r.value.unitsConsumed, fee: r.value.fee };
    } catch (err) {
      if (!err.rpc) throw err;
      return { net, ms: ms(), rpc: err.rpc };
    }
  }

  const PRECOMPILE = ['a key in it is not valid', 'a recovery id in it is not valid', 'a signature does not match', 'an offset points outside the transaction', 'the instruction is malformed'];

  const WORDS = {
    AccountNotFound: 'the account that pays has no SOL on this network',
    InvalidAccountForFee: 'this kind of account cannot pay a fee',
    BlockhashNotFound: 'its blockhash is too old, or the node does not know it',
    ProgramAccountNotFound: 'there is no such program',
    MaxLoadedAccountsDataSizeExceeded: 'it loads more account data than it allows itself',
  };

  /** A transaction error in words, the words `oberig prove` uses (src/solana/rpc.js). */
  function explain(err, programs) {
    if (err === null || err === undefined) return 'accepted';
    const at = err.InstructionError;
    if (Array.isArray(at)) {
      const [i, why] = at;
      const name = W.PROGRAM_NAMES[programs[i]];
      if (why && typeof why === 'object' && 'Custom' in why) {
        if (name === 'Ed25519' || name === 'Secp256r1') return `${name}: ${PRECOMPILE[why.Custom] || `error ${why.Custom}`}`;
        return `instruction ${i}: error ${why.Custom}`;
      }
      return `instruction ${i}: ${typeof why === 'string' ? why : JSON.stringify(why)}`;
    }
    return WORDS[err] || (typeof err === 'string' ? err : JSON.stringify(err));
  }

  /** The same question as a command, for a terminal and a node of your own. */
  const curl = (bytes) => `curl ${NETS[0].url} -H 'content-type: application/json' -d '${JSON.stringify({
    jsonrpc: '2.0', id: 1, method: 'simulateTransaction', params: [W.b64(bytes), HOW],
  })}'`;

  window.OberigAsk = { NETS, onSolana, payer, blockhash, simulate, explain, curl };
})();
