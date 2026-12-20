'use strict';
// A small Solana JSON-RPC client. Nothing is contacted until you run prove, check or
// anchor. Reads and dry runs use public endpoints; set SOLANA_RPC_URL to use your own.

const W = require('./wire.js');

const CLUSTERS = {
  mainnet: {
    id: 'mainnet', name: 'Solana mainnet', rpc: ['https://api.mainnet.solana.com', 'https://solana-rpc.publicnode.com'],
    genesis: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d', explorer: (sig) => `https://explorer.solana.com/tx/${sig}`,
  },
  devnet: {
    id: 'devnet', name: 'Solana devnet', rpc: ['https://api.devnet.solana.com'],
    genesis: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG', explorer: (sig) => `https://explorer.solana.com/tx/${sig}?cluster=devnet`,
  },
};

/** The cluster for --network. SOLANA_RPC_URL, when it is set, takes the place of the public nodes. */
function cluster(id = 'mainnet', env = process.env) {
  const name = String(id).toLowerCase().replace(/^mainnet-beta$/, 'mainnet');
  if (!Object.hasOwn(CLUSTERS, name)) throw new Error(`--network must be mainnet or devnet (got "${id}")`);
  const own = String(env.SOLANA_RPC_URL || '').trim();
  if (!own) return CLUSTERS[name];
  let url;
  try { url = new URL(own); } catch { throw new Error('SOLANA_RPC_URL is not a URL'); }
  const local = url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !local) throw new Error('SOLANA_RPC_URL must use https');
  return { ...CLUSTERS[name], rpc: [own], own: true };
}

/** Host only: an RPC address often carries an API key in its path or query. */
const hostOf = (url) => { try { return new URL(url).host; } catch { return 'rpc'; } };

/** A node that does not know an address may repeat it in its answer. Every part that can be a key is left out. */
const withoutKey = (text, url) => url.split(/[/?&=#]+/).slice(2).filter((part) => part.length > 11).reduce((t, part) => t.split(part).join('…'), String(text));

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** What a node says ends up on a terminal: one line, no control codes. */
const plain = (s) => String(s).replace(/[\u0000-\u001f\u007f-\u009f]+/g, ' ');
const BUSY = [403, 429, -32005, -32429]; // blocked, too many requests, node behind: another node may do better

/** {urls, fetch, wait, tries, timeoutMs} -> client. Errors from the node carry `.rpc` ({code, message, data}). */
function createRpc({ urls, network = null, fetch = globalThis.fetch, wait = sleep, tries = 5, timeoutMs = 20000 }) {
  let id = 0;
  let current = 0;
  let where = null;

  async function request(method, params = []) {
    let last = 'no answer';
    for (let i = 0; i < tries; i++) {
      const url = urls[current % urls.length];
      let res;
      try {
        res = await fetch(url, {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }), signal: AbortSignal.timeout(timeoutMs),
        });
      } catch (err) {
        last = `${hostOf(url)} did not answer (${err.name === 'TimeoutError' ? 'timeout' : 'network error'})`;
        current++;
        await wait(250 * (i + 1));
        continue;
      }
      const body = await res.json().catch(() => null);
      if (body && 'result' in body) return body.result;
      if (body && body.error && res.status !== 429 && res.status < 500 && !BUSY.includes(body.error.code)) {
        throw Object.assign(new Error(plain(`${method}: ${withoutKey(body.error.message, url)}`)), { rpc: body.error, first: i === 0 });
      }
      last = `${hostOf(url)} returned ${res.status}`;
      current++;
      const after = Number(res.headers && res.headers.get && res.headers.get('retry-after'));
      await wait(after > 0 && after <= 10 ? after * 1000 : 500 * (i + 1));
    }
    throw new Error(`Solana RPC: ${last}`);
  }

  /** An address of your own can lead anywhere: it has to be on `network` before it is asked anything else. */
  async function call(method, params) {
    if (network) {
      where = where || request('getGenesisHash').catch((err) => { where = null; throw err; });
      if ((await where) !== network.genesis) throw new Error(`SOLANA_RPC_URL is not on ${network.name}`);
    }
    return request(method, params);
  }

  return {
    call,
    get host() { return hostOf(urls[current % urls.length]); },

    async blockhash() {
      const r = await call('getLatestBlockhash', [{ commitment: 'finalized' }]);
      return { blockhash: r.value.blockhash, lastValidBlockHeight: r.value.lastValidBlockHeight, slot: r.context.slot };
    },

    /** A funded system account that can stand in as the fee payer of a dry run. */
    slotLeader: () => call('getSlotLeader'),

    /** Runs a transaction without sending it. `renew` swaps in a recent blockhash first. */
    async simulate(bytes, { renew = false } = {}) {
      for (let i = 0; ; i++) {
        const r = await call('simulateTransaction', [W.b64(bytes), { encoding: 'base64', sigVerify: false, replaceRecentBlockhash: renew, commitment: 'confirmed' }]);
        if (r.value.err === 'BlockhashNotFound' && i < 3) { await wait(400); continue; } // this node may be a moment behind the one that gave us the blockhash
        return { err: r.value.err, units: r.value.unitsConsumed, fee: r.value.fee, logs: r.value.logs || [], slot: r.context.slot, node: r.context.apiVersion };
      }
    },

    genesis: () => call('getGenesisHash'),
    height: () => call('getBlockHeight', [{ commitment: 'confirmed' }]),
    async balance(address) { return (await call('getBalance', [address, { commitment: 'confirmed' }])).value; },
    /** A fee payer must end at zero or keep at least this many lamports. */
    minimum: () => call('getMinimumBalanceForRentExemption', [0]),
    send: (bytes) => call('sendTransaction', [W.b64(bytes), { encoding: 'base64', preflightCommitment: 'confirmed', maxRetries: 5 }]),
    async status(signature) { return (await call('getSignatureStatuses', [[signature], { searchTransactionHistory: true }])).value[0]; },

    /** The raw bytes of a landed transaction, or null. `err` is undefined when the node does not say how it ended. */
    async transaction(signature) {
      const r = await call('getTransaction', [signature, { encoding: 'base64', maxSupportedTransactionVersion: 1, commitment: 'confirmed' }]);
      if (!r) return null;
      return { bytes: W.unb64(r.transaction[0]), slot: r.slot, time: r.blockTime ? r.blockTime * 1000 : null, err: r.meta ? r.meta.err : undefined, fee: r.meta ? r.meta.fee : null };
    },
  };
}

/** A client for one network, the way the commands use it. */
const connect = (net, opts = {}) => createRpc({ ...opts, urls: net.rpc, network: net.own ? net : null });

const PRECOMPILE = ['a key in it is not valid', 'a recovery id in it is not valid', 'a signature does not match', 'an offset points outside the transaction', 'the instruction is malformed'];
const WORDS = {
  AccountNotFound: 'the account that pays has no SOL on this network',
  InsufficientFundsForFee: 'the account that pays does not hold enough SOL for the fee',
  InsufficientFundsForRent: 'the account that pays would be left with too little SOL: it has to keep the rent minimum or nothing at all',
  InvalidAccountForFee: 'this kind of account cannot pay a fee',
  BlockhashNotFound: 'its blockhash is too old, or the node does not know it yet',
  AlreadyProcessed: 'it is on chain already',
};

/** A transaction error in words. `programs` are the program addresses in instruction order. */
const explain = (err, programs) => plain(inWords(err, programs));
function inWords(err, programs = []) {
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
  const code = typeof err === 'string' ? err : Object.keys(err)[0];
  return Object.hasOwn(WORDS, code) ? WORDS[code] : typeof err === 'string' ? err : JSON.stringify(err);
}

/** True when Solana refused a transaction because one of the signatures in it does not match. */
function badSignature(err, programs = []) {
  const at = err && err.InstructionError;
  return Array.isArray(at) && ['Ed25519', 'Secp256r1'].includes(W.PROGRAM_NAMES[programs[at[0]]]) && !!at[1] && at[1].Custom === 2;
}

module.exports = { CLUSTERS, cluster, createRpc, connect, hostOf, explain, badSignature };
