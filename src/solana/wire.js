/*
 * Oberig wire: the Solana bytes Oberig needs, written out by hand.
 *
 *   base58 · legacy and v1 transactions · the Ed25519, Secp256r1 and Memo
 *   instructions · the signed parts of an Intel TDX quote and of Intel's
 *   certificates · a map that says what every byte of a transaction is ·
 *   a reader that checks how the keys in a proof hang together
 *
 * Pure: no network, no keys, no dependencies, no Node APIs (UMD: window.OberigWire).
 * Bytes are Uint8Arrays. Integers on the wire are little-endian.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.OberigWire = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // ---- bytes ----

  const concat = (list) => {
    const out = new Uint8Array(list.reduce((n, b) => n + b.length, 0));
    let at = 0;
    for (const b of list) { out.set(b, at); at += b.length; }
    return out;
  };
  const equal = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  const unhex = (s) => {
    const t = String(s === undefined ? '' : s).trim().replace(/^0x/i, '');
    if (t.length % 2 || /[^0-9a-f]/i.test(t)) throw new Error('hex expected');
    return Uint8Array.from({ length: t.length / 2 }, (_, i) => parseInt(t.slice(i * 2, i * 2 + 2), 16));
  };
  const utf8 = (s) => new TextEncoder().encode(s);
  // ignoreBOM keeps a byte order mark in the text. Dropped silently, two different messages would read the same.
  const unutf8 = (b) => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b);
  const b64 = (b) => btoa(Array.from(b, (x) => String.fromCharCode(x)).join(''));
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const u16 = (n) => Uint8Array.of(n & 255, n >>> 8 & 255);
  const u32 = (n) => Uint8Array.of(n & 255, n >>> 8 & 255, n >>> 16 & 255, n >>> 24);
  const rd16 = (b, o) => b[o] | b[o + 1] << 8;
  const rd32 = (b, o) => (b[o] | b[o + 1] << 8 | b[o + 2] << 16 | b[o + 3] << 24) >>> 0;

  // ---- base58 (errors never repeat the input: it may be a secret key) ----

  const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

  function b58encode(bytes) {
    const digits = [];
    let zeros = 0;
    while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
    for (let i = zeros; i < bytes.length; i++) {
      let carry = bytes[i];
      for (let j = 0; j < digits.length; j++) { carry += digits[j] * 256; digits[j] = carry % 58; carry = Math.floor(carry / 58); }
      while (carry) { digits.push(carry % 58); carry = Math.floor(carry / 58); }
    }
    return '1'.repeat(zeros) + digits.reverse().map((d) => B58[d]).join('');
  }

  /** Throws when `length` is given and the result is not that many bytes. */
  function b58decode(text, length) {
    if (typeof text !== 'string') throw new TypeError('base58: string expected');
    const out = [];
    let zeros = 0;
    while (zeros < text.length && text[zeros] === '1') zeros++;
    for (let i = zeros; i < text.length; i++) {
      let carry = B58.indexOf(text[i]);
      if (carry < 0) throw new Error('base58: invalid character');
      for (let j = 0; j < out.length; j++) { carry += out[j] * 58; out[j] = carry & 255; carry >>= 8; }
      while (carry) { out.push(carry & 255); carry >>= 8; }
    }
    const bytes = concat([new Uint8Array(zeros), Uint8Array.from(out.reverse())]);
    if (length !== undefined && bytes.length !== length) throw new Error(`base58: ${length} bytes expected, got ${bytes.length}`);
    return bytes;
  }

  // ---- SHA-256 (so a proof reads the same way in Node and in a browser) ----

  const K = (() => {
    const k = [];
    for (let n = 2; k.length < 64; n++) {
      let prime = true;
      for (let i = 2; i * i <= n; i++) if (n % i === 0) { prime = false; break; }
      if (prime) k.push((Math.cbrt(n) % 1) * 4294967296 | 0);
    }
    return k;
  })();

  function sha256(msg) {
    const h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const size = (msg.length + 72 >> 6) << 6;
    const m = new Uint8Array(size);
    m.set(msg);
    m[msg.length] = 0x80;
    for (let i = 0, bits = msg.length * 8; i < 6; i++, bits = Math.floor(bits / 256)) m[size - 1 - i] = bits & 255;
    const rot = (x, n) => x >>> n | x << 32 - n;
    const w = new Int32Array(64);
    for (let o = 0; o < size; o += 64) {
      for (let t = 0; t < 64; t++) {
        if (t < 16) { w[t] = m[o + t * 4] << 24 | m[o + t * 4 + 1] << 16 | m[o + t * 4 + 2] << 8 | m[o + t * 4 + 3]; continue; }
        const a = w[t - 15];
        const b = w[t - 2];
        w[t] = w[t - 16] + (rot(a, 7) ^ rot(a, 18) ^ a >>> 3) + w[t - 7] + (rot(b, 17) ^ rot(b, 19) ^ b >>> 10);
      }
      let [a, b, c, d, e, f, g, q] = h;
      for (let t = 0; t < 64; t++) {
        const t1 = q + (rot(e, 6) ^ rot(e, 11) ^ rot(e, 25)) + (e & f ^ ~e & g) + K[t] + w[t] | 0;
        const t2 = (rot(a, 2) ^ rot(a, 13) ^ rot(a, 22)) + (a & b ^ a & c ^ b & c) | 0;
        q = g; g = f; f = e; e = d + t1 | 0; d = c; c = b; b = a; a = t1 + t2 | 0;
      }
      [a, b, c, d, e, f, g, q].forEach((x, i) => { h[i] = h[i] + x | 0; });
    }
    return concat(h.map((x) => u32(x).reverse()));
  }

  // ---- P-256, the curve Intel signs with ----

  const big = (b) => BigInt('0x' + (hex(b) || '0'));
  const big32 = (n) => unhex(n.toString(16).padStart(64, '0'));
  const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
  const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
  const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

  /** Solana takes a P-256 signature only with s in the lower half. (r, n - s) is the same signature. */
  const lowS = (sig) => {
    const s = big(sig.subarray(32, 64));
    return s > N / 2n ? concat([sig.subarray(0, 32), big32(N - s)]) : sig.slice(0, 64);
  };
  /** A key as X || Y (64 bytes) to its 33-byte form, and back. */
  const compress = (xy) => concat([Uint8Array.of(2 + (xy[63] & 1)), xy.subarray(0, 32)]);
  function decompress(key) {
    if (key.length !== 33 || (key[0] !== 2 && key[0] !== 3)) throw new Error('compressed P-256 key expected');
    const x = big(key.subarray(1));
    const rhs = ((x * x * x - 3n * x + B) % P + P) % P;
    let y = 1n;
    for (let e = (P + 1n) / 4n, base = rhs; e > 0n; e >>= 1n, base = base * base % P) if (e & 1n) y = y * base % P;
    if (y * y % P !== rhs) throw new Error('not a point on P-256');
    if (Number(y & 1n) !== (key[0] & 1)) y = P - y;
    return concat([key.subarray(1), big32(y)]);
  }

  // ---- Intel: certificates and the TDX quote ----

  const INTEL = {
    // Public key (X || Y) of "Intel SGX Root CA".
    rootKey: '0ba9c4c0c0c86193a3fe23d6b02cda10a8bbd4e88e48b4458561a36e705525f567918e2edc88e40d860bd0cc4ee26aacc988e505a953558c453f6b0904ae7394',
    // MRSIGNER of Intel's quoting enclaves, and the product id of the one for TDX.
    qeSigner: 'dc9e2a7c6f948f17474e34a7fc43ed030f7c1563f1babddf6340c82e0e54a8c5',
    qeProduct: 2,
    // The fixed bytes Intel's quoting enclave hashes after its attestation key.
    qeAuth: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
  };
  const SIGNED = 632; // quote header (48) and TD report (584): the part the quote's signature covers
  const SIGNER_AT = 568; // report data, first half: the enclave's Ed25519 key
  const NONCE_AT = 600; // report data, second half: the nonce we asked for

  function tlv(b, at) {
    let len = b[at + 1];
    let body = at + 2;
    if (len & 128) {
      const n = len & 127;
      if (n > 3) throw new Error('DER length not supported');
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + b[body++];
    }
    if (!(body + len <= b.length)) throw new Error('DER truncated');
    return { tag: b[at], at, body, end: body + len };
  }
  function children(b, node) {
    const out = [];
    for (let o = node.body; o < node.end; o = out[out.length - 1].end) out.push(tlv(b, o));
    return out;
  }
  const slice = (b, node) => b.subarray(node.body, node.end);

  function derTime(b, node) {
    let s = unutf8(slice(b, node));
    if (node.tag === 0x17) s = (Number(s.slice(0, 2)) < 50 ? '20' : '19') + s; // UTCTime has two-digit years
    const at = (i, n) => Number(s.slice(i, i + n));
    return Date.UTC(at(0, 4), at(4, 2) - 1, at(6, 2), at(8, 2), at(10, 2), at(12, 2));
  }
  function commonName(b, name) {
    for (const set of children(b, name)) {
      const [oid, value] = children(b, children(b, set)[0]);
      if (hex(slice(b, oid)) === '550403') return unutf8(slice(b, value)).replace(/[^ -~]/g, '?'); // it may end up on a screen
    }
    return '';
  }

  /** The signed part of a certificate: who, from whom, when, and the P-256 key with its position. */
  function readTbs(tbs) {
    const f = children(tbs, tlv(tbs, 0)); // version, serial, algorithm, issuer, validity, subject, key, extensions
    if (f.length < 7 || f[0].tag !== 0xa0) throw new Error('X.509 version 3 expected');
    const [from, to] = children(tbs, f[4]);
    const point = children(tbs, f[6])[1]; // BIT STRING: 00 04 X Y
    if (!point || point.end - point.body !== 66 || tbs[point.body + 1] !== 4) throw new Error('P-256 key expected in the certificate');
    const keyAt = point.body + 2;
    return {
      issuer: commonName(tbs, f[3]), subject: commonName(tbs, f[5]), notBefore: derTime(tbs, from), notAfter: derTime(tbs, to),
      keyAt, key: tbs.slice(keyAt, keyAt + 64), fields: f,
    };
  }

  /** A DER certificate to its signed part and its signature as r || s. */
  function splitCert(der) {
    const [tbs, , bits] = children(der, tlv(der, 0));
    const int = (node) => {
      let v = slice(der, node);
      while (v.length > 32) v = v.subarray(1);
      return concat([new Uint8Array(32 - v.length), v]);
    };
    return { tbs: der.slice(tbs.at, tbs.end), sig: concat(children(der, tlv(der, bits.body + 1)).map(int)) };
  }

  const pemToDer = (pem) => (String(pem).match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g) || [])
    .map((p) => unb64(p.replace(/-----[^-]+-----|\s+/g, '')));

  /** An Intel TDX quote (version 4) to the parts somebody signed. */
  function splitQuote(q) {
    if (q.length < SIGNED + 138 || rd16(q, 0) !== 4 || rd16(q, 2) !== 2) throw new Error('TDX quote version 4 with a P-256 key expected');
    const s = SIGNED + 4;
    if (rd16(q, s + 128) !== 6) throw new Error('unexpected certification data in the quote');
    const cd = q.subarray(s + 134, s + 134 + rd32(q, s + 130));
    const c = 450 + rd16(cd, 448);
    if (cd.length < c + 6 || rd16(cd, c) !== 5) throw new Error('the quote does not carry its certificates');
    let certs = [];
    try { certs = pemToDer(unutf8(cd.subarray(c + 6, c + 6 + rd32(cd, c + 2)))); } catch { /* damaged text: no certificates */ }
    if (certs.length < 3) throw new Error('the certificate chain in the quote is incomplete');
    return {
      signed: q.slice(0, SIGNED), signature: q.slice(s, s + 64), key: q.slice(s + 64, s + 128),
      qeReport: cd.slice(0, 384), qeSignature: cd.slice(384, 448), qeAuth: cd.slice(450, c), certs,
    };
  }

  // Named fields inside the signed bytes: [offset, length, id, label].
  const QUOTE_FIELDS = [
    [0, 48, 'quote', 'TDX quote: header'],
    [48, 16, 'quote', 'TDX quote: security versions of the TDX module'],
    [64, 48, 'quote', 'TDX quote: MRSEAM, the TDX module'],
    [112, 48, 'quote', 'TDX quote: who signed the TDX module'],
    [160, 8, 'quote', 'TDX quote: TDX module attributes'],
    [168, 8, 'quote', 'TDX quote: machine attributes (debug is off)'],
    [176, 8, 'quote', 'TDX quote: CPU features allowed'],
    [184, 48, 'quote', 'TDX quote: MRTD, the firmware that booted'],
    [232, 48, 'quote', 'TDX quote: MRCONFIGID, the app configuration'],
    [280, 48, 'quote', 'TDX quote: MROWNER'],
    [328, 48, 'quote', 'TDX quote: MROWNERCONFIG'],
    [376, 48, 'quote', 'TDX quote: RTMR0, virtual hardware'],
    [424, 48, 'quote', 'TDX quote: RTMR1, kernel'],
    [472, 48, 'quote', 'TDX quote: RTMR2, kernel command line and initrd'],
    [520, 48, 'quote', 'TDX quote: RTMR3, application events'],
    [SIGNER_AT, 32, 'signer', "TDX quote: the enclave's own Ed25519 key"],
    [NONCE_AT, 32, 'quote', 'TDX quote: the nonce'],
  ];
  const QE_FIELDS = [
    [0, 64, 'qe', 'quoting enclave: versions and attributes'],
    [64, 32, 'qe', 'quoting enclave: MRENCLAVE, its code'],
    [96, 32, 'qe', 'quoting enclave: reserved'],
    [128, 32, 'qe', "quoting enclave: MRSIGNER, Intel's key for quoting enclaves"],
    [160, 96, 'qe', 'quoting enclave: reserved'],
    [256, 4, 'qe', 'quoting enclave: product and version'],
    [260, 60, 'qe', 'quoting enclave: reserved'],
    [320, 32, 'link', 'quoting enclave: hash of the key that signs the quote'],
    [352, 32, 'qe', 'quoting enclave: reserved'],
  ];
  const CERT_FIELDS = ['version', 'serial number', 'signature algorithm', 'issuer', 'valid from and to', 'subject', 'public key', 'extensions'];

  // The four signatures of a chain, in order: who signs what.
  const CHAIN = [
    { id: 'ca', what: "Intel's platform certificate", by: "Intel's root key" },
    { id: 'pck', what: "this machine's certificate", by: 'the platform key' },
    { id: 'qe', what: "Intel's quoting enclave", by: "this machine's key" },
    { id: 'quote', what: 'the TDX quote', by: "the quoting enclave's key" },
  ];

  // ---- instructions: {program, accounts: [{key, signer, writable}], data} ----

  const PROGRAMS = {
    system: '11111111111111111111111111111111',
    ed25519: 'Ed25519SigVerify111111111111111111111111111',
    secp256r1: 'Secp256r1SigVerify1111111111111111111111111',
    memo: 'Memo4c2pN8afCj432Lb7RMVKi9PbQnnW7ewFFaV3oAH',
    memo3: 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr',
    memo1: 'Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo',
  };
  const PROGRAM_NAMES = { [PROGRAMS.system]: 'System', [PROGRAMS.ed25519]: 'Ed25519', [PROGRAMS.secp256r1]: 'Secp256r1', [PROGRAMS.memo]: 'Memo', [PROGRAMS.memo3]: 'Memo', [PROGRAMS.memo1]: 'Memo' };
  const isMemo = (program) => PROGRAM_NAMES[program] === 'Memo';
  const CURVES = { [PROGRAMS.ed25519]: 'Ed25519', [PROGRAMS.secp256r1]: 'P-256' };
  const HERE = 0xffff; // "this instruction" in a signature program's offset table

  /** Secp256r1 over up to 8 messages. items: [{key: X||Y, sig: r||s, msg}] */
  function secp256r1(items) {
    const table = [Uint8Array.of(items.length, 0)];
    const body = [];
    let at = 2 + 14 * items.length;
    for (const { key, sig, msg } of items) {
      table.push(u16(at), u16(HERE), u16(at + 64), u16(HERE), u16(at + 97), u16(msg.length), u16(HERE));
      body.push(lowS(sig), compress(key), msg);
      at += 97 + msg.length;
    }
    return { program: PROGRAMS.secp256r1, accounts: [], data: concat([...table, ...body]) };
  }

  /**
   * Ed25519 over one message. `key` and `msg` are bytes, or {ix, at, length}:
   * the program can read them from another instruction of the same transaction.
   */
  function ed25519({ key, sig, msg }) {
    const body = [];
    let at = 16;
    const place = (v) => {
      if (v.ix !== undefined) return { at: v.at, ix: v.ix, length: v.length };
      body.push(v);
      at += v.length;
      return { at: at - v.length, ix: HERE, length: v.length };
    };
    const k = place(key);
    const s = place(sig);
    const m = place(msg);
    const table = [s.at, s.ix, k.at, k.ix, m.at, m.length, m.ix].map(u16);
    return { program: PROGRAMS.ed25519, accounts: [], data: concat([Uint8Array.of(1, 0), ...table, ...body]) };
  }

  const memo = (bytes) => ({ program: PROGRAMS.memo, accounts: [], data: bytes });

  /**
   * The offset table of an Ed25519 or Secp256r1 instruction: [{sig, key, msg}], each {at, ix, length}.
   * The limits are the programs' own (agave, precompiles/src/ed25519.rs and secp256r1.rs).
   */
  function readTable(program, data) {
    const [keyLength, most] = program === PROGRAMS.ed25519 ? [32, 255] : [33, 8];
    const n = data[0];
    if (n === 0 && data.length === 2 && program === PROGRAMS.ed25519) return []; // allowed, and checks nothing
    if (!(n > 0 && n <= most && data.length >= 2 + 14 * n)) throw new Error('bad offset table in a signature instruction');
    return Array.from({ length: n }, (_, i) => {
      const w = (j) => rd16(data, 2 + 14 * i + 2 * j);
      return { sig: { at: w(0), ix: w(1), length: 64 }, key: { at: w(2), ix: w(3), length: keyLength }, msg: { at: w(4), ix: w(6), length: w(5) } };
    });
  }

  /**
   * What the signature instruction `i` of a transaction checks: [{curve, ix, row, of, sig, key, msg, at}].
   * An offset may lead into any instruction of the transaction, so `at` keeps where each part was
   * read: {sig, key, msg}, each {ix, at, length}.
   */
  function signatures(tx, i) {
    const { program, data } = tx.instructions[i];
    return readTable(program, data).map((r, row, all) => {
      const out = { curve: CURVES[program], ix: i, row, of: all.length, at: {} };
      for (const part of ['sig', 'key', 'msg']) {
        const { at, length } = r[part];
        const ix = r[part].ix === HERE ? i : r[part].ix;
        const from = tx.instructions[ix];
        if (!from || at + length > from.data.length) throw new Error('a signature instruction points outside the transaction');
        out[part] = from.data.slice(at, at + length);
        out.at[part] = { ix, at, length };
      }
      return out;
    });
  }

  // ---- transactions ----

  const LIMIT = { legacy: 1232, v0: 1232, v1: 4096 };
  const shortvec = (n) => { const o = []; do { o.push(n > 127 ? n & 127 | 128 : n); n >>= 7; } while (n); return Uint8Array.from(o); };

  /**
   * Serialises a transaction whose only signer is the fee payer, with zeroes where its signature goes.
   * {version: 'v1' | 'legacy', payer, blockhash, instructions, cu, data} -> {bytes, message: [start, end], signatureAt}
   */
  function build({ version = 'v1', payer, blockhash, instructions, cu = 20000, data = 65536, limit = LIMIT[version] }) {
    const keys = [{ key: payer, signer: true, writable: true }];
    const add = (key, signer, writable) => {
      const k = keys.find((x) => x.key === key);
      if (k) { k.signer = k.signer || signer; k.writable = k.writable || writable; } else keys.push({ key, signer, writable });
    };
    for (const ix of instructions) for (const a of ix.accounts || []) add(a.key, !!a.signer, !!a.writable);
    for (const ix of instructions) add(ix.program, false, false);
    const rank = (k) => (k.signer ? 0 : 2) + (k.writable ? 0 : 1);
    keys.sort((a, b) => rank(a) - rank(b)); // stable, so the payer stays first
    if (keys.filter((k) => k.signer).length !== 1) throw new Error('only the fee payer can sign');
    const index = (key) => keys.findIndex((k) => k.key === key);
    const header = Uint8Array.of(1, 0, keys.filter((k) => !k.signer && !k.writable).length);
    const addresses = keys.map((k) => b58decode(k.key, 32));
    const recent = b58decode(blockhash, 32);
    const ixs = instructions.map((ix) => ({ program: index(ix.program), accounts: Uint8Array.from((ix.accounts || []).map((a) => index(a.key))), data: ix.data }));

    let message;
    let out;
    if (version === 'v1') {
      message = concat([
        Uint8Array.of(0x81), header,
        u32(1 << 2 | 1 << 3), // this transaction sets a compute unit limit and a loaded account data limit
        recent, Uint8Array.of(ixs.length, keys.length), ...addresses, u32(cu), u32(data),
        ...ixs.map((ix) => concat([Uint8Array.of(ix.program, ix.accounts.length), u16(ix.data.length)])),
        ...ixs.map((ix) => concat([ix.accounts, ix.data])),
      ]);
      out = { version, bytes: concat([message, new Uint8Array(64)]), message: [0, message.length], signatureAt: message.length };
    } else {
      message = concat([
        header, shortvec(keys.length), ...addresses, recent, shortvec(ixs.length),
        ...ixs.map((ix) => concat([Uint8Array.of(ix.program), shortvec(ix.accounts.length), ix.accounts, shortvec(ix.data.length), ix.data])),
      ]);
      out = { version: 'legacy', bytes: concat([shortvec(1), new Uint8Array(64), message]), message: [65, 65 + message.length], signatureAt: 1 };
    }
    if (out.bytes.length > limit) throw new Error(`the transaction is ${out.bytes.length} bytes, the limit is ${limit}`);
    return out;
  }

  /**
   * Reads a legacy, v0 or v1 transaction. `frame` names every byte that is not instruction data.
   * Malformed ones are refused by the rules validators use, so that nothing can read one way here
   * and another way there (SIMD-0385; agave-transaction-view, transaction_frame.rs and sanitize.rs).
   */
  function parse(b) {
    const frame = [];
    const tx = { version: 'legacy', signatures: [], keys: [], instructions: [], frame };
    const need = (ok, why) => { if (!ok) throw new Error(`not a valid transaction: ${why}`); };
    let o = 0;
    const take = (n, label) => {
      need(o + n <= b.length, 'it is cut short');
      if (label && n) frame.push({ id: 'frame', label, start: o, end: o + n });
      o += n;
      return b.subarray(o - n, o);
    };
    const count = (label) => {
      const from = o;
      let n = 0;
      for (let i = 0, x = 128; x & 128; i++) {
        x = take(1)[0];
        need(!(i && !x) && !(i === 2 && x > 3), 'bad length'); // one spelling per number, at most 16 bits
        n |= (x & 127) << 7 * i;
      }
      if (label) frame.push({ id: 'frame', label, start: from, end: o });
      return n;
    };
    const signers = (n) => {
      for (let i = 0; i < n; i++) tx.signatures.push(take(64, i ? "another signer's signature" : "the fee payer's signature"));
    };
    const addresses = (n) => {
      for (let i = 0; i < n; i++) {
        const key = b58encode(take(32));
        const name = PROGRAM_NAMES[key];
        frame.push({ id: 'frame', label: i === 0 ? 'address: who pays the fee' : name ? `address: the ${name} program` : 'address', start: o - 32, end: o });
        tx.keys.push(key);
      }
    };
    let borrowed = 0; // addresses that a v0 transaction takes from lookup tables; programs never come from there
    need(!(b[0] & 128) || b[0] === 0x81, 'unknown version');
    if (b[0] === 0x81) {
      tx.version = 'v1';
      take(1, 'transaction version 1');
      tx.header = Array.from(take(3, 'signer counts'));
      const mask = rd32(take(4, 'which limits follow'), 0);
      need(!(mask >>> 5) && (mask & 3) % 3 === 0, 'unknown limits'); // the priority fee takes both of its bits
      tx.blockhash = b58encode(take(32, 'recent blockhash'));
      const ixCount = take(1, 'number of instructions')[0];
      addresses(take(1, 'number of addresses')[0]);
      const fee = mask & 3 ? take(8, 'priority fee') : null;
      const word = (bit, label) => (mask & 1 << bit ? rd32(take(4, label), 0) : null);
      tx.limits = { priority: fee ? rd32(fee, 0) + rd32(fee, 4) * 4294967296 : null, cu: word(2, 'compute unit limit'), data: word(3, 'loaded account data limit'), heap: word(4, 'heap size') };
      const heads = Array.from({ length: ixCount }, () => take(4, 'instruction header'));
      for (const h of heads) {
        const accounts = Array.from(take(h[1], 'account indexes'));
        tx.instructions.push({ program: tx.keys[h[0]], accounts, at: o, data: take(rd16(h, 2)) });
      }
      tx.message = [0, o];
      signers(tx.header[0]);
    } else {
      signers(count('number of signatures'));
      const start = o;
      if (b[o] & 128) {
        need(b[o] === 0x80, 'unknown version');
        tx.version = 'v0';
        take(1, 'transaction version 0');
      }
      tx.header = Array.from(take(3, 'signer counts'));
      addresses(count('number of addresses'));
      tx.blockhash = b58encode(take(32, 'recent blockhash'));
      for (let n = count('number of instructions'); n > 0; n--) {
        const from = o;
        const program = take(1)[0];
        const accounts = Array.from(take(count()));
        const length = count();
        frame.push({ id: 'frame', label: 'instruction header', start: from, end: o });
        tx.instructions.push({ program: tx.keys[program], accounts, at: o, data: take(length) });
      }
      if (tx.version === 'v0') {
        for (let n = count('number of lookup tables'); n > 0; n--) {
          take(32, 'lookup table');
          const got = take(count('lookup count'), 'lookup indexes').length + take(count('lookup count'), 'lookup indexes').length;
          need(got, 'a lookup table without indexes');
          borrowed += got;
        }
      }
      tx.message = [start, b.length];
    }
    need(o === b.length, 'bytes after its end');
    need(b.length <= LIMIT[tx.version], `${b.length} bytes, the limit is ${LIMIT[tx.version]}`);
    const [signing, signingOnly, readOnly] = tx.header; // who signs, who signs but cannot be written to, who is only read
    need(signing > signingOnly && signing === tx.signatures.length && signing + readOnly <= tx.keys.length, 'the signer counts do not add up');
    need(new Set(tx.keys).size === tx.keys.length, 'an address is listed twice');
    for (const ix of tx.instructions) {
      need(ix.program && ix.program !== tx.keys[0], 'an instruction without a program'); // the fee payer cannot be one
      need(ix.accounts.every((i) => i < tx.keys.length + borrowed), 'an instruction points at an address that is not there');
    }
    return tx;
  }

  /**
   * A map of every byte: [{id, label, start, end}], in order and without gaps. It is read from
   * the bytes themselves, not from whoever built them. Intel, the machine and the enclave are
   * named only when the links of the proof hold (readProof); any other signature is just a signature.
   */
  function describe(bytes) {
    const tx = parse(bytes);
    let proof = null;
    try { proof = readProof(tx); } catch { /* no proof in it */ }
    const named = proof && proof.ok ? proof.steps : [];
    const PLAIN = { id: 'other', what: 'a message', by: 'a key' };

    // Every byte is painted with what it is. A later coat covers an earlier one.
    const coat = new Array(bytes.length);
    const paint = (start, length, id, label) => coat.fill({ id, label }, start, start + length);
    for (const f of tx.frame) paint(f.start, f.end - f.start, f.id, f.label);
    for (const ix of tx.instructions) paint(ix.at, ix.data.length, ...(isMemo(ix.program) ? ['memo', 'memo'] : ['other', 'instruction data']));
    tx.instructions.forEach((ix, i) => {
      let rows;
      try { rows = CURVES[ix.program] ? signatures(tx, i) : []; } catch { return; } // bent offsets: Solana refuses them
      if (!rows.length) return;
      paint(ix.at, ix.data.length, 'unused', 'not used');
      paint(ix.at, 2 + 14 * rows.length, 'table', `${PROGRAM_NAMES[ix.program]}: where each signature, key and message is`);
      for (const r of rows) {
        const step = named.find((x) => x.ix === i && x.row === r.row) || PLAIN;
        if (r.at.sig.ix === i) paint(ix.at + r.at.sig.at, 64, 'sig', `signature over ${step.what}`);
        if (r.at.key.ix === i) paint(ix.at + r.at.key.at, r.key.length, 'key', `key: ${step.by}`);
        const from = tx.instructions[r.at.msg.ix];
        const start = from.at + r.at.msg.at;
        const fields = (list) => { for (const [at, n, id, label] of list) paint(start + at, n, id, label); };
        if (step.id === 'answer') paint(start, r.msg.length, 'answer', `${isMemo(from.program) ? 'memo: ' : ''}what ${proof.quote ? 'the enclave' : 'was'} signed (model, request hash, answer hash)`);
        else if (step.id === 'quote') {
          fields(QUOTE_FIELDS);
          if (proof.fresh) paint(start + NONCE_AT, 32, 'nonce', "TDX quote: the nonce, this transaction's blockhash");
        } else if (step.id === 'qe') fields(QE_FIELDS);
        else if (step.id === 'ca' || step.id === 'pck') {
          const t = readTbs(r.msg);
          paint(start, r.msg.length, step.id, `${step.what}: header`);
          fields(t.fields.map((f, j) => [f.at, f.end - f.at, step.id, `${step.what}: ${CERT_FIELDS[j] || 'more'}`]));
          paint(start + t.keyAt, 64, 'link', `${step.what}: the key that signs the next step`);
        } else if (r.at.msg.ix === i) paint(start, r.msg.length, step.id, `signed: ${step.what}`);
      }
    });
    return coat.reduce((map, part, at) => {
      if (at && coat[at - 1] === part) map[map.length - 1].end = at + 1;
      else map.push({ ...part, start: at, end: at + 1 });
      return map;
    }, []);
  }

  // ---- proofs ----

  /**
   * The three instructions that prove one answer, from Intel's root key to its last byte:
   *   0  Secp256r1, four signatures: root key > platform certificate > machine certificate > quoting enclave > TDX quote
   *   1  Ed25519, the enclave's signature. The key is read out of the quote, the message out of the memo.
   *   2  Memo: the text the enclave signed.
   * Nothing is copied: the key and the text are in the transaction once, where they were signed.
   */
  function chainInstructions({ quote, signature, text }) {
    const q = splitQuote(quote);
    const machine = splitCert(q.certs[0]);
    const platform = splitCert(q.certs[1]);
    const signed = secp256r1([
      { key: unhex(INTEL.rootKey), sig: platform.sig, msg: platform.tbs },
      { key: readTbs(platform.tbs).key, sig: machine.sig, msg: machine.tbs },
      { key: readTbs(machine.tbs).key, sig: q.qeSignature, msg: q.qeReport },
      { key: q.key, sig: q.signature, msg: q.signed },
    ]);
    const message = utf8(text);
    const quoteAt = readTable(signed.program, signed.data)[3].msg.at;
    return [
      signed,
      ed25519({ key: { ix: 0, at: quoteAt + SIGNER_AT, length: 32 }, sig: signature, msg: { ix: 2, at: 0, length: message.length } }),
      memo(message),
    ];
  }

  /** One self-contained instruction: the enclave's signature over the answer. It fits next to any action. */
  const answerInstruction = ({ signer, signature, text }) => ed25519({ key: signer, sig: signature, msg: utf8(text) });

  // The text an enclave signs: "<model>:<sha256 of the request>:<sha256 of the answer>", from some
  // enclaves without the model. Printable ASCII only, because it ends up on people's screens.
  const ANSWER = /^(?:([!-~]{1,200}):)?([0-9a-f]{64}):([0-9a-f]{64})$/;

  /** Those three parts, read from the signed bytes or their text, or null. */
  function readText(signed) {
    let text = signed;
    if (typeof text !== 'string') try { text = unutf8(signed); } catch { return null; }
    const m = ANSWER.exec(text);
    return m && { text, model: m[1] || null, requestHash: m[2], responseHash: m[3] };
  }

  /**
   * Reads a proof back out of a transaction, whoever built it. Solana checks the signatures (and
   * solana/prove.js again). This checks what Solana does not: that each key is the one the step
   * before it vouched for, and that what it signed is what it is called. `links` holds those
   * checks with the step they belong to. `ok` means nothing until the signatures are checked too.
   */
  function readProof(tx) {
    if (tx instanceof Uint8Array) tx = parse(tx);
    const rows = tx.instructions.flatMap((ix, i) => (CURVES[ix.program] ? signatures(tx, i) : []));
    const answers = rows.filter((r) => r.curve === 'Ed25519' && readText(r.msg));
    if (!answers.length) throw new Error('no signed answer in this transaction');
    const chain = rows.filter((r) => r.curve === 'P-256' && r.of === CHAIN.length).slice(0, CHAIN.length);
    const [ca, pck] = chain.slice(0, 2).map((r) => { try { return readTbs(r.msg); } catch { return { subject: 'not a readable certificate' }; } });
    const [qe, q] = chain.slice(2).map((r) => r.msg);
    const signer = q && q.subarray(SIGNER_AT, SIGNER_AT + 32);
    const a = (q && answers.find((r) => equal(r.key, signer))) || answers[0];

    const out = {
      ok: true, kind: q ? 'chain' : 'answer', version: tx.version, blockhash: tx.blockhash, links: [], quote: null, valid: null, fresh: false,
      answers: answers.length, answer: { ...readText(a.msg), signer: hex(a.key), signature: hex(a.sig) },
      steps: chain.map((r, i) => ({ ...r, ...CHAIN[i] })).concat({ ...a, id: 'answer', what: 'the answer', by: q ? 'the key inside the quote' : "the signer's key" }),
    };
    const link = (step, label, test, detail = '') => {
      let ok = false;
      try { ok = !!test(); } catch { /* what cannot be read is not proven */ }
      out.links.push({ step, label, ok, detail });
      out.ok = out.ok && ok;
    };
    if (q) {
      link(0, "the first key is Intel's root key", () => equal(chain[0].key, compress(unhex(INTEL.rootKey))));
      link(0, 'it signed an Intel platform certificate', () => /^Intel SGX PCK (Platform|Processor) CA$/.test(ca.subject) && ca.issuer === 'Intel SGX Root CA', ca.subject);
      link(1, "that certificate's key signed the machine's certificate", () => equal(chain[1].key, compress(ca.key)) && pck.subject === 'Intel SGX PCK Certificate' && pck.issuer === ca.subject, pck.subject);
      link(2, "the machine's key signed Intel's quoting enclave, debug off", () => qe.length === 384 && equal(chain[2].key, compress(pck.key))
        && hex(qe.subarray(128, 160)) === INTEL.qeSigner && rd16(qe, 256) === INTEL.qeProduct && !(qe[48] & 2));
      link(3, 'the quoting enclave names the key that signed the quote', () => equal(qe.subarray(320, 384), concat([sha256(concat([decompress(chain[3].key), unhex(INTEL.qeAuth)])), new Uint8Array(32)])));
      link(3, 'the quote is an Intel TDX quote, debug off', () => q.length === SIGNED && rd16(q, 0) === 4 && rd16(q, 2) === 2 && rd32(q, 4) === 0x81 && q[168] === 0);
      link(4, 'the key in the quote is the key that signed the answer', () => equal(signer, a.key));
    }
    // A memo is what people read in an explorer. One that looks like an answer has to be a signed one.
    const memos = tx.instructions.filter((ix) => isMemo(ix.program));
    const loose = memos.filter((ix) => !answers.some((r) => equal(r.key, a.key) && equal(r.msg, ix.data)));
    if (memos.some((ix) => readText(ix.data))) link(out.steps.length - 1, 'the memo is exactly the text that was signed', () => !loose.some((ix) => readText(ix.data)));
    out.unsignedMemos = loose.length;

    if (q && q.length === SIGNED) {
      const part = (at, n) => hex(q.subarray(at, at + n));
      out.quote = { nonce: b58encode(q.subarray(NONCE_AT, NONCE_AT + 32)), tcb: part(48, 16), mrtd: part(184, 48), mrconfigid: part(232, 48), rtmr: [376, 424, 472, 520].map((at) => part(at, 48)) };
      out.fresh = out.quote.nonce === tx.blockhash && !isDurable(tx);
    }
    if (q && ca.key && pck.key) out.valid = { from: Math.max(ca.notBefore, pck.notBefore), to: Math.min(ca.notAfter, pck.notAfter) };
    return out;
  }

  /**
   * True for a transaction that begins by advancing a nonce account. The blockhash in it is then a
   * stored value that never expires, so it says nothing about time.
   */
  function isDurable(tx) {
    const ix = tx.instructions[0];
    return !!ix && ix.program === PROGRAMS.system && ix.data.length >= 4 && rd32(ix.data, 0) === 4;
  }

  return {
    concat, equal, hex, unhex, utf8, unutf8, b64, unb64, sha256, b58encode, b58decode, shortvec,
    lowS, compress, decompress, INTEL, SIGNER_AT, NONCE_AT, splitQuote, splitCert, readTbs, pemToDer,
    PROGRAMS, PROGRAM_NAMES, LIMIT, CHAIN, secp256r1, ed25519, memo, isMemo, readTable, signatures, build, parse, describe,
    chainInstructions, answerInstruction, readText, readProof, isDurable,
  };
});
