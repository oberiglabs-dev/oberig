/*
 * Oberig checks, in the browser: the part Solana leaves to the reader.
 *
 *   review(bytes)       every signature again with WebCrypto, and every link between them
 *   forge(...)          five valid signatures by keys made on the spot: why the links matter
 *   pair() / judge(b)   a throwaway secret key next to a signature, and the test that tells them apart
 *
 * Every key here is made in this page, used once and dropped. None is stored, shown to
 * anybody else or sent.
 *
 * Classic script: window.OberigChecks. Needs wire.js.
 */
(function () {
  'use strict';

  const W = window.OberigWire;
  const S = window.crypto && window.crypto.subtle;
  if (!W) return;

  const P256 = { name: 'ECDSA', namedCurve: 'P-256' };
  const ES256 = { name: 'ECDSA', hash: 'SHA-256' };
  const ED = { name: 'Ed25519' };
  const raw = async (key) => new Uint8Array(await S.exportKey('raw', key));

  // ---- Oberig's half of a proof ----

  /** true or false, or null when this browser cannot check that curve. */
  async function verifyStep(s) {
    if (!S) return null;
    try {
      if (s.curve === 'Ed25519') return await S.verify(ED, await S.importKey('raw', s.key, ED, false, ['verify']), s.sig, s.msg);
      const key = await S.importKey('raw', W.concat([Uint8Array.of(4), W.decompress(s.key)]), P256, false, ['verify']);
      return await S.verify(ES256, key, s.sig, s.msg);
    } catch (err) {
      return err && err.name === 'NotSupportedError' ? null : false;
    }
  }

  /**
   * {ok, reason, links, steps}: what `oberig check` says about the same bytes, as far as a page can.
   * `ok` is null when nothing is wrong but this browser could not check every signature.
   */
  async function review(bytes) {
    let proof;
    try { proof = W.readProof(bytes); } catch (err) { return { ok: false, reason: err.message, links: [], steps: [] }; }
    const steps = await Promise.all(proof.steps.map(verifyStep));
    const bad = steps.indexOf(false);
    const link = proof.links.find((l) => !l.ok);
    const now = Date.now();
    const dated = !proof.valid || (now >= proof.valid.from && now <= proof.valid.to);
    const reason = bad >= 0 ? `the signature over ${proof.steps[bad].what} does not match` : link ? `this is not true: ${link.label}` : dated ? '' : 'a certificate is not valid today';
    return { ok: reason ? false : steps.includes(null) ? null : true, reason, links: proof.links, steps, proof };
  }

  /**
   * A proof of an answer nobody gave. It copies the recorded certificates and quote, puts keys
   * made here in them, and signs every part again. Solana can only say that the signatures fit.
   */
  async function forge({ like, payer, blockhash, text }) {
    const pairOf = () => S.generateKey(P256, true, ['sign', 'verify']);
    const [root, platform, machine, quoting, enclave] = await Promise.all([pairOf(), pairOf(), pairOf(), pairOf(), S.generateKey(ED, true, ['sign', 'verify'])]);
    const point = async (pair) => (await raw(pair.publicKey)).slice(1); // X || Y, without the 04 in front
    const sign = async (pair, msg) => new Uint8Array(await S.sign(ES256, pair.privateKey, msg));
    const [ca, pck, qe, quote] = W.readProof(like).steps.map((s) => s.msg.slice());
    ca.set(await point(platform), W.readTbs(ca).keyAt);
    pck.set(await point(machine), W.readTbs(pck).keyAt);
    qe.set(W.sha256(W.concat([await point(quoting), W.unhex(W.INTEL.qeAuth)])), 320);
    quote.set(await raw(enclave.publicKey), W.SIGNER_AT);
    quote.set(W.b58decode(blockhash, 32), W.NONCE_AT);
    const signed = W.secp256r1([
      { key: await point(root), sig: await sign(root, ca), msg: ca },
      { key: await point(platform), sig: await sign(platform, pck), msg: pck },
      { key: await point(machine), sig: await sign(machine, qe), msg: qe },
      { key: await point(quoting), sig: await sign(quoting, quote), msg: quote },
    ]);
    const message = W.utf8(text);
    const quoteAt = W.readTable(signed.program, signed.data)[3].msg.at;
    const answer = new Uint8Array(await S.sign(ED, enclave.privateKey, message));
    return W.build({
      payer: W.b58encode(payer), blockhash,
      instructions: [signed, W.ed25519({ key: { ix: 0, at: quoteAt + W.SIGNER_AT, length: 32 }, sig: answer, msg: { ix: 2, at: 0, length: message.length } }), W.memo(message)],
    });
  }

  // ---- key or signature? ----

  const PKCS8 = W.unhex('302e020100300506032b657004220420'); // DER prefix of an Ed25519 seed
  const unb64url = (s) => W.unb64(s.replace(/-/g, '+').replace(/_/g, '/'));

  /** The public key that belongs to 32 secret bytes. Any 32 bytes have one. */
  async function publicKey(seed) {
    const key = await S.importKey('pkcs8', W.concat([PKCS8, seed]), ED, true, ['sign']);
    return unb64url((await S.exportKey('jwk', key)).x);
  }

  // The test vector of RFC 8032, section 7.1, number 3. It is printed in the standard and opens
  // nothing. It is cut in pieces so that nobody's scanner takes this file for a leaked key.
  const RFC = {
    seed: ['c5aa8df43f9f837b', 'edb7442f31dcb7b1', '66d38535076f094b', '85ce3a2e0b4458f7'],
    key: ['fc51cd8e6218a1a3', '8da47ed00230f058', '0816ed13ba3303ac', '5deb911548908025'],
    sig: ['6291d657deec2402', '4827e69c3abe01a3', '0ce548a284743a44', '5e3680d7db5ac3ac', '18ff9b538d16f290', 'ae67f760984dc659', '4a7c15e9716ed28d', 'c027beceea1ec40a'],
    other: ['8313c0c85869ca72', '43d0467045523ffe', '44a62bfa6fb2f853', '23244903689469f9'], // the public key of the signature's first half
  };
  const join = (parts) => W.unhex(parts.join(''));

  /** Two times 64 bytes: a secret key with its public key, and a signature. Made now, or the printed example. */
  async function pair() {
    try {
      const [mine, other] = await Promise.all([S.generateKey(ED, true, ['sign', 'verify']), S.generateKey(ED, true, ['sign', 'verify'])]);
      const seed = new Uint8Array(await S.exportKey('pkcs8', mine.privateKey)).slice(-32);
      const key = W.concat([seed, await raw(mine.publicKey)]);
      const signature = new Uint8Array(await S.sign(ED, other.privateKey, window.crypto.getRandomValues(new Uint8Array(32))));
      await publicKey(seed); // some browsers sign but do not give the public half back
      return { key, signature, made: true };
    } catch {
      return { key: W.concat([join(RFC.seed), join(RFC.key)]), signature: join(RFC.sig), made: false };
    }
  }

  /** The test of src/solana/keys.js: the second half has to be the public key of the first half. */
  async function judge(bytes, made) {
    const [first, second] = [bytes.slice(0, 32), bytes.slice(32, 64)];
    const derived = made ? await publicKey(first) : join(W.equal(first, join(RFC.seed)) ? RFC.key : RFC.other);
    return { derived, second, isKey: W.equal(derived, second) };
  }

  window.OberigChecks = { review, forge, pair, judge, canForge: !!S };
})();
