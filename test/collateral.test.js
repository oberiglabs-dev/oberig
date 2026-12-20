'use strict';
// OBERIG_VERIFY=full: Intel PCS collateral and NVIDIA NRAS tokens.
// Real data: fixtures/redpill-full-capture.json.gz holds a report of RedPill's gateway
// with the Intel TCB info, QE identity, CRLs and NRAS tokens fetched for it in
// the same run (checked at the capture time), and the TCB info for the machine that
// made the quote in proof-tx.json. Synthetic data (helpers.pcsWorld) covers what live
// data cannot show: OutOfDate and Revoked levels, a revoked PCK certificate,
// several machines behind one model, refusals.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const V = require('../src/verify.js');
const Q = require('../src/quote.js');
const P = require('../src/pcs.js');
const N = require('../src/nras.js');
const D = require('../src/der.js');
const ui = require('../src/ui.js');
const { loadConfig } = require('../src/config.js');
const H = require('./helpers.js');

const F = H.fixture('redpill-full-capture');
const recorded = require('./fixtures/proof-tx.json');
const NOW = new Date(F.captured);
const status = (rows, id) => (rows.find((c) => c.id === id) || {}).status;
const detail = (rows, id) => (rows.find((c) => c.id === id) || {}).detail || '';
/** Two machines on two platforms: RedPill's gateway, and the one that made the recorded proof. */
const quotes = () => [F.report.intel_quote, recorded.quote].map((quote) => {
  const q = Q.parseQuote(quote);
  return { q, pems: Q.verifyQuoteChain(q, { now: NOW }).pems };
});
const GPUS = JSON.parse(F.report.nvidia_payload);

/** fetch serving the capture. edit(url, {body, headers}) may change an Intel response. */
function captureFetch({ edit, gpu, log } = {}) {
  return async (url, init = {}) => {
    if (log) log.push(url);
    const u = new URL(url);
    if (u.host === 'api.redpill.ai') return new Response(JSON.stringify(F.report), { status: 200, headers: { 'content-type': 'application/json' } });
    if (u.pathname === '/v3/attest/gpu') {
      assert.deepEqual(JSON.parse(init.body).evidence_list, GPUS.evidence_list, 'the evidence goes to NVIDIA as it came');
      const answer = JSON.parse(JSON.stringify(F.nras.answers[0]));
      return new Response(JSON.stringify(gpu ? gpu(answer) : answer), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (u.pathname === '/.well-known/jwks.json') return new Response(JSON.stringify(F.nras.jwks), { status: 200 });
    const hit = F.intel[url];
    if (!hit) return new Response('not found', { status: 404 });
    let r = { body: hit.bodyText != null ? Buffer.from(hit.bodyText, 'utf8') : Buffer.from(hit.bodyBase64, 'base64'), headers: { ...hit.headers } };
    if (edit) r = edit(url, r) || r;
    return new Response(r.body, { status: 200, headers: r.headers });
  };
}

const cfgFull = (extra = {}) => loadConfig({ provider: 'redpill', model: F.model, verifyMode: 'full', ...extra }, {});

// ---- real data ----

test('live capture: the PCK certificate carries FMSPC, PCE ID and TCB components', () => {
  const [gateway, other] = quotes().map(({ pems }) => D.sgxExtension(new crypto.X509Certificate(pems[0]).raw));
  assert.equal(gateway.fmspc, '20a06f000000');
  assert.equal(gateway.pceId, '0000');
  assert.equal(gateway.pcesvn, 13);
  assert.equal(gateway.comps.length, 16);
  assert.equal(other.fmspc, '90c06f000000');
});

test('live capture: Intel collateral verifies for both machines, TCB UpToDate', async () => {
  for (const { q, pems } of quotes()) {
    const r = await P.checkCollateral(q, pems, { now: NOW }, { fetch: captureFetch(), cache: new Map() });
    for (const id of ['pcs-tcbinfo', 'pcs-qeidentity', 'pck-revocation', 'qe-identity', 'tdx-module', 'tcb']) assert.equal(status(r.checks, id), 'ok', `${id}: ${detail(r.checks, id)}`);
    assert.equal(r.tcbStatus, 'UpToDate');
  }
});

test('live capture: NRAS tokens verify (ES384 with the NRAS key, our nonce, not expired, 2/2 GPUs)', () => {
  const r = N.checkNrasResult(F.nras.answers[0], GPUS, F.nonce, F.nras.jwks.keys, NOW.getTime());
  for (const c of r.checks) assert.equal(c.status, 'ok', `${c.id}: ${c.detail}`);
  assert.equal(r.passed, 2);
});

test('full mode end to end on the live capture: every new check passes and the receipt shows them', async () => {
  const r = await V.attest(cfgFull(), { fetch: captureFetch(), nonce: F.nonce, now: NOW, cache: new Map() });
  assert.equal(r.ok, true, r.error);
  for (const id of ['quote-chain', 'config', 'pcs-tcbinfo', 'pcs-qeidentity', 'pck-revocation', 'qe-identity', 'tdx-module', 'tcb', 'gpu-tokens', 'gpu-fresh', 'gpu-verdict']) {
    assert.equal(status(r.checks, id), 'ok', `${id}: ${detail(r.checks, id)}`);
  }
  assert.deepEqual(r.tcb, { model: null, gateway: 'UpToDate' });
  assert.match(detail(r.checks, 'gpu-tokens'), /1 overall \+ 2 GPU tokens/);
  assert.match(detail(r.checks, 'gpu-verdict'), /2\/2 GPUs pass$/);
  const text = ui.enclaveReceipt({ time: NOW.getTime(), hash: 'ab'.repeat(32), id: 'ab12', attestation: r }, { service: cfgFull().service });
  assert.match(text, /mode {6}full · Intel PCS collateral and NVIDIA NRAS checked here/);
  assert.match(text, /✓ {2}Intel TCB status: UpToDate/);
  assert.match(text, /✓ {2}GPU verdict \(NVIDIA NRAS\)/);
});

test('default mode stays local: only the provider is contacted', async () => {
  const log = [];
  const r = await V.attest(cfgFull({ verifyMode: 'local' }), { fetch: captureFetch({ log }), nonce: F.nonce, now: NOW, cache: new Map() });
  assert.equal(r.ok, true, r.error);
  assert.deepEqual([...new Set(log.map((u) => new URL(u).host))], ['api.redpill.ai']);
  assert.equal(status(r.checks, 'tcb'), 'skip');
  assert.equal(status(r.checks, 'gpu-verdict'), 'skip');
});

test('collateral is fetched once per URL and reused from the in-memory cache', async () => {
  const log = [];
  const cache = new Map();
  const f = captureFetch({ log });
  for (const { q, pems } of quotes()) await P.checkCollateral(q, pems, { now: NOW }, { fetch: f, cache });
  assert.equal(log.length, new Set(log).size);
  assert.equal(log.length, 5); // TCB info for each of the two platforms, QE identity, PCK CRL, Root CA CRL
});

// ---- negative cases on real data ----

test('tampered TCB info: one changed byte breaks Intel\'s signature', async () => {
  const [{ q, pems }] = quotes();
  const edit = (url, r) => (url.includes('/tcb?') ? { ...r, body: Buffer.from(r.body.toString('latin1').replace(/("tcbEvaluationDataNumber":)(\d+)/, (m, key, n) => key + (Number(n) + 1)), 'latin1') } : r);
  const r = await P.checkCollateral(q, pems, { now: NOW }, { fetch: captureFetch({ edit }), cache: new Map() });
  assert.equal(status(r.checks, 'pcs-tcbinfo'), 'fail');
  assert.match(detail(r.checks, 'pcs-tcbinfo'), /signature does not verify/);
  assert.equal(status(r.checks, 'tcb'), 'fail');
  assert.equal(r.tcbStatus, null);
});

test('tampered signature value on the QE identity is caught', async () => {
  const [{ q, pems }] = quotes();
  const edit = (url, r) => {
    if (!url.includes('/qe/identity')) return r;
    const t = r.body.toString('latin1');
    const i = t.indexOf('"signature":"') + 13;
    return { ...r, body: Buffer.from(t.slice(0, i) + (t[i] === '0' ? '1' : '0') + t.slice(i + 1), 'latin1') };
  };
  const r = await P.checkCollateral(q, pems, { now: NOW }, { fetch: captureFetch({ edit }), cache: new Map() });
  assert.equal(status(r.checks, 'pcs-qeidentity'), 'fail');
  assert.match(detail(r.checks, 'pcs-qeidentity'), /signature does not verify/);
});

test('wrong FMSPC: a genuine Intel TCB info for another platform is refused', async () => {
  const [{ q, pems }] = quotes();
  const other = P.URLS.tcb('90c06f000000');
  const edit = (url, r) => (url === P.URLS.tcb('20a06f000000') ? { body: Buffer.from(F.intel[other].bodyText), headers: F.intel[other].headers } : r);
  const r = await P.checkCollateral(q, pems, { now: NOW }, { fetch: captureFetch({ edit }), cache: new Map() });
  assert.equal(status(r.checks, 'pcs-tcbinfo'), 'fail');
  assert.match(detail(r.checks, 'pcs-tcbinfo'), /FMSPC 90c06f000000.*20a06f000000/);
});

test('issuer chain that does not end at the pinned Intel root is refused', async () => {
  const [{ q, pems }] = quotes();
  const tc = H.testChain();
  const edit = (url, r) => (url.includes('/tcb?') ? { ...r, headers: { ...r.headers, 'tcb-info-issuer-chain': encodeURIComponent(tc.pem.split('-----END CERTIFICATE-----\n').slice(1).join('-----END CERTIFICATE-----\n')) } } : r);
  const r = await P.checkCollateral(q, pems, { now: NOW }, { fetch: captureFetch({ edit }), cache: new Map() });
  assert.equal(status(r.checks, 'pcs-tcbinfo'), 'fail');
  assert.match(detail(r.checks, 'pcs-tcbinfo'), /pinned Intel SGX Root CA/);
});

test('expired collateral: after nextUpdate the TCB info, QE identity and CRLs are refused', async () => {
  const [{ q, pems }] = quotes();
  const later = new Date(Date.parse(JSON.parse(F.intel[P.URLS.qe()].bodyText).enclaveIdentity.nextUpdate) + 86400000);
  const r = await P.checkCollateral(q, pems, { now: later }, { fetch: captureFetch(), cache: new Map() });
  assert.match(detail(r.checks, 'pcs-tcbinfo'), /expired/);
  assert.match(detail(r.checks, 'pcs-qeidentity'), /expired/);
  assert.match(detail(r.checks, 'pck-revocation'), /expired/);
  assert.equal(status(r.checks, 'tcb'), 'fail');
  const early = new Date(Date.parse(JSON.parse(F.intel[P.URLS.qe()].bodyText).enclaveIdentity.issueDate) - 86400000);
  const e = await P.checkCollateral(q, pems, { now: early }, { fetch: captureFetch(), cache: new Map() });
  assert.match(detail(e.checks, 'pcs-qeidentity'), /not valid yet/);
});

test('tampered CRL is refused (signature by the PCK CA)', async () => {
  const [{ q, pems }] = quotes();
  const edit = (url, r) => {
    if (!url.includes('pckcrl')) return r;
    const b = Buffer.from(r.body);
    b[b.length - 5] ^= 1; // inside the signature
    return { ...r, body: b };
  };
  const r = await P.checkCollateral(q, pems, { now: NOW }, { fetch: captureFetch({ edit }), cache: new Map() });
  assert.equal(status(r.checks, 'pck-revocation'), 'fail');
  assert.match(detail(r.checks, 'pck-revocation'), /PCK CRL/);
});

test('the real Intel PCK CRL parses: issuer, dates and revoked serials', () => {
  const crl = D.parseCrl(Buffer.from(F.intel[P.URLS.pckCrl('platform')].bodyBase64, 'base64'));
  const ca = new crypto.X509Certificate(quotes()[0].pems[1]);
  assert.ok(crl.revoked.size > 0);
  assert.ok(crl.thisUpdate <= NOW.getTime() && NOW.getTime() <= crl.nextUpdate);
  assert.equal(P.verifyCrl(Buffer.from(F.intel[P.URLS.pckCrl('platform')].bodyBase64, 'base64'), ca, NOW.getTime(), 'PCK CRL').revoked.size, crl.revoked.size);
  assert.equal(crl.revoked.has(D.certFields(new crypto.X509Certificate(quotes()[0].pems[0]).raw).serial), false);
});

test('bad JWT signature: a changed NRAS token signature is refused and attestation fails', async () => {
  const gpu = (answer) => {
    const t = answer[1]['GPU-1'].split('.');
    const s = Buffer.from(t[2], 'base64url');
    s[20] ^= 1;
    answer[1]['GPU-1'] = [t[0], t[1], s.toString('base64url')].join('.');
    return answer;
  };
  const r = await V.attest(cfgFull(), { fetch: captureFetch({ gpu }), nonce: F.nonce, now: NOW, cache: new Map() });
  assert.equal(r.ok, false);
  assert.equal(status(r.checks, 'gpu-tokens'), 'fail');
  assert.match(detail(r.checks, 'gpu-tokens'), /GPU-1: token signature does not verify/);
  assert.equal(status(r.checks, 'gpu-verdict'), 'fail');
});

test('NRAS tokens: unknown key, wrong nonce, expired, failed GPU claim, overall false', () => {
  const payload = GPUS;
  const ans = F.nras.answers[0];
  const keys = F.nras.jwks.keys;
  const run = (o = {}) => N.checkNrasResult(o.answer || ans, payload, o.nonce || F.nonce, o.keys || keys, o.now || NOW.getTime()).checks;
  assert.match(detail(run({ keys: [] }), 'gpu-tokens'), /not in the NRAS JWKS/);
  assert.equal(status(run({ nonce: 'cd'.repeat(32) }), 'gpu-fresh'), 'fail');
  assert.match(detail(run({ now: NOW.getTime() + 3 * 3600e3 }), 'gpu-fresh'), /validity window/);
  // A token NVIDIA did not sign cannot change a claim: re-signing with our own key fails the signature check.
  const w = H.pcsWorld();
  const own = w.nrasAnswer(payload, { result: false });
  assert.equal(status(N.checkNrasResult(own, payload, F.nonce, keys, Date.now()).checks, 'gpu-tokens'), 'fail');
  const signedFalse = N.checkNrasResult(own, payload, F.nonce, [w.jwk], Date.now()).checks;
  assert.match(detail(signedFalse, 'gpu-verdict'), /overall result is not true/);
  const badGpu = w.nrasAnswer(payload, { gpuClaims: { measres: 'fail' } });
  assert.match(detail(N.checkNrasResult(badGpu, payload, F.nonce, [w.jwk], Date.now()).checks, 'gpu-verdict'), /measres/);
});

// ---- synthetic PCS: policy, revocation, refusals. The models sign in their own enclaves, so two quotes count ----

const modelCfg = (extra = {}) => H.configFor('model', { verifyMode: 'full', ...extra });
async function synthetic(o = {}, cfg = {}) {
  const w = H.pcsWorld();
  return V.attest(o.gateway ? cfgFull({ model: 'm/one', ...cfg }) : modelCfg(cfg), { fetch: w.serve(o), rootFingerprint: w.rootFingerprint, cache: new Map() });
}

test('synthetic PCS: UpToDate platforms pass every full-mode check, all machines of the model and the gateway', async () => {
  const r = await synthetic({ machines: 2, gpus: 8 });
  assert.equal(r.ok, true, r.error);
  for (const id of ['quote-chain', 'gateway', 'pcs-tcbinfo', 'pcs-qeidentity', 'pck-revocation', 'qe-identity', 'tdx-module', 'tcb', 'gateway-tcb', 'gpu-tokens', 'gpu-fresh', 'gpu-verdict']) {
    assert.equal(status(r.checks, id), 'ok', `${id}: ${detail(r.checks, id)}`);
  }
  assert.deepEqual(r.tcb, { model: 'UpToDate', gateway: 'UpToDate' });
  assert.match(detail(r.checks, 'gpu-verdict'), /16\/16 GPUs pass \(2 candidates\)/);
  const text = ui.enclaveReceipt({ time: Date.now(), hash: 'ab'.repeat(32), id: 'ab12', attestation: r }, { service: H.MODEL_SERVICE });
  assert.match(text, /✓ {2}Intel TCB status: UpToDate/);
  assert.match(text, /✓ {2}gateway Intel TCB status: UpToDate/);
  assert.match(text, /✓ {2}GPU verdict \(NVIDIA NRAS\)/);
});

test('OutOfDate is shown as a warning and still sent; OBERIG_REQUIRE_TCB=uptodate refuses it', async () => {
  const warn = await synthetic({ tcbStatus: 'OutOfDate' });
  assert.equal(warn.ok, true, warn.error);
  assert.equal(status(warn.checks, 'tcb'), 'warn');
  assert.equal(warn.checks.find((c) => c.id === 'tcb').label, 'Intel TCB status: OutOfDate');
  assert.match(detail(warn.checks, 'tcb'), /warning only.*INTEL-SA-00000/);
  const text = ui.enclaveReceipt({ time: Date.now(), hash: 'cd'.repeat(32), id: 'cd34', attestation: warn });
  assert.match(text, /✗ {2}Intel TCB status: OutOfDate {2}warning only/);
  assert.match(text, /result {4}✓ enclave attested/);
  const strict = await synthetic({ tcbStatus: 'OutOfDate' }, { requireTcb: 'uptodate' });
  assert.equal(strict.ok, false);
  assert.equal(status(strict.checks, 'tcb'), 'fail');
  assert.match(strict.error, /Intel TCB status: OutOfDate/);
});

test('SWHardeningNeeded and ConfigurationNeeded warn; Revoked is always refused', async () => {
  for (const s of ['SWHardeningNeeded', 'ConfigurationNeeded']) {
    const r = await synthetic({ tcbStatus: s });
    assert.equal(status(r.checks, 'tcb'), 'warn', s);
    assert.equal(r.ok, true);
  }
  const rev = await synthetic({ tcbStatus: 'Revoked' });
  assert.equal(rev.ok, false);
  assert.match(detail(rev.checks, 'tcb'), /revoked by Intel/);
});

test('an OutOfDate quoting enclave or TDX module makes the platform OutOfDate', async () => {
  const qe = await synthetic({ qeStatus: 'OutOfDate' });
  assert.equal(qe.tcb.model, 'OutOfDate');
  const mod = await synthetic({ moduleStatus: 'OutOfDate', tcbStatus: 'ConfigurationNeeded' });
  assert.equal(mod.tcb.model, 'OutOfDateConfigurationNeeded');
  const rev = await synthetic({ qeStatus: 'Revoked' });
  assert.equal(rev.tcb.model, 'Revoked');
  assert.equal(rev.ok, false);
});

test('revoked serial: a PCK certificate listed in the PCK CRL is refused', async () => {
  const r = await synthetic({ revokeLeaf: true });
  assert.equal(r.ok, false);
  assert.equal(status(r.checks, 'pck-revocation'), 'fail');
  assert.match(detail(r.checks, 'pck-revocation'), new RegExp(`PCK certificate is revoked \\(serial ${H.pcsWorld().leafSerial}\\)`));
  assert.equal(status(r.checks, 'gateway'), 'fail');
});

test('synthetic PCS: expired and tampered collateral is refused', async () => {
  const exp = await synthetic({ expired: true });
  assert.equal(exp.ok, false);
  assert.match(detail(exp.checks, 'pcs-tcbinfo'), /expired/);
  const t = await synthetic({ tamper: 'tcb' });
  assert.match(detail(t.checks, 'pcs-tcbinfo'), /signature does not verify/);
  const qe = await synthetic({ tamper: 'qe' });
  assert.match(detail(qe.checks, 'pcs-qeidentity'), /signature does not verify/);
  const gpu = await synthetic({ gpu: { badSig: true } });
  assert.equal(status(gpu.checks, 'gpu-tokens'), 'fail');
  assert.equal(gpu.ok, false);
});

test('a token signed with a key newer than the cached JWKS triggers one fresh JWKS fetch', async () => {
  const w = H.pcsWorld();
  const cache = new Map();
  cache.set(N.JWKS_URL, { at: Date.now(), promise: Promise.resolve([]) }); // stale set without the signing key
  const r = await V.attest(modelCfg(), { fetch: w.serve(), rootFingerprint: w.rootFingerprint, cache });
  assert.equal(status(r.checks, 'gpu-tokens'), 'ok', detail(r.checks, 'gpu-tokens'));
  assert.equal(r.ok, true, r.error);
});

// ---- a provider whose gateway signs: its quote gets the Intel checks, the GPU verdict is about what it reports ----

const viaGateway = (o = {}, cfg = {}) => synthetic({ gateway: true, ...o }, cfg);

test('gateway kind: the gateway quote gets every Intel check, and the GPU verdict names its source', async () => {
  const r = await viaGateway({ gpus: 2 });
  assert.equal(r.ok, true, r.error);
  for (const id of ['quote-chain', 'pcs-tcbinfo', 'pcs-qeidentity', 'pck-revocation', 'qe-identity', 'tdx-module', 'tcb', 'gpu-tokens', 'gpu-fresh', 'gpu-verdict']) assert.equal(status(r.checks, id), 'ok', `${id}: ${detail(r.checks, id)}`);
  assert.deepEqual(r.tcb, { model: null, gateway: 'UpToDate' });
  assert.equal(r.checks.filter((c) => c.id === 'tcb').length, 1);
  assert.equal(r.checks.find((c) => c.id === 'gpu-verdict').label, 'GPU verdict (NVIDIA NRAS), for evidence reported by the gateway');
  assert.match(detail(r.checks, 'gpu-verdict'), /2\/2 GPUs pass/);
  assert.match(ui.banner({ cfg: cfgFull(), attestation: r }), /signer 0x.* · Intel TCB UpToDate/);
});

test('gateway kind: what full mode refuses, it refuses here too', async () => {
  const cases = [
    [{ revokeLeaf: true }, {}, 'pck-revocation'], [{ expired: true }, {}, 'pcs-tcbinfo'], [{ tamper: 'qe' }, {}, 'pcs-qeidentity'], [{ tcbStatus: 'Revoked' }, {}, 'tcb'],
    [{ tcbStatus: 'OutOfDate' }, { requireTcb: 'uptodate' }, 'tcb'], [{ gpu: { result: false } }, {}, 'gpu-verdict'], [{ gpu: { badSig: true } }, {}, 'gpu-tokens'], [{ gpu: { nonce: 'cd'.repeat(32) } }, {}, 'gpu-fresh'],
  ];
  for (const [o, cfg, id] of cases) {
    const r = await viaGateway(o, cfg);
    assert.equal(r.ok, false, JSON.stringify(o));
    assert.equal(status(r.checks, id), 'fail', `${id} ${JSON.stringify(o)}`);
  }
  assert.equal((await viaGateway({ tcbStatus: 'OutOfDate' })).ok, true, 'still only a warning without OBERIG_REQUIRE_TCB');
});

test('no GPU evidence: a warning in local mode, refused in full mode, and NVIDIA is not asked', async () => {
  const local = await viaGateway({ gpus: 0 }, { verifyMode: 'local' });
  assert.equal(local.ok, true, local.error);
  assert.equal(status(local.checks, 'gpu-nonce'), 'warn');
  const w = H.pcsWorld();
  const asked = [];
  const inner = w.serve({ gateway: true, gpus: 0 });
  const r = await V.attest(cfgFull(), { fetch: (url, init) => { asked.push(new URL(url).host); return inner(url, init); }, rootFingerprint: w.rootFingerprint, cache: new Map() });
  assert.equal(r.ok, false);
  assert.match(r.error, /no GPU evidence in the report/);
  assert.ok(!asked.includes('nras.attestation.nvidia.com'));
  const ofModel = await synthetic({ gpus: 0 });
  assert.equal(ofModel.ok, false);
  assert.equal(status(ofModel.checks, 'gpu-nonce'), 'fail');
});

test('full mode fails closed when Intel PCS cannot be reached', async () => {
  const w = H.pcsWorld();
  const inner = w.serve();
  const fetch = async (url, init) => (new URL(url).host.endsWith('trustedservices.intel.com') ? new Response('busy', { status: 503 }) : inner(url, init));
  const r = await V.attest(modelCfg(), { fetch, rootFingerprint: w.rootFingerprint, cache: new Map() });
  assert.equal(r.ok, false);
  assert.match(detail(r.checks, 'pcs-tcbinfo'), /could not fetch the TCB info \(api\.trustedservices\.intel\.com returned 503\)/);
});

// ---- pure rules ----

const level = (sgx, pcesvn, tdx, tcbStatus) => ({ tcb: { sgxtcbcomponents: sgx.map((svn) => ({ svn })), pcesvn, tdxtcbcomponents: tdx.map((svn) => ({ svn })) }, tcbStatus });
const z16 = (a) => [...a, ...new Array(16 - a.length).fill(0)];

test('TCB level matching follows Intel: SGX components, PCESVN, then TEE TCB SVN from index 2 when [1] > 0', () => {
  const info = { tcbLevels: [level(z16([4, 4]), 13, z16([9, 0, 4]), 'UpToDate'), level(z16([2, 2]), 13, z16([5, 0, 2]), 'OutOfDate')] };
  const pck = { comps: z16([4, 4]), pcesvn: 13 };
  // TEE TCB SVN[1] = 1: indexes 0 and 1 are the TDX module's, judged by its identity instead.
  assert.equal(P.matchTcbLevel(info, pck, Buffer.from(z16([3, 1, 4]))).tcbStatus, 'UpToDate');
  // TEE TCB SVN[1] = 0: all 16 are compared, so [0] = 3 < 9 drops to the next level.
  assert.equal(P.matchTcbLevel(info, pck, Buffer.from(z16([5, 0, 4]))).tcbStatus, 'OutOfDate');
  assert.equal(P.matchTcbLevel(info, { comps: z16([3, 4]), pcesvn: 13 }, Buffer.from(z16([3, 1, 4]))).tcbStatus, 'OutOfDate');
  assert.equal(P.matchTcbLevel(info, { comps: z16([4, 4]), pcesvn: 12 }, Buffer.from(z16([3, 1, 4]))), null);
});

test('status merge and policy', () => {
  assert.equal(P.converge('UpToDate', 'OutOfDate'), 'OutOfDate');
  assert.equal(P.converge('SWHardeningNeeded', 'OutOfDate'), 'OutOfDate');
  assert.equal(P.converge('ConfigurationAndSWHardeningNeeded', 'OutOfDate'), 'OutOfDateConfigurationNeeded');
  assert.equal(P.converge('ConfigurationNeeded', 'Revoked'), 'Revoked');
  assert.equal(P.converge('SWHardeningNeeded', 'UpToDate'), 'SWHardeningNeeded');
  assert.equal(P.tcbPolicy('UpToDate', 'warn'), 'ok');
  assert.equal(P.tcbPolicy('OutOfDate', 'warn'), 'warn');
  assert.equal(P.tcbPolicy('OutOfDate', 'uptodate'), 'fail');
  assert.equal(P.tcbPolicy('Revoked', 'warn'), 'fail');
  assert.equal(P.tcbPolicy('SomethingNew', 'warn'), 'fail');
});

test('QE identity: MRSIGNER, ISVPRODID, attributes and ISVSVN are all checked', () => {
  const [{ q }] = quotes();
  const id = JSON.parse(F.intel[P.URLS.qe()].bodyText).enclaveIdentity;
  assert.equal(P.matchQeIdentity(q.qeReport, id).ok, true);
  assert.match(P.matchQeIdentity(q.qeReport, { ...id, mrsigner: '00'.repeat(32) }).error, /MRSIGNER/);
  assert.match(P.matchQeIdentity(q.qeReport, { ...id, isvprodid: 1 }).error, /ISVPRODID/);
  assert.match(P.matchQeIdentity(q.qeReport, { ...id, attributes: '01000000000000000000000000000000' }).error, /ATTRIBUTES/);
  assert.match(P.matchQeIdentity(q.qeReport, { ...id, tcbLevels: [{ tcb: { isvsvn: 99 }, tcbStatus: 'UpToDate' }] }).error, /below every Intel TCB level/);
});

test('TDX module identity: TDX_<TEE TCB SVN[1]> must exist and match', () => {
  const [{ q }] = quotes();
  const info = JSON.parse(F.intel[P.URLS.tcb('20a06f000000')].bodyText).tcbInfo;
  const ok = P.matchTdxModule(info, q);
  assert.equal(ok.id, 'TDX_01');
  assert.equal(ok.status, 'UpToDate');
  assert.match(P.matchTdxModule({ ...info, tdxModuleIdentities: [] }, q).error, /no TDX module identity TDX_01/);
  const other = info.tdxModuleIdentities.map((m) => ({ ...m, mrsigner: 'ff'.repeat(48) }));
  assert.match(P.matchTdxModule({ ...info, tdxModuleIdentities: other }, q).error, /MRSIGNERSEAM/);
});

test('rawJsonValue returns the exact signed bytes, braces inside strings included', () => {
  const text = '{"a":1, "tcbInfo" : {"x":"}{\\"","y":[1,{"z":2}]},"signature":"00"}';
  assert.equal(P.rawJsonValue(text, 'tcbInfo'), '{"x":"}{\\"","y":[1,{"z":2}]}');
  assert.equal(P.rawJsonValue(text, 'signature'), '"00"');
  assert.throws(() => P.rawJsonValue(text, 'missing'), /missing/);
});

test('a synthetic CRL signed by the CA lists the revoked serial; a CRL from another key is refused', () => {
  const w = H.pcsWorld();
  const ca = new crypto.X509Certificate(w.caPem);
  const now = Date.now();
  const dates = { thisUpdate: new Date(now - 1000), nextUpdate: new Date(now + 86400000) };
  const good = H.makeCrl({ issuer: 'Intel SGX PCK Platform CA', signKey: w.ca.privateKey, revoked: [w.leafSerial], ...dates });
  assert.equal(P.verifyCrl(good, ca, now, 'PCK CRL').revoked.has(w.leafSerial), true);
  const forged = H.makeCrl({ issuer: 'Intel SGX PCK Platform CA', signKey: crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey, ...dates });
  assert.throws(() => P.verifyCrl(forged, ca, now, 'PCK CRL'), /signature does not verify/);
});

test('OBERIG_REQUIRE_TCB: warn by default, uptodate accepted, anything else rejected', () => {
  assert.equal(loadConfig({}, {}).requireTcb, 'warn');
  assert.equal(loadConfig({}, { OBERIG_REQUIRE_TCB: 'UpToDate' }).requireTcb, 'uptodate');
  assert.throws(() => loadConfig({}, { OBERIG_REQUIRE_TCB: 'yes' }), /OBERIG_REQUIRE_TCB/);
});
