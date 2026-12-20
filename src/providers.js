'use strict';
// The inference providers Oberig can stand in front of: one table, one small adapter each.
//
// An adapter holds only what differs between them: the address, the variable with the key,
// the query parameters, and where each piece of evidence sits in the attestation report.
// It never decides that something is fine. That is verify.js, with the same checks for all.
//
//   signs          'gateway'  the provider's gateway enclave signs the answer, and vouches for
//                             the machine behind it
//                  'model'    the enclave that runs the model signs it, as in the recorded
//                             sample (solana/sample.json)
//   tested         how far the adapter has been tested, in words
//   echoesNonce    false when the report does not repeat our nonce next to the quote
//   receiptHeader  the response header that names an answer's signature, if there is one
//   report(q)      query of GET /attestation/report, q = {model, nonce, algo}
//   signature(q)   query of GET /signature/<id>
//   read(body, model)  {models, gateway, problem}: the reports in the shape verify.js reads
//                  (intel_quote, signing_address, signing_algo, request_nonce, event_log,
//                  info.tcb_info.app_compose, nvidia_payload)

/**
 * RedPill and Phala run the same gateway (github.com/Dstack-TEE/private-ai-gateway). One
 * enclave answers for every model: the report is its own quote, the text it signs is
 * <request hash>:<answer hash>, and the GPU evidence is what it passes on from the machine
 * that runs the model. These are its routes for earlier clients: the receipts of the newer
 * ones sign a document of about 1 KB, too much to share a Solana transaction with a quote.
 */
const privateGateway = {
  model: 'deepseek/deepseek-v4.1-flash-1214',
  signs: 'gateway',
  tested: "attestation checked live, answer signatures written from the provider's documentation and not yet tested with a key",
  headers: {},
  echoesNonce: false,
  receiptHeader: 'x-receipt-id',
  report: ({ model, nonce, algo }) => ({ model, nonce, signing_algo: algo }),
  signature: ({ algo }) => ({ signing_algo: algo }),
  read(body, model) {
    const evidence = body && body.attestation && body.attestation.evidence;
    // For a few models the gateway passes on the report of another service, with another nonce and without its own quote.
    if (body && body.attestation_type) return { models: [], gateway: null, problem: `the report for ${model} comes from another service (${String(body.attestation_type).slice(0, 40)}) and has no quote of the gateway. Choose another model` };
    if (!evidence) return { models: [], gateway: null, problem: 'no attestation of the gateway in the report' };
    return { models: [], gateway: { ...body, event_log: evidence.event_log, info: { tcb_info: { app_compose: evidence.app_compose } } }, problem: null };
  },
};

const redpill = {
  id: 'redpill', name: 'RedPill', short: 'RedPill', base: 'https://api.redpill.ai/v1', keys: ['REDPILL_AI_API_KEY'], keyAt: 'redpill.ai/dashboard', ...privateGateway,
};

const phala = {
  id: 'phala', name: 'Phala', short: 'Phala', base: 'https://inference.phala.com/v1', keys: ['PHALA_AI_API_KEY'], keyAt: 'cloud.phala.com/dashboard', ...privateGateway,
};

// In the order in which Oberig looks for a key when no provider is named.
const PROVIDERS = { redpill, phala };

/** Who signs an answer, in words. */
const signerOf = (p) => (p.signs === 'model' ? "the model's own enclave" : `${p.short}'s gateway enclave`);

module.exports = { PROVIDERS, signerOf };
