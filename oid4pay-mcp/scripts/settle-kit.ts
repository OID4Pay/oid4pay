// Settlement kit for a merchant conformance runner.
//
// Drives a registered agent through PAR -> authorize -> (wait for the
// human) -> token -> merchant nonce -> presentation for one order-bound
// payment, then STOPS before the payment and returns what the runner
// needs to post it itself. Operator tooling only: unlike the agent
// payment calls, it waits for the approval, polling the AS status
// endpoint until the human decides or the budget runs out.
//
// The kit holds the agent's DPoP private key and a live access token:
// treat it as a secret. `dpop_private_jwk` is the ML-DSA-65 AKP private
// JWK {kty:"AKP", alg:"ML-DSA-65", pub, kid, priv}; `priv` is the 32-byte
// seed the runner signs its DPoP proofs with (there is no `d` any more).

import { randomBytes } from "node:crypto";

import {
  isAuthorizePending,
  type OID4PayClient,
  type PayArgs,
} from "../src/lib/oid4ac.js";
import { buildSdJwtPresentation } from "../src/lib/kbJwt.js";
import { generatePkcePair } from "../src/lib/pkce.js";

export interface MintSettleKitArgs {
  client: OID4PayClient;
  /** Order-bound payment arguments (prepareOrderPayment().payArgs). */
  payArgs: PayArgs;
  /** How long to wait for the human approval. Defaults to 150 s. */
  consentPollTimeoutSeconds?: number;
  pollIntervalMs?: number;
  sleep?: (ms: number) => Promise<void>;
  /** Told the approve URL when the AS asks for a human. Defaults to stderr. */
  onApprovalPending?: (approveUrl: string) => void;
}

export async function mintSettleKit(
  args: MintSettleKitArgs,
): Promise<Record<string, unknown>> {
  const { client, payArgs } = args;
  const paymentApiBase = payArgs.paymentApiBase;
  if (paymentApiBase === undefined || paymentApiBase.length === 0) {
    throw new Error("mintSettleKit needs an order-bound payment (paymentApiBase)");
  }
  const sleep =
    args.sleep ??
    ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const intervalMs = args.pollIntervalMs ?? 2000;
  const pkce = generatePkcePair();
  const par = await client.par({
    redirectUri: payArgs.redirectUri,
    resource: payArgs.merchantResource,
    scope: payArgs.scope,
    state: randomBytes(16).toString("base64url"),
    codeChallenge: pkce.codeChallenge,
    codeChallengeMethod: pkce.codeChallengeMethod,
    authorizationDetails: payArgs.authorizationDetails,
    ...(payArgs.loginHint !== undefined ? { loginHint: payArgs.loginHint } : {}),
  });
  const auth = await client.authorize(par.request_uri);
  let code: string;
  if (isAuthorizePending(auth)) {
    const announce =
      args.onApprovalPending ??
      ((url: string) => {
        process.stderr.write(`approve the payment at ${url}\n`);
      });
    announce(auth.approve_url);
    const deadline = Date.now() + (args.consentPollTimeoutSeconds ?? 150) * 1000;
    for (;;) {
      const check = await client.checkApproval(par.request_uri);
      if (check.status === "approved") {
        code = check.code;
        break;
      }
      if (check.status === "denied") {
        throw new Error("the payment approval was denied");
      }
      if (Date.now() + intervalMs >= deadline) {
        throw new Error("no approval before the timeout");
      }
      await sleep(intervalMs);
    }
  } else {
    code = auth.code;
  }
  const token = await client.token(code, pkce.codeVerifier, payArgs.redirectUri);
  if (typeof token.mandate_jwt !== "string" || token.mandate_jwt.length === 0) {
    throw new Error("the token response carried no mandate");
  }
  const merchantDomain =
    payArgs.merchantDomain ?? new URL(payArgs.merchantResource).host;
  const nonce = await client.fetchMerchantNonce("", merchantDomain, {
    ...(payArgs.offerId !== undefined ? { offerId: payArgs.offerId } : {}),
    paymentApiBase,
  });
  const presentation = await buildSdJwtPresentation({
    audience: payArgs.merchantResource,
    mandateJwt: token.mandate_jwt,
    key: client.dpopKey,
    nonce,
  });
  return {
    merchant_domain: merchantDomain,
    presentation,
    nonce,
    amount_minor: payArgs.amountMinor,
    currency: payArgs.currency,
    ...(payArgs.offerDigest !== undefined
      ? { offer_digest: payArgs.offerDigest }
      : {}),
    access_token: token.access_token,
    dpop_private_jwk: client.dpopKey.privateJwk,
  };
}
