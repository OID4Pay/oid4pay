// OID4PayClient: the end-to-end OID4AC client used by the MCP tools.
//
// Surface:
//   - register(setupToken, asUrl): RFC 7591 DCR.
//   - par(args): RFC 9126.
//   - authorize(requestUri): consumes the PAR record. Returns the auth
//     code from the AS 302, or the pending approval the AS answers when
//     a human must approve first.
//   - token(code, codeVerifier): RFC 9068. Returns
//     {access_token, token_type:"DPoP", expires_in, refresh_token,
//      mandate_jwt}.
//   - verifyMandate(merchantUrl, presentation, lineItems): POSTs to
//     the merchant's /verify-mandate path.
//   - pay(args): drives par + authorize + token + the merchant leg and
//     answers with one PayResult.
//   - requestBudgetGrant(args): asks the human for a budget once, a
//     standing spend authority of this agent client.
//   - resume(resumeToken): one step of a request that waits for a human.
//
// The agent never blocks on a human. When the AS answers "approval
// pending", pay() returns `approval_pending` at once with a resume token;
// the caller shows `approve_url` to the human and later calls resume(),
// which polls the AS status endpoint exactly once per call.
//
// Every endpoint that touches the AS gets a DPoP proof header. We
// honour DPoP nonce challenges: if the AS answers 401 with
// `WWW-Authenticate: DPoP error="use_dpop_nonce"`, we read the
// `DPoP-Nonce` response header and retry once with the nonce inside
// the proof. We never retry more than once for a given request to
// avoid an unbounded nonce-bounce loop.
//
// DPoP and private_key_jwt MUST be signed by DIFFERENT keys. The
// class accepts both keys at construction time. Both are ML-DSA-65
// keys; a StoredKey holding an Ed25519 or P-256 key is refused at
// construction with ClassicalKeyError, which tells the operator to
// generate new keys and register again.
//
// Sizes on the wire: a DPoP proof is about 8.2 KB and a JWT-AT about
// 5 KB, so a merchant payment request carries about 13 KB in its
// Authorization and DPoP headers; a client assertion (about 5 KB)
// travels in the form body.

import { randomBytes } from "node:crypto";

import { buildClientAssertion, CLIENT_ASSERTION_TYPE } from "./clientAssertion.js";
import { buildDPoPProof } from "./dpop.js";
import { buildSdJwtPresentation } from "./kbJwt.js";
import { signingKeyPair, type StoredKey } from "./jwk.js";
import { decodeJwtPayloadUnverified } from "./jwtStrict.js";
import type { AkpPublicJwk } from "./mldsa.js";
import { generatePkcePair } from "./pkce.js";
import {
  claimPendingApproval,
  deletePendingApproval,
  releasePendingApproval,
  savePendingApproval,
  type PendingApproval,
} from "../server/state.js";
import {
  checkApproveUrl,
  guardedFetch,
  readJsonCapped,
  readTextCapped,
  requireHttps,
} from "./netGuard.js";

export interface ClientConfig {
  asUrl: string;
  clientId?: string;
  dpopKey: StoredKey;
  // A SEPARATE private_key_jwt key from the DPoP key is recommended.
  // Tests pass the same key for simplicity; the constructor warns if
  // they collide.
  clientAssertionKey?: StoredKey;
  fetchImpl?: typeof fetch;
}

export interface PARArgs {
  redirectUri: string;
  resource: string;
  scope: string;
  state: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  authorizationDetails: Array<Record<string, unknown>>;
  loginHint?: string;
}

export interface PARResponse {
  request_uri: string;
  expires_in: number;
}

export interface TokenResponse {
  access_token: string;
  token_type: "DPoP";
  expires_in: number;
  refresh_token: string;
  mandate_jwt?: string;
  scope?: string;
  // RFC 9396: the granted authorization details, when the AS returns them
  // (a budget grant approval carries the AS-assigned grant_id here).
  authorization_details?: Array<Record<string, unknown>>;
}

export interface AuthorizeResult {
  code: string;
  state: string;
  iss: string;
}

// What /oauth/authorize answers (HTTP 200 JSON, no redirect) when a human
// must approve the request first, for example in scan consent mode.
export interface AuthorizePending {
  status: "approval_pending";
  approve_url: string;
  approval_code?: string;
  authorization_id?: string;
  // Seconds left on the pending approval, when the AS says so.
  expires_in?: number;
}

export function isAuthorizePending(
  result: AuthorizeResult | AuthorizePending,
): result is AuthorizePending {
  return (result as AuthorizePending).status === "approval_pending";
}

export interface RegisterArgs {
  setupToken: string;
  redirectUris: string[];
  clientName?: string;
  // The two public JWKs the AS records: one for DPoP, one for
  // private_key_jwt. These MUST be distinct keys.
  dpopPublicJwk: AkpPublicJwk;
  clientAssertionPublicJwk: AkpPublicJwk;
}

export interface RegisterResponse {
  client_id: string;
  client_id_issued_at?: number;
  // Anything else the AS returns (RFC 7591 leaves the response open).
  [k: string]: unknown;
}

export interface VerifyMandateRequestArgs {
  merchantVerifyUrl: string;
  presentation: string;
  lineItems: Array<{
    sku: string;
    qty: number;
    unit_price_minor?: number;
    currency?: string;
  }>;
  offerId?: string;
  idempotencyKey?: string;
}

export interface VerifyMandateResponse {
  ok: boolean;
  mandate_id: string;
  [k: string]: unknown;
}

// Request shape for the live merchant payment endpoint
// (POST {merchantBaseApi}/v1/oid4ac/payment). The presentation already
// embeds the merchant-issued single-use nonce inside its KB-JWT; the
// nonce is repeated on the wire so the merchant can recompute and
// match. The access token is the DPoP-bound JWT-AT minted at the token
// endpoint; the proof is bound to it via the `ath` claim.
export interface PayMerchantArgs {
  // Live-API base (library use only; no tool exposes it): the endpoints are {merchantBaseApi}/v1/oid4ac/{nonce,payment}.
  // Omit it when `paymentApiBase` is set.
  merchantBaseApi?: string;
  // Order-bound base published in the merchant's directory registration
  // (`payment_api_base`): the endpoints are {paymentApiBase}/oid4ac/{nonce,payment}.
  paymentApiBase?: string;
  merchantDomain: string;
  presentation: string;
  nonce: string;
  amountMinor: number;
  currency: string;
  accessToken: string;
  lineItems?: Array<{
    sku: string;
    qty: number;
    unit_price_minor?: number;
    currency?: string;
  }>;
  offerDigest?: string;
}

export interface PayArgs {
  redirectUri: string;
  merchantResource: string;
  // Verify-only path (library use only; no tool exposes it): the merchant verifies the mandate and
  // charges nothing. Used only when neither paymentApiBase nor
  // merchantBaseApi is set.
  merchantVerifyUrl?: string;
  // Live merchant payment endpoint base (e.g. https://api.merchant.example).
  // When provided, pay() fetches a single-use nonce, binds it into the
  // KB-JWT, and POSTs the DPoP-bound /v1/oid4ac/payment request.
  merchantBaseApi?: string;
  // Order-bound payments: the merchant's `payment_api_base` from the
  // directory (endpoints {base}/oid4ac/nonce and {base}/oid4ac/payment).
  // Takes precedence over merchantBaseApi. The nonce request then carries
  // `offerId`, so the merchant binds the nonce to that order.
  paymentApiBase?: string;
  // The merchant domain the payment is for (e.g. shop.example.com).
  // Defaults to the host of merchantResource when omitted.
  merchantDomain?: string;
  // Total amount in minor units; defaults to authorizationDetails[0]
  // amount_minor when omitted.
  amountMinor?: number;
  // ISO 4217 currency; defaults to authorizationDetails[0] currency.
  currency?: string;
  authorizationDetails: Array<Record<string, unknown>>;
  scope: string;
  lineItems: Array<{
    sku: string;
    qty: number;
    unit_price_minor?: number;
    currency?: string;
  }>;
  offerId?: string;
  offerDigest?: string;
  idempotencyKey?: string;
  // The principal's email, sent as the PAR/authorize login_hint when the
  // AS has magic-link signup enabled. Identifies the human the agent
  // acts for.
  loginHint?: string;
}

// ---------------------------------------------------------------------------
// The agent payment result. Every payment call answers with exactly one of
// these statuses; `paid` is reported only when the merchant says the
// settlement succeeded, never because of an HTTP status.
// ---------------------------------------------------------------------------

/** A human must approve. Show `approve_url`, then call resume(). */
export interface ApprovalPendingResult {
  status: "approval_pending";
  approve_url: string;
  approval_code?: string;
  request_uri: string;
  expires_in: number;
  resume_token: string;
}

/** The settlement status is `succeeded`. */
export interface PaidResult {
  status: "paid";
  order_id: string;
  settlement_id: string;
  receipt: string | null;
}

/** The settlement is not final yet. */
export interface ProcessingResult {
  status: "processing";
  order_id: string;
  settlement_id: string;
}

/** The card needs its holder (the settlement is `requires_action`). */
export interface ActionRequiredResult {
  status: "action_required";
  order_id: string;
  settlement_id: string;
}

/** Refused or failed. `failure_code` is the code the refusing party named. */
export interface FailedResult {
  status: "failed";
  error: { code: string; description?: string };
  failure_code?: string;
}

/** Verify-only path: the mandate verified and nothing was charged. */
export interface VerifiedResult {
  status: "verified";
  mandate_id: string;
}

export type PayResult =
  | ApprovalPendingResult
  | PaidResult
  | ProcessingResult
  | ActionRequiredResult
  | FailedResult
  | VerifiedResult;

/** The human approved the budget; payments inside it need no human step. */
export interface GrantedResult {
  status: "granted";
  grant_id: string;
  currency: string;
  max_total_minor: number;
  max_per_payment_minor: number;
  valid_until: number;
  payees?: string[];
  max_payments?: number;
  label?: string;
}

/** What a budget request answers. */
export type BudgetGrantResult =
  | ApprovalPendingResult
  | GrantedResult
  | FailedResult;

/** What resume() answers: the next state of the parked request. */
export type ResumeResult = PayResult | GrantedResult;

export const BUDGET_GRANT_TYPE = "oid4pay_budget_grant_v1";

/** The longest budget the AS grants, from the request time. */
export const BUDGET_GRANT_MAX_SECONDS = 30 * 86400;
const BUDGET_GRANT_MAX_PAYEES = 20;
const BUDGET_GRANT_LABEL_MAX_CHARS = 80;
// A budget asked for in whole days stays this far inside the 30 day ceiling,
// so a clock running ahead of the AS does not push it over.
const BUDGET_GRANT_CLOCK_MARGIN_SECONDS = 300;

export interface BudgetGrantArgs {
  redirectUri: string;
  /** ISO 4217 code of the budget. */
  currency: string;
  /** Lifetime cap in minor units. */
  maxTotalMinor: number;
  /** Cap per payment in minor units; at most maxTotalMinor. */
  maxPerPaymentMinor: number;
  /** Unix time (seconds) the budget ends; at most 30 days ahead. */
  validUntil?: number;
  /** Budget lifetime in whole days (1 to 30); instead of validUntil. */
  validDays?: number;
  /** Merchant audiences (https origins) the budget may pay; absent = any. */
  payees?: string[];
  /** Cap on the number of payments. */
  maxPayments?: number;
  /** Shown to the human on the approval page; at most 80 characters. */
  label?: string;
  /** How the human approves; a budget always needs a human. Defaults to scan. */
  consentModeHint?: "scan" | "dashboard";
  /** Defaults to "oid4ac:payment". */
  scope?: string;
  /** RFC 8707 resource; defaults to the AS itself (a budget spans payees). */
  resource?: string;
  loginHint?: string;
}

// Shape of the AS approval poll endpoint
// (GET {asUrl}/oauth/par/{request_uri}/status).
export interface ParStatusResponse {
  status: "pending" | "approved" | "denied";
  authorization_id?: string;
  code?: string;
}

/** One reading of the approval state of a parked request. */
export type ApprovalCheck =
  | { status: "approved"; code: string }
  | { status: "denied" }
  | { status: "pending" };

export interface AccessTokenArgs {
  redirectUri: string;
  resource: string;
  scope: string;
  authorizationDetails?: Array<Record<string, unknown>>;
}

export interface AccessTokenResult {
  access_token: string;
  token_type: "DPoP";
  expires_in: number;
  refresh_token: string;
  scope?: string;
}

/**
 * A non-2xx answer from the AS or a merchant. The message keeps the
 * status and the body text; `status` and `body` let callers tell a
 * refusal (4xx) from a fault (5xx).
 */
export class HttpStatusError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly body: string,
  ) {
    super(message);
    this.name = "HttpStatusError";
  }
}

interface DpopAwareFetch {
  json: unknown;
  status: number;
  headers: Headers;
  text: string;
}

// How long a pending approval lives when the AS does not say. The pending
// approval, not the PAR record (which lives only seconds), bounds how long
// the human has to decide.
const DEFAULT_APPROVAL_EXPIRES_IN = 900;

export class OID4PayClient {
  readonly asUrl: string;
  readonly dpopKey: StoredKey;
  readonly clientAssertionKey: StoredKey;
  readonly fetchImpl: typeof fetch;
  // The fetch the caller injected, or undefined for the runtime fetch
  // (the network guard resolves host names only on the runtime path).
  private readonly injectedFetch: typeof fetch | undefined;
  private clientId: string | undefined;

  constructor(config: ClientConfig) {
    // Fail fast on a key that cannot sign OID4AC (an Ed25519 or P-256
    // key, a seed that does not match its pub) instead of at the first proof.
    signingKeyPair(config.dpopKey);
    if (config.clientAssertionKey !== undefined) {
      signingKeyPair(config.clientAssertionKey);
    }
    requireHttps(config.asUrl, "the Authorization Server URL");
    this.asUrl = stripTrailingSlash(config.asUrl);
    this.dpopKey = config.dpopKey;
    this.clientAssertionKey = config.clientAssertionKey ?? config.dpopKey;
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch;
    this.injectedFetch = config.fetchImpl;
    if (config.clientId !== undefined) {
      this.clientId = config.clientId;
    }
  }

  // A request to the registered Authorization Server: https only, no
  // redirects (the request carries a DPoP proof or an assertion).
  private asFetch(url: string, init: RequestInit): Promise<Response> {
    return guardedFetch(this.injectedFetch, url, init, {
      what: "the Authorization Server URL",
    });
  }

  // A request to a merchant: https only, no redirects, and never to a
  // loopback, private or link-local address.
  private merchantFetch(
    url: string,
    init: RequestInit,
    what: string,
  ): Promise<Response> {
    return guardedFetch(this.injectedFetch, url, init, {
      what,
      publicOnly: true,
    });
  }

  getClientId(): string | undefined {
    return this.clientId;
  }

  // RFC 7591 / OID4Pay DCR. The AS register endpoint accepts a
  // `setup_token` (one-shot pairing code minted by the Wallet Portal)
  // plus the two public JWKs the agent will use long-term.
  async register(args: RegisterArgs): Promise<RegisterResponse> {
    const url = `${this.asUrl}/oauth/register`;
    const body: Record<string, unknown> = {
      setup_token: args.setupToken,
      client_type: "agent",
      token_endpoint_auth_method: "private_key_jwt",
      redirect_uris: args.redirectUris,
      dpop_jwk: args.dpopPublicJwk,
      private_key_jwt_jwk: args.clientAssertionPublicJwk,
    };
    if (args.clientName !== undefined) {
      body.client_name = args.clientName;
    }
    const res = await this.asFetch(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      const text = await readTextCapped(res);
      throw new HttpStatusError(
        `agent_register failed: ${res.status} ${res.statusText} ${text}`,
        res.status,
        text,
      );
    }
    const parsed = (await readJsonCapped(res)) as RegisterResponse;
    if (typeof parsed.client_id === "string") {
      this.clientId = parsed.client_id;
    }
    return parsed;
  }

  // POST /oauth/par per RFC 9126.
  async par(args: PARArgs): Promise<PARResponse> {
    if (this.clientId === undefined) {
      throw new Error("OID4PayClient.par: clientId is not set; register first");
    }
    const url = `${this.asUrl}/oauth/par`;
    const assertion = await buildClientAssertion({
      clientId: this.clientId,
      audience: url,
      key: this.clientAssertionKey,
    });
    const form = new URLSearchParams({
      response_type: "code",
      client_id: this.clientId,
      redirect_uri: args.redirectUri,
      code_challenge: args.codeChallenge,
      code_challenge_method: args.codeChallengeMethod,
      state: args.state,
      scope: args.scope,
      authorization_details: JSON.stringify(args.authorizationDetails),
      resource: args.resource,
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: assertion,
    });
    // The AS requires the principal's email as login_hint when the
    // magic-link signup flow is enabled; it identifies which human the
    // agent acts for. Carried onto the authorize request by the AS.
    if (typeof args.loginHint === "string" && args.loginHint.length > 0) {
      form.set("login_hint", args.loginHint);
    }
    const result = await this.dpopAwareFetch({
      method: "POST",
      url,
      headers: {
        "content-type": "application/x-www-form-urlencoded",
      },
      body: form.toString(),
    });
    if (result.status >= 400) {
      throw new HttpStatusError(
        `PAR failed: ${result.status} ${result.text}`,
        result.status,
        result.text,
      );
    }
    return result.json as PARResponse;
  }

  // GET /oauth/authorize. The AS returns 302 with `code`, `state`,
  // `iss` query params; we read the `Location` header and parse. When a
  // human must approve first, the AS instead answers 200 with a JSON
  // envelope {status:"pending", approval_code, approve_url,
  // authorization_id}; that envelope is returned as an AuthorizePending.
  async authorize(
    requestUri: string,
  ): Promise<AuthorizeResult | AuthorizePending> {
    if (this.clientId === undefined) {
      throw new Error("OID4PayClient.authorize: clientId is not set");
    }
    const target = new URL(`${this.asUrl}/oauth/authorize`);
    target.searchParams.set("request_uri", requestUri);
    target.searchParams.set("client_id", this.clientId);
    const res = await this.asFetch(target.toString(), {
      method: "GET",
      redirect: "manual",
    });
    if (res.status !== 302 && res.status !== 303) {
      const text = await readTextCapped(res);
      if (res.status === 200) {
        const pending = parsePendingEnvelope(text);
        if (pending !== undefined) {
          // The human opens this link: it must stay on the registered AS.
          return {
            ...pending,
            approve_url: checkApproveUrl(pending.approve_url, this.asUrl),
          };
        }
      }
      throw new HttpStatusError(
        `authorize expected a 302/303 redirect or a pending approval; got ${res.status} ${text}`,
        res.status,
        text,
      );
    }
    const location = res.headers.get("location");
    if (location === null || location.length === 0) {
      throw new Error("authorize response missing Location header");
    }
    const loc = new URL(location, this.asUrl);
    const code = loc.searchParams.get("code");
    const state = loc.searchParams.get("state");
    const iss = loc.searchParams.get("iss");
    if (code === null || state === null || iss === null) {
      throw new Error(
        `authorize redirect missing code/state/iss; location=${location}`,
      );
    }
    return { code, state, iss };
  }

  // POST /oauth/token per RFC 9068.
  async token(
    code: string,
    codeVerifier: string,
    redirectUri?: string,
  ): Promise<TokenResponse> {
    if (this.clientId === undefined) {
      throw new Error("OID4PayClient.token: clientId is not set");
    }
    const url = `${this.asUrl}/oauth/token`;
    const assertion = await buildClientAssertion({
      clientId: this.clientId,
      audience: url,
      key: this.clientAssertionKey,
    });
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      code_verifier: codeVerifier,
      client_id: this.clientId,
      client_assertion_type: CLIENT_ASSERTION_TYPE,
      client_assertion: assertion,
    });
    // RFC 6749 section 4.1.3: when the authorization request carried a
    // redirect_uri, the token request must repeat the identical value.
    if (typeof redirectUri === "string" && redirectUri.length > 0) {
      form.set("redirect_uri", redirectUri);
    }
    const result = await this.dpopAwareFetch({
      method: "POST",
      url,
      headers: {
        "content-type": "application/x-www-form-urlencoded",
      },
      body: form.toString(),
    });
    if (result.status >= 400) {
      throw new HttpStatusError(
        `token failed: ${result.status} ${result.text}`,
        result.status,
        result.text,
      );
    }
    return result.json as TokenResponse;
  }

  // POST <merchantVerifyUrl> with the SD-JWT VC presentation. The
  // merchant-side handler validates KB-JWT and proxies to the AS for
  // mandate verification.
  async verifyMandate(
    args: VerifyMandateRequestArgs,
  ): Promise<VerifyMandateResponse> {
    const body: Record<string, unknown> = {
      mandate_presentation: args.presentation,
      line_items: args.lineItems,
    };
    if (args.offerId !== undefined) {
      body.offer_id = args.offerId;
    }
    if (args.idempotencyKey !== undefined) {
      body.idempotency_key = args.idempotencyKey;
    }
    const res = await this.merchantFetch(
      args.merchantVerifyUrl,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json",
        },
        body: JSON.stringify(body),
      },
      "the merchant verify URL",
    );
    if (!res.ok) {
      const text = await readTextCapped(res);
      throw new HttpStatusError(
        `verify-mandate failed: ${res.status} ${res.statusText} ${text}`,
        res.status,
        text,
      );
    }
    return (await readJsonCapped(res)) as VerifyMandateResponse;
  }

  // POST {merchantBaseApi}/v1/oid4ac/nonce with the merchant domain and
  // return the single-use nonce the merchant minted. The SAME nonce
  // MUST be embedded in the KB-JWT of the presentation that follows;
  // the merchant recomputes and matches it at payment time.
  async fetchMerchantNonce(
    merchantBaseApi: string,
    merchantDomain: string,
    options: { offerId?: string; paymentApiBase?: string } = {},
  ): Promise<string> {
    const url =
      options.paymentApiBase !== undefined
        ? `${stripTrailingSlash(options.paymentApiBase)}/oid4ac/nonce`
        : `${stripTrailingSlash(merchantBaseApi)}/v1/oid4ac/nonce`;
    const res = await this.merchantFetch(
      url,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json",
        },
        // `offer_id` binds the nonce to one order at the merchant.
        body: JSON.stringify({
          merchant_domain: merchantDomain,
          ...(options.offerId !== undefined ? { offer_id: options.offerId } : {}),
        }),
      },
      "the merchant payment API URL",
    );
    if (!res.ok) {
      const text = await readTextCapped(res);
      throw new HttpStatusError(
        `merchant nonce request failed: ${res.status} ${res.statusText} ${text}`,
        res.status,
        text,
      );
    }
    const parsed = (await readJsonCapped(res)) as {
      nonce?: unknown;
      ttl_seconds?: unknown;
    };
    if (typeof parsed.nonce !== "string" || parsed.nonce.length === 0) {
      throw new Error(
        "merchant nonce response missing a non-empty `nonce` field",
      );
    }
    return parsed.nonce;
  }

  // POST {merchantBaseApi}/v1/oid4ac/payment with the DPoP-bound
  // JWT-AT. The Authorization header carries the access token as a DPoP
  // credential; the DPoP header carries a fresh proof whose `ath` claim
  // binds it to that access token (the proof is signed by this.dpopKey,
  // whose thumbprint is in the token's cnf, so the triple binding
  // holds). On a 401 use_dpop_nonce challenge we retry once with the
  // AS/merchant-supplied nonce in the proof.
  //
  // The answer is read from the settlement status in the body, never
  // from the HTTP status: a 200 or a 202 can carry a settlement that is
  // still processing. A 4xx answer is a refusal and becomes `failed`
  // with the code the merchant named; a 5xx answer is a fault and throws.
  async payMerchant(args: PayMerchantArgs): Promise<PayResult> {
    let url: string;
    if (args.paymentApiBase !== undefined) {
      url = `${stripTrailingSlash(args.paymentApiBase)}/oid4ac/payment`;
    } else if (args.merchantBaseApi !== undefined) {
      url = `${stripTrailingSlash(args.merchantBaseApi)}/v1/oid4ac/payment`;
    } else {
      throw new Error(
        "payMerchant: either paymentApiBase or merchantBaseApi is required",
      );
    }
    const body: Record<string, unknown> = {
      merchant_domain: args.merchantDomain,
      presentation: args.presentation,
      nonce: args.nonce,
      amount_minor: args.amountMinor,
      currency: args.currency,
    };
    if (args.lineItems !== undefined) {
      body.line_items = args.lineItems;
    }
    if (args.offerDigest !== undefined) {
      body.offer_digest = args.offerDigest;
    }
    const payload = JSON.stringify(body);

    const send = async (nonce?: string): Promise<Response> => {
      const proof = await buildDPoPProof({
        method: "POST",
        url,
        key: this.dpopKey,
        accessToken: args.accessToken,
        ...(nonce !== undefined ? { nonce } : {}),
      });
      return this.merchantFetch(
        url,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            accept: "application/json",
            authorization: `DPoP ${args.accessToken}`,
            DPoP: proof,
          },
          body: payload,
        },
        "the merchant payment API URL",
      );
    };

    let res = await send();
    if (res.status === 401) {
      const wwwAuth = res.headers.get("www-authenticate") ?? "";
      const nonce = res.headers.get("dpop-nonce");
      if (
        wwwAuth.includes("use_dpop_nonce") &&
        nonce !== null &&
        nonce.length > 0
      ) {
        res = await send(nonce);
      }
    }
    const text = await readTextCapped(res);
    if (res.status >= 400 && res.status < 500) {
      return failedFromHttp(
        new HttpStatusError(
          `merchant payment refused: ${res.status} ${res.statusText} ${text}`,
          res.status,
          text,
        ),
        "payment_refused",
      );
    }
    if (!res.ok) {
      throw new HttpStatusError(
        `merchant payment failed: ${res.status} ${res.statusText} ${text}`,
        res.status,
        text,
      );
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = undefined;
    }
    return paymentOutcome(parsed);
  }

  // GET {asUrl}/oauth/par/{request_uri}/status. Returns the current
  // approval state. A 404 / non-2xx is surfaced as an HttpStatusError so
  // the caller can distinguish a transport fault from a clean
  // pending/approved/denied transition.
  async pollParStatus(requestUri: string): Promise<ParStatusResponse> {
    const url = `${this.asUrl}/oauth/par/${encodeURIComponent(
      requestUri,
    )}/status`;
    const res = await this.asFetch(url, {
      method: "GET",
      headers: { accept: "application/json" },
    });
    if (!res.ok) {
      const text = await readTextCapped(res);
      throw new HttpStatusError(
        `par status poll failed: ${res.status} ${res.statusText} ${text}`,
        res.status,
        text,
      );
    }
    return (await readJsonCapped(res)) as ParStatusResponse;
  }

  // Read the approval state of a parked request once. The authorization
  // code is minted by the AS on the first approved read. An approval
  // without a code is a protocol fault and counts as denied, so a caller
  // never waits on it forever. Any other status counts as still pending.
  async checkApproval(requestUri: string): Promise<ApprovalCheck> {
    const status = await this.pollParStatus(requestUri);
    if (status.status === "approved") {
      if (typeof status.code === "string" && status.code.length > 0) {
        return { status: "approved", code: status.code };
      }
      return { status: "denied" };
    }
    if (status.status === "denied") {
      return { status: "denied" };
    }
    return { status: "pending" };
  }

  // PAR -> authorize -> token. Returns the issued JWT-AT plus the
  // refresh token; the caller is responsible for using the AT as a
  // Bearer credential against a resource server (the wallet tools
  // call this method, then hand the AT to `WalletClient`).
  //
  // No verify-mandate leg: this flow is for plain-OAuth credentials
  // (wallet:read / wallet:write); the mandate JWT in the token
  // response is ignored because the wallet endpoints do not consume
  // a mandate.
  async getAccessToken(
    args: AccessTokenArgs,
  ): Promise<AccessTokenResult> {
    const pkce = generatePkcePair();
    const state = randomState();
    const parResp = await this.par({
      redirectUri: args.redirectUri,
      resource: args.resource,
      scope: args.scope,
      state,
      codeChallenge: pkce.codeChallenge,
      codeChallengeMethod: pkce.codeChallengeMethod,
      authorizationDetails: args.authorizationDetails ?? [
        {
          // Every PAR carries at least one authorization_details
          // entry. The wallet flows are not
          // mandate-bearing so we emit a minimal oid4ac_mandate
          // placeholder with an explicit signal that the caller does
          // not intend to use the mandate (amount_minor=1 is the
          // smallest positive value the PAR validator accepts; the
          // wallet endpoints do not check the issued mandate).
          type: "oid4ac_mandate",
          amount_minor: 1,
          currency: "EUR",
          merchant: args.resource,
          line_items: [{ sku: "wallet-management", qty: 1 }],
        },
      ],
    });
    const authResult = await this.authorize(parResp.request_uri);
    if (isAuthorizePending(authResult)) {
      throw new Error(
        `the AS asks a human to approve this wallet token at ${authResult.approve_url}; wallet tools do not wait for approvals`,
      );
    }
    const tokenResp = await this.token(
      authResult.code,
      pkce.codeVerifier,
      args.redirectUri,
    );
    return {
      access_token: tokenResp.access_token,
      token_type: tokenResp.token_type,
      expires_in: tokenResp.expires_in,
      refresh_token: tokenResp.refresh_token,
      ...(typeof tokenResp.scope === "string"
        ? { scope: tokenResp.scope }
        : {}),
    };
  }

  // Drive the payment: PAR -> authorize -> token -> merchant leg. The
  // caller pre-builds authorization_details + a resource indicator; this
  // method handles every wire interaction.
  //
  // The merchant leg is the order-bound payment API when paymentApiBase
  // is set, the live merchant payment endpoint when merchantBaseApi is
  // set, and otherwise the verify-only path (merchantVerifyUrl),
  // which charges nothing and answers `verified`.
  //
  // When the AS answers that a human must approve, pay() returns
  // `approval_pending` at once; it never waits. A refusal (HTTP 4xx) by
  // the AS or the merchant answers `failed`; a transport fault throws.
  async pay(args: PayArgs): Promise<PayResult> {
    checkPaymentRoute(args);
    const pkce = generatePkcePair();
    let parResp: PARResponse;
    try {
      parResp = await this.par({
        redirectUri: args.redirectUri,
        resource: args.merchantResource,
        scope: args.scope,
        state: randomState(),
        codeChallenge: pkce.codeChallenge,
        codeChallengeMethod: pkce.codeChallengeMethod,
        authorizationDetails: args.authorizationDetails,
        ...(args.loginHint !== undefined ? { loginHint: args.loginHint } : {}),
      });
    } catch (err) {
      return refusalOrThrow(err, "authorization_refused");
    }
    let auth: AuthorizeResult | AuthorizePending;
    try {
      auth = await this.authorize(parResp.request_uri);
    } catch (err) {
      return refusalOrThrow(err, "authorization_refused");
    }
    if (isAuthorizePending(auth)) {
      return this.parkApproval(
        { kind: "payment", payArgs: args },
        pkce.codeVerifier,
        args.redirectUri,
        parResp,
        auth,
      );
    }
    return this.completePayment(args, auth.code, pkce.codeVerifier);
  }

  // Ask the human for a budget: a PAR with one oid4pay_budget_grant_v1
  // entry. The request is checked against the budget rules first and is
  // never sent when it breaks one. A budget always needs a human, so the
  // usual answer is `approval_pending`; resume() answers `granted` with
  // the grant_id once the human approved.
  async requestBudgetGrant(args: BudgetGrantArgs): Promise<BudgetGrantResult> {
    const built = buildBudgetGrantRequest(
      args,
      Math.floor(Date.now() / 1000),
    );
    if (!built.ok) {
      return failed("invalid_authorization_details", built.reason);
    }
    const pkce = generatePkcePair();
    let parResp: PARResponse;
    try {
      parResp = await this.par({
        redirectUri: args.redirectUri,
        resource: args.resource ?? this.asUrl,
        scope: args.scope ?? "oid4ac:payment",
        state: randomState(),
        codeChallenge: pkce.codeChallenge,
        codeChallengeMethod: pkce.codeChallengeMethod,
        authorizationDetails: [built.entry],
        ...(args.loginHint !== undefined ? { loginHint: args.loginHint } : {}),
      });
    } catch (err) {
      return refusalOrThrow(err, "authorization_refused");
    }
    let auth: AuthorizeResult | AuthorizePending;
    try {
      auth = await this.authorize(parResp.request_uri);
    } catch (err) {
      return refusalOrThrow(err, "authorization_refused");
    }
    if (isAuthorizePending(auth)) {
      return this.parkApproval(
        { kind: "budget_grant", grantRequest: built.entry },
        pkce.codeVerifier,
        args.redirectUri,
        parResp,
        auth,
      );
    }
    return this.completeBudgetGrant(
      built.entry,
      auth.code,
      pkce.codeVerifier,
      args.redirectUri,
    );
  }

  // One step of a parked request: read the approval state once and,
  // once the human approved, finish the payment. Answers with the same
  // result statuses as pay(). The resume token is local to this process.
  async resume(resumeToken: string): Promise<ResumeResult> {
    return OID4PayClient.resumeApproval(resumeToken, {
      ...(this.injectedFetch !== undefined
        ? { fetchImpl: this.injectedFetch }
        : {}),
    });
  }

  // Same as resume(), for a caller that holds no configured client: the
  // parked record carries the AS, the client id and the keys that signed
  // the authorization request, so the token request proves the same DPoP
  // key.
  static async resumeApproval(
    resumeToken: string,
    options: { fetchImpl?: typeof fetch } = {},
  ): Promise<ResumeResult> {
    const claim = claimPendingApproval(resumeToken);
    if (claim.state === "unknown") {
      return failed(
        "resume_token_unknown",
        "no pending approval for this resume_token in this agent process; it was completed, it expired, or it belongs to another process",
      );
    }
    if (claim.state === "expired") {
      return failed(
        "approval_expired",
        "the approval window closed before the human decided; start a new request",
      );
    }
    if (claim.state === "busy") {
      // Another resume of this token is running; report the request as
      // still pending rather than redeem the approval twice.
      return pendingResult(claim.record, resumeToken);
    }
    const record = claim.record;
    const worker = new OID4PayClient({
      asUrl: record.asUrl,
      clientId: record.clientId,
      dpopKey: record.dpopKey,
      clientAssertionKey: record.clientAssertionKey,
      ...(options.fetchImpl !== undefined
        ? { fetchImpl: options.fetchImpl }
        : {}),
    });
    return worker.continueApproval(resumeToken, record);
  }

  private async continueApproval(
    resumeToken: string,
    record: PendingApproval,
  ): Promise<ResumeResult> {
    let check: ApprovalCheck;
    try {
      check = await this.checkApproval(record.requestUri);
    } catch (err) {
      if (
        err instanceof HttpStatusError &&
        err.status >= 400 &&
        err.status < 500
      ) {
        // The AS no longer knows the request (404) or refuses to report
        // on it: the approval cannot complete any more.
        deletePendingApproval(resumeToken);
        return failedFromHttp(
          err,
          err.status === 404 ? "approval_expired" : "approval_refused",
        );
      }
      // A transport fault: keep the request parked so a later resume can
      // try again.
      releasePendingApproval(resumeToken);
      throw err;
    }
    if (check.status === "pending") {
      releasePendingApproval(resumeToken);
      return pendingResult(record, resumeToken);
    }
    // Decided: the record is dropped before the code is redeemed, so the
    // single-use code is never presented twice.
    deletePendingApproval(resumeToken);
    if (check.status === "denied") {
      return failed("consent_denied", "the human declined the request");
    }
    if (record.kind === "budget_grant") {
      return this.completeBudgetGrant(
        record.grantRequest ?? {},
        check.code,
        record.codeVerifier,
        record.redirectUri,
      );
    }
    if (record.payArgs === undefined) {
      return failed("approval_invalid", "the parked request has no payment");
    }
    return this.completePayment(
      record.payArgs,
      check.code,
      record.codeVerifier,
    );
  }

  // Store the parked request and answer `approval_pending`. The resume
  // token lives as long as the pending approval: the expires_in of the AS
  // pending answer, else 900 s.
  private parkApproval(
    target:
      | { kind: "payment"; payArgs: PayArgs }
      | { kind: "budget_grant"; grantRequest: Record<string, unknown> },
    codeVerifier: string,
    redirectUri: string,
    parResp: PARResponse,
    pending: AuthorizePending,
  ): ApprovalPendingResult {
    const expiresIn = pending.expires_in ?? DEFAULT_APPROVAL_EXPIRES_IN;
    const record: PendingApproval = {
      kind: target.kind,
      asUrl: this.asUrl,
      clientId: this.clientId ?? "",
      dpopKey: this.dpopKey,
      clientAssertionKey: this.clientAssertionKey,
      codeVerifier,
      redirectUri,
      requestUri: parResp.request_uri,
      approveUrl: pending.approve_url,
      ...(pending.approval_code !== undefined
        ? { approvalCode: pending.approval_code }
        : {}),
      expiresAt: Date.now() + expiresIn * 1000,
      ...(target.kind === "payment"
        ? { payArgs: target.payArgs }
        : { grantRequest: target.grantRequest }),
    };
    const resumeToken = savePendingApproval(record);
    // The first answer repeats the AS value as it was given.
    return { ...pendingResult(record, resumeToken), expires_in: expiresIn };
  }

  // token -> the granted budget, once the authorization code is known.
  private async completeBudgetGrant(
    requested: Record<string, unknown>,
    code: string,
    codeVerifier: string,
    redirectUri: string,
  ): Promise<GrantedResult | FailedResult> {
    let tokenResp: TokenResponse;
    try {
      tokenResp = await this.token(code, codeVerifier, redirectUri);
    } catch (err) {
      return refusalOrThrow(err, "token_refused");
    }
    const granted = grantedEntry(tokenResp);
    if (granted === undefined) {
      return failed(
        "grant_missing",
        `the token carried no ${BUDGET_GRANT_TYPE} entry with a grant_id`,
      );
    }
    return grantedResult(granted, requested);
  }

  // token -> merchant leg, once the authorization code is known.
  private async completePayment(
    args: PayArgs,
    code: string,
    codeVerifier: string,
  ): Promise<PayResult> {
    let tokenResp: TokenResponse;
    try {
      tokenResp = await this.token(code, codeVerifier, args.redirectUri);
    } catch (err) {
      return refusalOrThrow(err, "token_refused");
    }
    const mandateJwt = tokenResp.mandate_jwt;
    if (typeof mandateJwt !== "string" || mandateJwt.length === 0) {
      return failed("no_mandate", "the token response carried no mandate");
    }

    const orderBound = nonEmpty(args.paymentApiBase);
    if (orderBound || nonEmpty(args.merchantBaseApi)) {
      const merchantDomain =
        args.merchantDomain ?? new URL(args.merchantResource).host;
      const amountMinor =
        args.amountMinor ?? deriveAmountMinor(args.authorizationDetails);
      const currency =
        args.currency ?? deriveCurrency(args.authorizationDetails);
      // Fetch the single-use nonce FIRST and bind it into the KB-JWT so
      // the merchant's recomputed nonce check passes.
      let nonce: string;
      try {
        nonce = await this.fetchMerchantNonce(
          args.merchantBaseApi ?? "",
          merchantDomain,
          {
            ...(args.offerId !== undefined ? { offerId: args.offerId } : {}),
            ...(orderBound ? { paymentApiBase: args.paymentApiBase! } : {}),
          },
        );
      } catch (err) {
        return refusalOrThrow(err, "nonce_refused");
      }
      const presentation = await buildSdJwtPresentation({
        audience: args.merchantResource,
        mandateJwt,
        key: this.dpopKey,
        nonce,
      });
      return this.payMerchant({
        ...(orderBound
          ? { paymentApiBase: args.paymentApiBase! }
          : { merchantBaseApi: args.merchantBaseApi! }),
        merchantDomain,
        presentation,
        nonce,
        amountMinor,
        currency,
        accessToken: tokenResp.access_token,
        lineItems: args.lineItems,
        ...(args.offerDigest !== undefined
          ? { offerDigest: args.offerDigest }
          : {}),
      });
    }

    // Verify-only path: the merchant verifies the mandate and
    // charges nothing, so the answer is `verified`, never `paid`.
    const presentation = await buildSdJwtPresentation({
      audience: args.merchantResource,
      mandateJwt,
      key: this.dpopKey,
    });
    const verifyArgs: VerifyMandateRequestArgs = {
      merchantVerifyUrl: args.merchantVerifyUrl!,
      presentation,
      lineItems: args.lineItems,
    };
    if (args.offerId !== undefined) {
      verifyArgs.offerId = args.offerId;
    }
    if (args.idempotencyKey !== undefined) {
      verifyArgs.idempotencyKey = args.idempotencyKey;
    }
    let verifyResp: VerifyMandateResponse;
    try {
      verifyResp = await this.verifyMandate(verifyArgs);
    } catch (err) {
      return refusalOrThrow(err, "verification_refused");
    }
    if (verifyResp.ok === false) {
      return failed(
        "verification_refused",
        "the merchant did not verify the mandate",
      );
    }
    return {
      status: "verified",
      mandate_id:
        typeof verifyResp.mandate_id === "string" ? verifyResp.mandate_id : "",
    };
  }

  // DPoP-aware fetch: mints a fresh DPoP proof for the request, sends
  // it, and on `use_dpop_nonce` retries once with the AS-supplied
  // nonce. Returns the parsed JSON body plus the raw status + text
  // for error surfaces.
  private async dpopAwareFetch(args: {
    method: string;
    url: string;
    headers?: Record<string, string>;
    body?: string;
  }): Promise<DpopAwareFetch> {
    const baseHeaders = { ...(args.headers ?? {}) };
    const proof = await buildDPoPProof({
      method: args.method,
      url: args.url,
      key: this.dpopKey,
    });
    const fetchInit: RequestInit = {
      method: args.method,
      headers: { ...baseHeaders, DPoP: proof },
    };
    if (args.body !== undefined) {
      fetchInit.body = args.body;
    }
    let res = await this.asFetch(args.url, fetchInit);
    if (res.status === 401) {
      const wwwAuth = res.headers.get("www-authenticate") ?? "";
      const nonce = res.headers.get("dpop-nonce");
      if (wwwAuth.includes("use_dpop_nonce") && nonce !== null && nonce.length > 0) {
        const retryProof = await buildDPoPProof({
          method: args.method,
          url: args.url,
          key: this.dpopKey,
          nonce,
        });
        const retryInit: RequestInit = {
          method: args.method,
          headers: { ...baseHeaders, DPoP: retryProof },
        };
        if (args.body !== undefined) {
          retryInit.body = args.body;
        }
        res = await this.asFetch(args.url, retryInit);
      }
    }
    const text = await readTextCapped(res);
    let json: unknown = null;
    try {
      json = text.length > 0 ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    return { json, status: res.status, headers: res.headers, text };
  }
}

function stripTrailingSlash(url: string): string {
  return url.endsWith("/") ? url.slice(0, -1) : url;
}

function randomState(): string {
  return randomBytes(16).toString("base64url");
}

function nonEmpty(value: string | undefined): boolean {
  return typeof value === "string" && value.length > 0;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

// A seconds count the AS gave: a finite, non-negative number.
function secondsCount(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) && value >= 0
    ? value
    : undefined;
}

// Refuse before any authorization request when the payment has no
// merchant leg, or the amount and currency cannot be determined.
function checkPaymentRoute(args: PayArgs): void {
  const merchantPay =
    nonEmpty(args.paymentApiBase) || nonEmpty(args.merchantBaseApi);
  if (!merchantPay && !nonEmpty(args.merchantVerifyUrl)) {
    throw new Error(
      "OID4PayClient.pay: one of paymentApiBase, merchantBaseApi or merchantVerifyUrl is required",
    );
  }
  if (merchantPay) {
    if (args.amountMinor === undefined) {
      deriveAmountMinor(args.authorizationDetails);
    }
    if (args.currency === undefined) {
      deriveCurrency(args.authorizationDetails);
    }
  }
}

// Parse the 200 JSON envelope /oauth/authorize answers when a human must
// approve: {status:"pending", approval_code, approve_url,
// authorization_id, expires_in}. Anything else (a 200 HTML page, a body
// without an approve URL) is not a pending approval. An expires_in that is
// not a seconds count is ignored, so the 900 s default applies.
function parsePendingEnvelope(text: string): AuthorizePending | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (!isRecord(parsed) || parsed["status"] !== "pending") {
    return undefined;
  }
  const approveUrl = nonEmptyString(parsed["approve_url"]);
  if (approveUrl === undefined) {
    return undefined;
  }
  const approvalCode = nonEmptyString(parsed["approval_code"]);
  const authorizationId = nonEmptyString(parsed["authorization_id"]);
  const expiresIn = secondsCount(parsed["expires_in"]);
  return {
    status: "approval_pending",
    approve_url: approveUrl,
    ...(approvalCode !== undefined ? { approval_code: approvalCode } : {}),
    ...(authorizationId !== undefined
      ? { authorization_id: authorizationId }
      : {}),
    ...(expiresIn !== undefined ? { expires_in: expiresIn } : {}),
  };
}

// Check a budget request against the budget rules and build its
// authorization_details entry. `now` is Unix seconds.
export function buildBudgetGrantRequest(
  args: Omit<BudgetGrantArgs, "redirectUri">,
  now: number,
): { ok: true; entry: Record<string, unknown> } | { ok: false; reason: string } {
  const refuse = (reason: string) => ({ ok: false as const, reason });
  if (typeof args.currency !== "string" || !/^[A-Z]{3}$/.test(args.currency)) {
    return refuse("currency must be an ISO 4217 code such as EUR");
  }
  if (
    !Number.isSafeInteger(args.maxTotalMinor) ||
    !Number.isSafeInteger(args.maxPerPaymentMinor)
  ) {
    return refuse("max_total_minor and max_per_payment_minor must be integers");
  }
  if (!(args.maxPerPaymentMinor > 0 && args.maxPerPaymentMinor <= args.maxTotalMinor)) {
    return refuse("the caps must satisfy 0 < max_per_payment_minor <= max_total_minor");
  }
  if ((args.validUntil === undefined) === (args.validDays === undefined)) {
    return refuse("give exactly one of valid_until or valid_days");
  }
  let validUntil: number;
  if (args.validDays !== undefined) {
    if (
      !Number.isSafeInteger(args.validDays) ||
      args.validDays < 1 ||
      args.validDays > BUDGET_GRANT_MAX_SECONDS / 86400
    ) {
      return refuse("valid_days must be a whole number of days from 1 to 30");
    }
    validUntil = Math.min(
      now + args.validDays * 86400,
      now + BUDGET_GRANT_MAX_SECONDS - BUDGET_GRANT_CLOCK_MARGIN_SECONDS,
    );
  } else {
    validUntil = args.validUntil!;
    if (!Number.isSafeInteger(validUntil)) {
      return refuse("valid_until must be a Unix time in whole seconds");
    }
    if (validUntil <= now) {
      return refuse("valid_until must be in the future");
    }
    if (validUntil > now + BUDGET_GRANT_MAX_SECONDS) {
      return refuse("valid_until must be at most 30 days after the request");
    }
  }
  if (args.payees !== undefined) {
    if (!Array.isArray(args.payees) || args.payees.length === 0) {
      return refuse("payees must be a non-empty array; leave it out for any payee");
    }
    if (args.payees.length > BUDGET_GRANT_MAX_PAYEES) {
      return refuse(`payees may name at most ${BUDGET_GRANT_MAX_PAYEES} merchants`);
    }
    for (const payee of args.payees) {
      if (!isHttpsOrigin(payee)) {
        return refuse(
          `each payee must be a merchant audience (an https origin such as https://shop.example.com); got ${JSON.stringify(payee)}`,
        );
      }
    }
  }
  if (
    args.maxPayments !== undefined &&
    (!Number.isSafeInteger(args.maxPayments) || args.maxPayments <= 0)
  ) {
    return refuse("max_payments must be a positive integer");
  }
  if (
    args.label !== undefined &&
    (typeof args.label !== "string" ||
      Array.from(args.label).length > BUDGET_GRANT_LABEL_MAX_CHARS)
  ) {
    return refuse(`label must be at most ${BUDGET_GRANT_LABEL_MAX_CHARS} characters`);
  }
  const hint = args.consentModeHint ?? "scan";
  if (hint !== "scan" && hint !== "dashboard") {
    return refuse("a budget always needs a human: consent_mode_hint must be scan or dashboard");
  }
  return {
    ok: true,
    entry: {
      type: BUDGET_GRANT_TYPE,
      currency: args.currency,
      max_total_minor: args.maxTotalMinor,
      max_per_payment_minor: args.maxPerPaymentMinor,
      valid_until: validUntil,
      ...(args.payees !== undefined ? { payees: args.payees } : {}),
      ...(args.maxPayments !== undefined ? { max_payments: args.maxPayments } : {}),
      ...(args.label !== undefined ? { label: args.label } : {}),
      consent_mode_hint: hint,
    },
  };
}

// `https://host[:port]` and nothing after it, as a merchant audience is.
function isHttpsOrigin(value: unknown): boolean {
  if (typeof value !== "string" || !/^https:\/\/[^/?#@\s]+$/.test(value)) {
    return false;
  }
  try {
    return new URL(value).hostname.length > 0;
  } catch {
    return false;
  }
}

// The granted budget entry: from the token response (RFC 9396), else from
// the authorization_details claim of the JWT access token. The claim is
// only read to report the grant to the agent, never to authorize anything.
function grantedEntry(
  tokenResp: TokenResponse,
): Record<string, unknown> | undefined {
  const fromList = (list: unknown): Record<string, unknown> | undefined => {
    if (!Array.isArray(list)) {
      return undefined;
    }
    return list.find(
      (entry): entry is Record<string, unknown> =>
        isRecord(entry) &&
        entry["type"] === BUDGET_GRANT_TYPE &&
        nonEmptyString(entry["grant_id"]) !== undefined,
    );
  };
  const fromResponse = fromList(tokenResp.authorization_details);
  if (fromResponse !== undefined) {
    return fromResponse;
  }
  try {
    // The agent reads its own granted details back; it does not verify
    // the AS's token (the resource servers do).
    return fromList(
      decodeJwtPayloadUnverified(tokenResp.access_token)["authorization_details"],
    );
  } catch {
    return undefined;
  }
}

function grantedResult(
  granted: Record<string, unknown>,
  requested: Record<string, unknown>,
): GrantedResult {
  const pick = (key: string): unknown => granted[key] ?? requested[key];
  const num = (key: string): number => {
    const value = pick(key);
    return typeof value === "number" ? value : 0;
  };
  const payees = pick("payees");
  const maxPayments = pick("max_payments");
  const label = pick("label");
  return {
    status: "granted",
    grant_id: String(granted["grant_id"]),
    currency: String(pick("currency") ?? ""),
    max_total_minor: num("max_total_minor"),
    max_per_payment_minor: num("max_per_payment_minor"),
    valid_until: num("valid_until"),
    ...(Array.isArray(payees)
      ? { payees: payees.filter((p): p is string => typeof p === "string") }
      : {}),
    ...(typeof maxPayments === "number" ? { max_payments: maxPayments } : {}),
    ...(typeof label === "string" ? { label } : {}),
  };
}

function pendingResult(
  record: PendingApproval,
  resumeToken: string,
): ApprovalPendingResult {
  return {
    status: "approval_pending",
    approve_url: record.approveUrl,
    ...(record.approvalCode !== undefined
      ? { approval_code: record.approvalCode }
      : {}),
    request_uri: record.requestUri,
    expires_in: Math.max(0, Math.ceil((record.expiresAt - Date.now()) / 1000)),
    resume_token: resumeToken,
  };
}

function failed(
  code: string,
  description?: string,
  failureCode?: string,
): FailedResult {
  return {
    status: "failed",
    error: {
      code,
      ...(description !== undefined ? { description } : {}),
    },
    ...(failureCode !== undefined ? { failure_code: failureCode } : {}),
  };
}

const MAX_DESCRIPTION_LENGTH = 500;

/**
 * Turn a refusal (an HTTP 4xx answer) into `failed`. `failure_code` is
 * the code the refusing party put in its JSON body (`failure_code`, else
 * `error`, else `code`; FastAPI's `detail` wrapper and a nested
 * `settlement` object are searched too).
 */
export function failedFromHttp(err: HttpStatusError, code: string): FailedResult {
  const parsed = parseErrorBody(err.body);
  const description =
    err.message.length > MAX_DESCRIPTION_LENGTH
      ? `${err.message.slice(0, MAX_DESCRIPTION_LENGTH)}...`
      : err.message;
  return failed(code, description, parsed.failureCode);
}

// A refusal answers `failed`; a fault (5xx, network, malformed answer)
// propagates to the caller.
function refusalOrThrow(err: unknown, code: string): FailedResult {
  if (err instanceof HttpStatusError && err.status >= 400 && err.status < 500) {
    return failedFromHttp(err, code);
  }
  throw err;
}

function parseErrorBody(text: string): { failureCode?: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return {};
  }
  if (!isRecord(parsed)) {
    return {};
  }
  const layers: Array<Record<string, unknown>> = [parsed];
  if (isRecord(parsed["detail"])) {
    layers.push(parsed["detail"]);
  }
  if (isRecord(parsed["settlement"])) {
    layers.push(parsed["settlement"]);
  }
  for (const key of ["failure_code", "error", "code"]) {
    for (const layer of layers) {
      const value = nonEmptyString(layer[key]);
      if (value !== undefined) {
        return { failureCode: value };
      }
    }
  }
  return {};
}

/**
 * Map a 2xx merchant payment answer
 * `{"order_id", "settlement": {"id", "status"}, "receipt"}` onto a
 * result. Only `settlement.status == "succeeded"` is `paid`.
 */
export function paymentOutcome(body: unknown): PayResult {
  const b = isRecord(body) ? body : {};
  const settlement = isRecord(b["settlement"]) ? b["settlement"] : {};
  const orderId = nonEmptyString(b["order_id"]) ?? "";
  const settlementId =
    nonEmptyString(settlement["id"]) ?? nonEmptyString(b["settlement_id"]) ?? "";
  const status = settlement["status"];
  switch (status) {
    case "succeeded":
      return {
        status: "paid",
        order_id: orderId,
        settlement_id: settlementId,
        receipt: nonEmptyString(b["receipt"]) ?? null,
      };
    case "processing":
      return {
        status: "processing",
        order_id: orderId,
        settlement_id: settlementId,
      };
    case "requires_action":
      return {
        status: "action_required",
        order_id: orderId,
        settlement_id: settlementId,
      };
    case "failed":
      return failed(
        "settlement_failed",
        `the merchant reports the settlement of order ${orderId || "(no order id)"} as failed`,
        nonEmptyString(settlement["failure_code"]) ??
          nonEmptyString(b["failure_code"]),
      );
    default:
      return failed(
        "unknown_settlement_status",
        `the merchant answered without a known settlement status (${JSON.stringify(status ?? null)}); the payment state of order ${orderId || "(no order id)"} is unknown, so check it with the merchant before paying again`,
      );
  }
}

// Pull amount_minor / currency from the first authorization_details
// entry when the caller did not pass explicit amountMinor / currency.
function deriveAmountMinor(
  authorizationDetails: Array<Record<string, unknown>>,
): number {
  const first = authorizationDetails[0];
  const amount = first?.["amount_minor"];
  if (typeof amount !== "number") {
    throw new Error(
      "OID4PayClient.pay: amountMinor not supplied and authorization_details[0].amount_minor is not a number",
    );
  }
  return amount;
}

function deriveCurrency(
  authorizationDetails: Array<Record<string, unknown>>,
): string {
  const first = authorizationDetails[0];
  const currency = first?.["currency"];
  if (typeof currency !== "string" || currency.length === 0) {
    throw new Error(
      "OID4PayClient.pay: currency not supplied and authorization_details[0].currency is not a string",
    );
  }
  return currency;
}
