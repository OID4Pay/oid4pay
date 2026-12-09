// Report a payment that your backend ran on its own payment provider.
//
// POST {OID4Pay}/settlement/external records the outcome under the mandate
// the agent presented. OID4Pay checks the mandate again (key binding,
// audience, order digest, amount, currency, payee), uses it up, and answers a
// succeeded report with a signed receipt. The report charges nothing.
//
// The call is authenticated with a merchant assertion: a short-lived
// ML-DSA-65 JWT signed with the key that your directory registration
// publishes. OID4Pay accepts ML-DSA-65 only; an EdDSA or ES256 assertion is
// refused.

import { randomUUID } from "node:crypto";

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export interface PayeeKey {
  /** The `kid` of this key in the JWKS your directory registration points at. */
  kid: string;
  /**
   * The ML-DSA-65 secret key, derived from the 32-byte seed in your key file.
   * Keep the seed in your secret store.
   */
  secretKey: Uint8Array;
}

export interface ExternalReport {
  /** The mandate presentation exactly as the agent sent it. */
  presentation: string;
  orderId: string;
  /** The offer_digest of the order the mandate is bound to. */
  offerDigest: string;
  amountMinor: number;
  currency: string;
  /** Use the same key when you send the same report again. */
  idempotencyKey: string;
  outcome: "succeeded" | "failed";
  /** Your payment provider's reference. OID4Pay stores it and never reads it. */
  pspReference: string;
  /** Your provider's failure code, for a failed payment. */
  failureCode?: string;
}

/** The answer to a recorded report. `receipt` is a JWS for `succeeded`, else null. */
export interface RecordedPayment {
  settlement_id: string;
  status: "succeeded" | "failed";
  rail: "external";
  receipt: string | null;
}

export type ReportResult =
  | { ok: true; recorded: RecordedPayment }
  | { ok: false; status: number; error: string; description?: string };

/**
 * The merchant assertion: iss and sub are your merchant audience, aud is the
 * OID4Pay issuer, it lives 60 seconds at most and its jti is never reused.
 */
export function merchantAssertion(
  audience: string,
  issuer: string,
  key: PayeeKey,
  now: number = Math.floor(Date.now() / 1000),
): string {
  const header = { alg: "ML-DSA-65", typ: "JWT", kid: key.kid };
  const claims = {
    iss: audience,
    sub: audience,
    aud: issuer,
    iat: now,
    exp: now + 60,
    jti: randomUUID(),
  };
  const signingInput = `${base64url(header)}.${base64url(claims)}`;
  // Pure ML-DSA-65 with the empty context: 3309 bytes, so the assertion is
  // about 5 KB in the Authorization header.
  const signature = ml_dsa65.sign(Buffer.from(signingInput, "ascii"), key.secretKey);
  return `${signingInput}.${Buffer.from(signature).toString("base64url")}`;
}

/**
 * Send one report. A recorded report answers `ok: true`. A refusal answers
 * `ok: false` with the OID4Pay error code. A network fault or a server error
 * throws: send the same report again later, with the same idempotency key.
 */
export async function reportExternalPayment(args: {
  /** The OID4Pay issuer URL, for example https://as.oid4pay.com. */
  issuer: string;
  /** Your merchant audience (an https origin). */
  audience: string;
  key: PayeeKey;
  report: ExternalReport;
}): Promise<ReportResult> {
  const r = args.report;
  const body = {
    presentation: r.presentation,
    order_id: r.orderId,
    offer_digest: r.offerDigest,
    amount_minor: r.amountMinor,
    currency: r.currency,
    idempotency_key: r.idempotencyKey,
    outcome: r.outcome,
    psp_reference: r.pspReference,
    ...(r.failureCode !== undefined ? { failure_code: r.failureCode } : {}),
  };
  const res = await fetch(`${args.issuer}/settlement/external`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${merchantAssertion(args.audience, args.issuer, args.key)}`,
      "content-type": "application/json",
      accept: "application/json",
    },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  if (res.ok) {
    return { ok: true, recorded: JSON.parse(text) as RecordedPayment };
  }
  const { error, description } = errorOf(text);
  // The kill switch answers 503 too, but that is a refusal, not a fault.
  if (res.status >= 500 && error !== "external_rail_disabled") {
    throw new Error(`OID4Pay answered ${res.status}: ${text.slice(0, 200)}`);
  }
  return {
    ok: false,
    status: res.status,
    error,
    ...(description !== undefined ? { description } : {}),
  };
}

function base64url(value: object): string {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

// Error bodies carry {"error", "error_description"}, at the top level or
// inside "detail".
function errorOf(text: string): { error: string; description?: string } {
  try {
    const parsed = JSON.parse(text) as Record<string, unknown>;
    const detail = parsed["detail"];
    const layer =
      detail !== null && typeof detail === "object"
        ? (detail as Record<string, unknown>)
        : parsed;
    const error = layer["error"];
    const description = layer["error_description"];
    return {
      error: typeof error === "string" ? error : "report_refused",
      ...(typeof description === "string" ? { description } : {}),
    };
  } catch {
    return { error: "report_refused" };
  }
}
