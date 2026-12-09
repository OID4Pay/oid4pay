/**
 * Structured error types for the OID4Pay merchant SDK (Node).
 *
 * Each error carries a stable `code` field naming the mandate /
 * signed-offer failure subtype so the caller can branch on the
 * failure mode without parsing a free-text message. `MandateVerifyError`
 * and `OfferVerifyError` are the two typed verifier surfaces; their
 * `code` strings are stable so callers can switch on a known subtype
 * for a given failure.
 *
 * `NetworkError` covers JWKS-fetch failures (transport, 5xx, 4xx,
 * malformed body). The verifier-side error classes remain the
 * protocol-level surfaces; their `code` strings are stable.
 */

export class MandateVerifyError extends Error {
  public readonly code: string;

  /**
   * `options.cause` carries the underlying error when there is one: a
   * failed JWKS fetch keeps its `NetworkError` there, so
   * `err.cause.code` names the specific failure.
   */
  constructor(code: string, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "MandateVerifyError";
    this.code = code;
  }
}

export class OfferVerifyError extends Error {
  public readonly code: string;

  /**
   * `options.cause` carries the underlying error when there is one: a
   * failed JWKS fetch keeps its `NetworkError` there, so
   * `err.cause.code` names the specific failure.
   */
  constructor(code: string, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "OfferVerifyError";
    this.code = code;
  }
}

export interface NetworkErrorOptions {
  code: string;
  message: string;
  retryable?: boolean;
  statusCode?: number;
}

export class NetworkError extends Error {
  public readonly code: string;
  public readonly retryable: boolean;
  public readonly statusCode: number | undefined;

  constructor(options: NetworkErrorOptions) {
    super(options.message);
    this.name = "NetworkError";
    this.code = options.code;
    this.retryable = options.retryable ?? false;
    this.statusCode = options.statusCode;
  }
}
