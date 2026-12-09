/**
 * Structured error types for the CDN bundle.
 *
 * OfferVerifyError is thrown by verifyOffer and verifyCatalog.
 * When verifyCatalog is given a JWKS URL and the fetch fails (not
 * https, a redirect, too large, timed out, bad status or body), it
 * throws OfferVerifyError("jwks_fetch_failed") whose `cause` is the
 * NetworkError carrying the specific code. verifyOffer takes an
 * already parsed JWKS and never fetches.
 * MandateVerifyError is exported only so a merchant page that verifies
 * mandates on its own server can keep one error shape; this bundle
 * never throws it.
 */

export class MandateVerifyError extends Error {
  constructor(code, message, options) {
    super(message, options);
    this.name = "MandateVerifyError";
    this.code = code;
  }
}

export class OfferVerifyError extends Error {
  constructor(code, message, options) {
    super(message, options);
    this.name = "OfferVerifyError";
    this.code = code;
  }
}

export class NetworkError extends Error {
  constructor({ code, message, retryable = false, statusCode = undefined } = {}) {
    super(message);
    this.name = "NetworkError";
    this.code = code;
    this.retryable = retryable;
    this.statusCode = statusCode;
  }
}
