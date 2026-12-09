/**
 * Observability hook for the CDN bundle.
 *
 * Browser bundles cannot ship an OpenTelemetry tracer (too large;
 * blows the 30KB gzip budget). Instead, the CDN SDK dispatches a
 * ``CustomEvent('oid4pay:metric', { detail })`` on every observable
 * event. Merchants who want telemetry wire a single listener:
 *
 *   window.addEventListener('oid4pay:metric', (ev) => {
 *     // ev.detail = { kind, name, code?, attempt?, delayMs?, urlHint? }
 *     analytics.send('oid4pay.' + ev.detail.kind, ev.detail);
 *   });
 *
 * Logging discipline:
 *
 *   - Never include the Authorization header in detail.
 *   - Never include raw signature bytes.
 *   - Never include SD-JWT VC compact strings.
 *   - urlHint MAY include the JWKS URL (it's public).
 */

export const METRIC_EVENT = "oid4pay:metric";

function safeDispatch(detail) {
  if (typeof window === "undefined") return;
  try {
    window.dispatchEvent(new CustomEvent(METRIC_EVENT, { detail }));
  } catch {
    // Observer MUST NOT break the verifier path.
  }
}

export function emitVerifyStart(name) {
  safeDispatch({ kind: "verify_start", name });
}

export function emitVerifyOk(name) {
  safeDispatch({ kind: "verify_ok", name });
}

export function emitVerifyError(name, code) {
  safeDispatch({ kind: "verify_error", name, code });
}

export function emitJwksFetchStart(urlHint, attempt) {
  safeDispatch({ kind: "jwks_fetch_start", urlHint, attempt });
}

export function emitJwksFetchOk(urlHint, attempt) {
  safeDispatch({ kind: "jwks_fetch_ok", urlHint, attempt });
}

export function emitJwksFetchError(urlHint, attempt, code) {
  safeDispatch({ kind: "jwks_fetch_error", urlHint, attempt, code });
}

export function emitJwksRetry(urlHint, attempt, delayMs) {
  safeDispatch({ kind: "jwks_fetch_retry", urlHint, attempt, delayMs });
}
