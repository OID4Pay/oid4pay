/**
 * Observability hooks for the OID4Pay merchant SDK (Node).
 *
 * A merchant SHOULD wire an `Observer` to surface latency, retry
 * attempts, and verification outcomes into their telemetry stack.
 * The default `NoopObserver` adds zero overhead when the SDK is
 * used without instrumentation.
 *
 * The `OpenTelemetryObserver` adapter shapes the calls into standard
 * `@opentelemetry/api` Tracer spans so the SDK does not depend on
 * the OpenTelemetry SDK at install time (the tracer is structurally
 * typed: any object exposing a compatible `startSpan` works).
 *
 * Logging discipline:
 *
 * - Never log the `Authorization` header.
 * - Never log raw signature bytes.
 * - Never log SD-JWT VC / JWS compact strings beyond their first
 *   12 characters (the kid; the rest is sensitive).
 */

export interface Observer {
  onJwksFetchStart(jwksUrl: string, attempt: number): void;
  onJwksFetchOk(jwksUrl: string, attempt: number): void;
  onJwksFetchError(jwksUrl: string, attempt: number, error: string): void;
  onJwksRetry(jwksUrl: string, attempt: number, delayMs: number): void;
  onVerifyStart(name: string): void;
  onVerifyOk(name: string): void;
  onVerifyError(name: string, code: string): void;
}

export class NoopObserver implements Observer {
  onJwksFetchStart(_jwksUrl: string, _attempt: number): void {
    /* no-op */
  }
  onJwksFetchOk(_jwksUrl: string, _attempt: number): void {
    /* no-op */
  }
  onJwksFetchError(
    _jwksUrl: string,
    _attempt: number,
    _error: string,
  ): void {
    /* no-op */
  }
  onJwksRetry(
    _jwksUrl: string,
    _attempt: number,
    _delayMs: number,
  ): void {
    /* no-op */
  }
  onVerifyStart(_name: string): void {
    /* no-op */
  }
  onVerifyOk(_name: string): void {
    /* no-op */
  }
  onVerifyError(_name: string, _code: string): void {
    /* no-op */
  }
}

/**
 * Minimal structural type for an OpenTelemetry tracer. We do not
 * import @opentelemetry/api because the SDK MUST NOT pull in the
 * full OTel package as a hard dependency.
 */
export interface OTelSpanLike {
  setAttribute(key: string, value: string | number | boolean): unknown;
  end(): void;
}

export interface OTelTracerLike {
  startSpan(name: string): OTelSpanLike;
}

export class OpenTelemetryObserver implements Observer {
  private readonly tracer: OTelTracerLike;

  constructor(tracer: OTelTracerLike) {
    this.tracer = tracer;
  }

  private safeSpan(name: string, attrs: Record<string, string | number | boolean>): void {
    try {
      const span = this.tracer.startSpan(name);
      try {
        for (const [k, v] of Object.entries(attrs)) {
          try {
            span.setAttribute(k, v);
          } catch {
            /* observer never breaks the verifier */
          }
        }
      } finally {
        try {
          span.end();
        } catch {
          /* swallow */
        }
      }
    } catch {
      /* swallow: observer never breaks the verifier */
    }
  }

  onJwksFetchStart(jwksUrl: string, attempt: number): void {
    this.safeSpan("oid4pay.jwks_fetch.start", {
      "oid4pay.jwks_url": jwksUrl,
      "oid4pay.attempt": attempt,
    });
  }

  onJwksFetchOk(jwksUrl: string, attempt: number): void {
    this.safeSpan("oid4pay.jwks_fetch.ok", {
      "oid4pay.jwks_url": jwksUrl,
      "oid4pay.attempt": attempt,
    });
  }

  onJwksFetchError(jwksUrl: string, attempt: number, error: string): void {
    this.safeSpan("oid4pay.jwks_fetch.error", {
      "oid4pay.jwks_url": jwksUrl,
      "oid4pay.attempt": attempt,
      "oid4pay.error": error,
    });
  }

  onJwksRetry(jwksUrl: string, attempt: number, delayMs: number): void {
    this.safeSpan("oid4pay.jwks_fetch.retry", {
      "oid4pay.jwks_url": jwksUrl,
      "oid4pay.attempt": attempt,
      "oid4pay.delay_ms": delayMs,
    });
  }

  onVerifyStart(name: string): void {
    this.safeSpan(`oid4pay.verify.${name}.start`, {});
  }

  onVerifyOk(name: string): void {
    this.safeSpan(`oid4pay.verify.${name}.ok`, {});
  }

  onVerifyError(name: string, code: string): void {
    this.safeSpan(`oid4pay.verify.${name}.error`, {
      "oid4pay.code": code,
    });
  }
}
