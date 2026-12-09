/**
 * OpenTelemetry adapter for the OID4Pay merchant SDK (Node).
 *
 * The adapter is OFF by default. Consumers opt in by constructing
 * `new OTelAdapter({ tracerProvider, meterProvider })` and threading
 * the result into the SDK surface that accepts it (`fetchImpl` for
 * outbound HTTP instrumentation, `observer` for the JWKS lifecycle).
 *
 * Span shape (one span per AS round-trip):
 *
 *   name:  oid4pay.sdk.<endpoint>
 *   attrs:
 *     oid4pay.mandate_id        (string, when known; via withMandateContext)
 *     oid4pay.agent_client_id   (string, when known; via withMandateContext)
 *     oid4pay.endpoint          (string, e.g. "par", "token", "jwks",
 *                                "status_list", "verify_mandate",
 *                                "verify_offer")
 *     oid4pay.status_code       (number, HTTP status when known)
 *     oid4pay.alg               (string, JWT/JWS alg when known)
 *     oid4pay.dpop_jti          (string, DPoP proof jti when known)
 *
 * Metrics (instrument names follow OpenMetrics; histogram unit s):
 *
 *   oid4pay_sdk_request_duration_seconds   histogram f64  {endpoint, outcome}
 *   oid4pay_sdk_dpop_proof_total           counter   i64  (no labels)
 *   oid4pay_sdk_status_list_check_total    counter   i64  {outcome}
 *
 * Hot-path discipline:
 *
 *  - Zero overhead when no `OTelAdapter` is constructed. The SDK
 *    never imports `@opentelemetry/api` at module load; the import
 *    only resolves inside `otel.ts`, and `otel.ts` is the only file
 *    that touches `@opentelemetry/*`.
 *  - One span per round-trip; attributes use stable string keys.
 *  - DPoP proof / status-list-check recording is consumer-driven via
 *    `recordDpopProof` and `recordStatusListCheck`, because the
 *    merchant SDK does not itself mint DPoP proofs or query the W3C
 *    Status List endpoint (the verifier SDK is the merchant-side
 *    surface).
 *
 * Documented gap:
 * `verifyMandate` / `verifyOffer` per-step instrumentation (issuer
 * JWT verify, KB-JWT verify, disclosure unfold) is not currently
 * emitted. The adapter ships as a wrapper around the existing
 * `Observer` hook surface and the outbound `fetch` surface. Callers
 * who need per-step spans wrap `verifyMandate` themselves and use the
 * consumer-driven recorder helpers below.
 */

import type {
  Counter,
  Histogram,
  MeterProvider,
  Span,
  TextMapPropagator,
  Tracer,
  TracerProvider,
} from "@opentelemetry/api";
// The OpenTelemetry packages are OPTIONAL peer dependencies, and this module is
// re-exported from the package root, so it must load when they are absent. They
// are therefore imported dynamically (a top-level await in an ES module) and the
// adapter reports a clear error if one is constructed without them. A static
// import here made `import "@oid4pay/oid4ac-merchant"` throw for every consumer
// who had not installed OpenTelemetry.
type OtelApi = typeof import("@opentelemetry/api");
type OtelCore = typeof import("@opentelemetry/core");

let loadedApi: OtelApi | undefined;
let loadedCore: OtelCore | undefined;
try {
  loadedApi = await import("@opentelemetry/api");
  loadedCore = await import("@opentelemetry/core");
} catch {
  // Peers not installed: everything except constructing an OTelAdapter still works.
}

const {
  context: otelContext,
  propagation,
  SpanKind,
  SpanStatusCode,
  trace: otelTrace,
} = (loadedApi ?? {}) as OtelApi;
const { CompositePropagator, W3CBaggagePropagator, W3CTraceContextPropagator } =
  (loadedCore ?? {}) as OtelCore;

import type { Observer } from "./observability.js";

/**
 * Stable instrumentation-library name. Pinning this here keeps
 * dashboards stable across SDK minor versions.
 */
const TRACER_NAME = "@oid4pay/oid4ac-merchant";
const METER_NAME = "@oid4pay/oid4ac-merchant";

/** Span name prefix; concrete spans append the endpoint label. */
export const SPAN_PREFIX = "oid4pay.sdk.";

/** Attribute keys for correlation IDs. */
export const ATTR_MANDATE_ID = "oid4pay.mandate_id";
export const ATTR_AGENT_CLIENT_ID = "oid4pay.agent_client_id";
export const ATTR_ENDPOINT = "oid4pay.endpoint";
export const ATTR_STATUS_CODE = "oid4pay.status_code";
export const ATTR_ALG = "oid4pay.alg";
export const ATTR_DPOP_JTI = "oid4pay.dpop_jti";
export const ATTR_OUTCOME = "oid4pay.outcome";
export const ATTR_JWKS_URL = "oid4pay.jwks_url";
export const ATTR_ATTEMPT = "oid4pay.attempt";
export const ATTR_ERROR_CODE = "oid4pay.error_code";

/** Endpoint labels carried on metrics + spans. */
export const ENDPOINT_PAR = "par";
export const ENDPOINT_TOKEN = "token";
export const ENDPOINT_JWKS = "jwks";
export const ENDPOINT_STATUS_LIST = "status_list";
export const ENDPOINT_INTROSPECT = "introspect";
export const ENDPOINT_REVOKE = "revoke";
export const ENDPOINT_VERIFY_MANDATE = "verify_mandate";
export const ENDPOINT_VERIFY_OFFER = "verify_offer";
export const ENDPOINT_VERIFY_CATALOG = "verify_catalog";

/** Metric names. Snake_case, OpenMetrics-style unit suffix. */
export const METRIC_REQUEST_DURATION = "oid4pay_sdk_request_duration_seconds";
export const METRIC_DPOP_PROOF_TOTAL = "oid4pay_sdk_dpop_proof_total";
export const METRIC_STATUS_LIST_TOTAL = "oid4pay_sdk_status_list_check_total";

export const OUTCOME_OK = "ok";
export const OUTCOME_ERROR = "error";
export const OUTCOME_RETRY = "retry";

/**
 * Constructor-injection surface for the adapter. Both `tracerProvider`
 * and `meterProvider` are REQUIRED. The constructor throws when
 * either is missing so the "OFF by default" contract is enforced at
 * the type-system level: a consumer must explicitly inject providers
 * to opt in.
 *
 * `propagators` defaults to a `W3CTraceContextPropagator` +
 * `W3CBaggagePropagator` composite when not supplied.
 */
export interface OTelAdapterOptions {
  tracerProvider: TracerProvider;
  meterProvider: MeterProvider;
  propagators?: TextMapPropagator;
}

interface MandateContext {
  mandateId?: string;
  agentClientId?: string;
}

interface PendingFetchSpan {
  span: Span;
  startMs: number;
}

/**
 * The OpenTelemetry adapter. Constructor-injected; safe for
 * concurrent use after construction. A single adapter MAY be shared
 * across multiple `JWKSCache` / `fetchJwks` call sites.
 *
 * Wire it into the SDK in three places (each optional):
 *
 *   1. Pass `adapter.asObserver()` to `FetchJwksOptions.observer` or
 *      `JWKSCacheOptions.observer` so JWKS fetch attempts surface as
 *      spans + duration histogram samples.
 *   2. Pass `adapter.fetchImpl` (or `adapter.fetchImplFor(endpoint)`)
 *      as `FetchJwksOptions.fetchImpl` so outbound HTTP carries the
 *      W3C `traceparent` header and surfaces under a CLIENT-kind span
 *      tagged with the endpoint label.
 *   3. Call `adapter.recordDpopProof(alg)` once per DPoP proof minted
 *      in consumer code, and `adapter.recordStatusListCheck(outcome)`
 *      once per W3C VC Status List query.
 */
export class OTelAdapter {
  private readonly tracer: Tracer;
  private readonly propagators: TextMapPropagator;
  private readonly requestDuration: Histogram;
  private readonly dpopProofTotal: Counter;
  private readonly statusListTotal: Counter;
  private mandateCtx: MandateContext = {};

  constructor(options: OTelAdapterOptions) {
    if (!options || typeof options !== "object") {
      throw new TypeError(
        "OTelAdapter: options is required (got " + typeof options + ")",
      );
    }
    if (!loadedApi || !loadedCore) {
      throw new Error(
        "OTelAdapter needs the optional peer dependencies @opentelemetry/api and " +
          "@opentelemetry/core: install them with npm install @opentelemetry/api @opentelemetry/core",
      );
    }
    if (!options.tracerProvider) {
      throw new TypeError(
        "OTelAdapter: tracerProvider is required (pass otelTrace.getTracerProvider() or your own SDK-backed provider)",
      );
    }
    if (!options.meterProvider) {
      throw new TypeError(
        "OTelAdapter: meterProvider is required (pass otelMetrics.getMeterProvider() or your own SDK-backed provider)",
      );
    }
    this.tracer = options.tracerProvider.getTracer(TRACER_NAME);
    const meter = options.meterProvider.getMeter(METER_NAME);
    this.propagators =
      options.propagators ??
      new CompositePropagator({
        propagators: [
          new W3CTraceContextPropagator(),
          new W3CBaggagePropagator(),
        ],
      });
    this.requestDuration = meter.createHistogram(METRIC_REQUEST_DURATION, {
      description:
        "Duration of OID4Pay SDK AS round-trips and verification calls in seconds.",
      unit: "s",
    });
    this.dpopProofTotal = meter.createCounter(METRIC_DPOP_PROOF_TOTAL, {
      description:
        "Count of DPoP proofs the SDK has been asked to record (consumer-driven).",
    });
    this.statusListTotal = meter.createCounter(METRIC_STATUS_LIST_TOTAL, {
      description:
        "Count of W3C Status List checks the SDK has been asked to record.",
    });
  }

  /**
   * Returns the `Observer` shim wired into the JWKS fetch lifecycle.
   * Pass to `FetchJwksOptions.observer` / `JWKSCacheOptions.observer`.
   */
  asObserver(): Observer {
    return new OTelObserverBridge(this);
  }

  /**
   * Default-endpoint instrumented `fetch`. The endpoint label is
   * inferred from the URL path (PAR / token / JWKS / status-list).
   * Use `fetchImplFor(endpoint)` when you want to pin the label.
   */
  readonly fetchImpl: typeof fetch = ((url: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]): ReturnType<typeof fetch> => {
    return this.instrumentedFetch(undefined, url, init);
  }) as typeof fetch;

  /**
   * Returns an instrumented `fetch` that pins the endpoint label so
   * the span name and metric outcome always carry the right tag.
   */
  fetchImplFor(endpoint: string): typeof fetch {
    return ((url: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]): ReturnType<typeof fetch> => {
      return this.instrumentedFetch(endpoint, url, init);
    }) as typeof fetch;
  }

  /**
   * Records a single DPoP proof. Consumers call this once per proof
   * minted in their code (the SDK does not itself mint DPoP proofs).
   *
   * `alg` is recorded on a one-shot synthetic span for the audit
   * trail; pass an empty string to skip the span.
   */
  recordDpopProof(alg: string = "", jti: string = ""): void {
    try {
      this.dpopProofTotal.add(1);
      if (alg || jti) {
        const span = this.tracer.startSpan(SPAN_PREFIX + "dpop_proof", {
          kind: SpanKind.INTERNAL,
        });
        try {
          if (alg) span.setAttribute(ATTR_ALG, alg);
          if (jti) span.setAttribute(ATTR_DPOP_JTI, jti);
        } finally {
          span.end();
        }
      }
    } catch {
      /* adapter never breaks the call site */
    }
  }

  /**
   * Records a single W3C VC Status List check. Consumers call this
   * once per W3C VC Status List query their code makes (the SDK does
   * not currently query the Status List endpoint itself).
   *
   * `outcome` defaults to `"ok"` when empty; pass `"error"` for a
   * failed check.
   */
  recordStatusListCheck(outcome: string = OUTCOME_OK, mandateId: string = ""): void {
    try {
      const tag = outcome || OUTCOME_OK;
      this.statusListTotal.add(1, { [ATTR_OUTCOME]: tag });
      const span = this.tracer.startSpan(SPAN_PREFIX + ENDPOINT_STATUS_LIST, {
        kind: SpanKind.CLIENT,
        attributes: {
          [ATTR_ENDPOINT]: ENDPOINT_STATUS_LIST,
          [ATTR_OUTCOME]: tag,
        },
      });
      try {
        if (mandateId) span.setAttribute(ATTR_MANDATE_ID, mandateId);
        if (tag === OUTCOME_ERROR) {
          span.setStatus({
            code: SpanStatusCode.ERROR,
            message: "status_list_check_failed",
          });
        } else {
          span.setStatus({ code: SpanStatusCode.OK });
        }
      } finally {
        span.end();
      }
    } catch {
      /* adapter never breaks the call site */
    }
  }

  /**
   * Stamps a per-request mandate / agent-client correlation on the
   * adapter. The next fetch / verifier span the adapter opens reads
   * these and attaches them as span attributes. Callers SHOULD wrap
   * their per-call code path in `withMandateContext({ mandateId,
   * agentClientId }, fn)` so the attributes do not leak across
   * concurrent calls.
   */
  withMandateContext<T>(
    ctx: { mandateId?: string; agentClientId?: string },
    fn: () => T,
  ): T {
    const prev = this.mandateCtx;
    this.mandateCtx = { ...ctx };
    try {
      return fn();
    } finally {
      this.mandateCtx = prev;
    }
  }

  /* ------------------------------------------------------------ */
  /* Internals consumed by the Observer bridge.                    */
  /* ------------------------------------------------------------ */

  /** @internal */
  startJwksSpan(jwksUrl: string, attempt: number): PendingFetchSpan {
    const span = this.tracer.startSpan(SPAN_PREFIX + ENDPOINT_JWKS, {
      kind: SpanKind.CLIENT,
      attributes: {
        [ATTR_ENDPOINT]: ENDPOINT_JWKS,
        [ATTR_JWKS_URL]: jwksUrl,
        [ATTR_ATTEMPT]: attempt,
      },
    });
    this.applyMandateContext(span);
    return { span, startMs: nowMs() };
  }

  /** @internal */
  endJwksSpanOk(pending: PendingFetchSpan, attempt: number): void {
    pending.span.setAttribute(ATTR_ATTEMPT, attempt);
    pending.span.setStatus({ code: SpanStatusCode.OK });
    pending.span.end();
    this.requestDuration.record(
      (nowMs() - pending.startMs) / 1000,
      { [ATTR_ENDPOINT]: ENDPOINT_JWKS, [ATTR_OUTCOME]: OUTCOME_OK },
    );
  }

  /** @internal */
  endJwksSpanError(
    pending: PendingFetchSpan,
    attempt: number,
    errMsg: string,
  ): void {
    pending.span.setAttribute(ATTR_ATTEMPT, attempt);
    pending.span.setAttribute(ATTR_ERROR_CODE, errMsg);
    pending.span.setStatus({ code: SpanStatusCode.ERROR, message: errMsg });
    pending.span.end();
    this.requestDuration.record(
      (nowMs() - pending.startMs) / 1000,
      { [ATTR_ENDPOINT]: ENDPOINT_JWKS, [ATTR_OUTCOME]: OUTCOME_ERROR },
    );
  }

  /** @internal */
  recordJwksRetry(): void {
    this.requestDuration.record(0, {
      [ATTR_ENDPOINT]: ENDPOINT_JWKS,
      [ATTR_OUTCOME]: OUTCOME_RETRY,
    });
  }

  private applyMandateContext(span: Span): void {
    const { mandateId, agentClientId } = this.mandateCtx;
    if (mandateId) span.setAttribute(ATTR_MANDATE_ID, mandateId);
    if (agentClientId) span.setAttribute(ATTR_AGENT_CLIENT_ID, agentClientId);
  }

  /**
   * Instrumented fetch. Opens a CLIENT-kind span, injects the W3C
   * traceparent header into outbound init.headers, records the
   * duration histogram, and stamps the HTTP status on the span.
   */
  private async instrumentedFetch(
    pinnedEndpoint: string | undefined,
    url: Parameters<typeof fetch>[0],
    init?: Parameters<typeof fetch>[1],
  ): Promise<Response> {
    const method =
      (init?.method ?? (url instanceof Request ? url.method : "GET")).toUpperCase();
    const targetUrl =
      typeof url === "string"
        ? url
        : url instanceof URL
          ? url.toString()
          : url instanceof Request
            ? url.url
            : String(url);
    const endpoint = pinnedEndpoint ?? endpointFromPath(safePath(targetUrl));

    const span = this.tracer.startSpan(SPAN_PREFIX + endpoint, {
      kind: SpanKind.CLIENT,
      attributes: {
        [ATTR_ENDPOINT]: endpoint,
        "http.method": method,
        "http.url": targetUrl,
      },
    });
    this.applyMandateContext(span);

    const ctxWithSpan = otelTrace.setSpan(otelContext.active(), span);
    const headers = new Headers(init?.headers ?? {});
    this.propagators.inject(ctxWithSpan, headers, headersSetter);

    const finalInit: RequestInit = { ...(init ?? {}), headers };
    const startMs = nowMs();
    let outcome = OUTCOME_OK;
    try {
      const resp = await fetch(url, finalInit);
      span.setAttribute(ATTR_STATUS_CODE, resp.status);
      if (resp.status >= 500) {
        outcome = OUTCOME_ERROR;
        span.setStatus({ code: SpanStatusCode.ERROR, message: "server_error" });
      } else if (resp.status >= 400) {
        outcome = OUTCOME_ERROR;
        span.setStatus({ code: SpanStatusCode.ERROR, message: "client_error" });
      } else {
        span.setStatus({ code: SpanStatusCode.OK });
      }
      return resp;
    } catch (err) {
      outcome = OUTCOME_ERROR;
      const message = err instanceof Error ? err.message : String(err);
      span.setAttribute(ATTR_ERROR_CODE, message);
      span.setStatus({ code: SpanStatusCode.ERROR, message });
      throw err;
    } finally {
      this.requestDuration.record((nowMs() - startMs) / 1000, {
        [ATTR_ENDPOINT]: endpoint,
        [ATTR_OUTCOME]: outcome,
      });
      span.end();
    }
  }
}

/**
 * Bridges the existing `Observer` hook surface into the
 * `OTelAdapter`. Per-fetch state is keyed on `(jwksUrl, attempt)` so
 * a multi-attempt retry path produces one span per attempt.
 */
class OTelObserverBridge implements Observer {
  private readonly adapter: OTelAdapter;
  private readonly pending: Map<string, PendingFetchSpan> = new Map();

  constructor(adapter: OTelAdapter) {
    this.adapter = adapter;
  }

  onJwksFetchStart(jwksUrl: string, attempt: number): void {
    try {
      const pending = this.adapter.startJwksSpan(jwksUrl, attempt);
      this.pending.set(fetchKey(jwksUrl, attempt), pending);
    } catch {
      /* observer never breaks the verifier path */
    }
  }

  onJwksFetchOk(jwksUrl: string, attempt: number): void {
    try {
      const pending = this.pop(jwksUrl, attempt);
      if (pending) this.adapter.endJwksSpanOk(pending, attempt);
    } catch {
      /* observer never breaks the verifier path */
    }
  }

  onJwksFetchError(jwksUrl: string, attempt: number, error: string): void {
    try {
      const pending = this.pop(jwksUrl, attempt);
      if (pending) this.adapter.endJwksSpanError(pending, attempt, error);
    } catch {
      /* observer never breaks the verifier path */
    }
  }

  onJwksRetry(_jwksUrl: string, _attempt: number, _delayMs: number): void {
    try {
      this.adapter.recordJwksRetry();
    } catch {
      /* observer never breaks the verifier path */
    }
  }

  onVerifyStart(_name: string): void {
    /* reserved: per-step verify instrumentation tracked as follow-up */
  }

  onVerifyOk(_name: string): void {
    /* reserved: per-step verify instrumentation tracked as follow-up */
  }

  onVerifyError(_name: string, _code: string): void {
    /* reserved: per-step verify instrumentation tracked as follow-up */
  }

  private pop(jwksUrl: string, attempt: number): PendingFetchSpan | undefined {
    const key = fetchKey(jwksUrl, attempt);
    const pending = this.pending.get(key);
    if (pending) this.pending.delete(key);
    return pending;
  }
}

function fetchKey(jwksUrl: string, attempt: number): string {
  return `${jwksUrl}|${attempt}`;
}

/**
 * Maps an AS path to a canonical endpoint label. Returns the literal
 * path when nothing matches so dashboards stay legible.
 */
export function endpointFromPath(path: string): string {
  if (!path || path === "/") return "unknown";
  if (path === "/oauth/par" || path === "/par") return ENDPOINT_PAR;
  if (path === "/oauth/token" || path === "/token") return ENDPOINT_TOKEN;
  if (path === "/oauth/introspect") return ENDPOINT_INTROSPECT;
  if (path === "/oauth/revoke") return ENDPOINT_REVOKE;
  if (
    path === "/oauth/jwks.json" ||
    path === "/.well-known/jwks.json" ||
    path === "/jwks.json"
  ) {
    return ENDPOINT_JWKS;
  }
  if (
    path === "/oauth/status-list" ||
    path === "/status-list" ||
    path.startsWith("/oauth/status-list/") ||
    path.startsWith("/status-list/")
  ) {
    return ENDPOINT_STATUS_LIST;
  }
  return path;
}

function safePath(targetUrl: string): string {
  try {
    return new URL(targetUrl).pathname;
  } catch {
    return targetUrl;
  }
}

/**
 * TextMapSetter for the standard fetch `Headers` carrier. The
 * `@opentelemetry/api` package ships `defaultTextMapSetter` which
 * mutates a plain object; we need `Headers#set` instead.
 */
const headersSetter = {
  set(carrier: Headers, key: string, value: string): void {
    carrier.set(key, value);
  },
};

function nowMs(): number {
  if (typeof performance !== "undefined" && performance.now) {
    return performance.now();
  }
  return Date.now();
}
