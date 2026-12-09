/**
 * OpenTelemetry adapter tests (Node lane).
 *
 * Two scenario families:
 *
 *  1. Without the adapter, zero OTel spans + zero OTel metrics fire
 *     for any SDK call. The default `Observer` is `NoopObserver`,
 *     the default JWKS fetch path uses stock `fetch`, and no
 *     provider is wired.
 *  2. With the adapter wired, `fetchJwks` produces one JWKS span, the
 *     duration histogram records one f64 sample, `recordDpopProof`
 *     bumps the dpop counter, `recordStatusListCheck` bumps the
 *     status-list counter, and `adapter.fetchImpl` injects the W3C
 *     `traceparent` header on outbound calls.
 */

import { context, trace } from "@opentelemetry/api";
import {
  AggregationTemporality,
  InMemoryMetricExporter,
  MeterProvider,
  MetricReader,
  type CollectionResult,
  type ResourceMetrics,
} from "@opentelemetry/sdk-metrics";
import {
  BasicTracerProvider,
  InMemorySpanExporter,
  SimpleSpanProcessor,
  type ReadableSpan,
} from "@opentelemetry/sdk-trace-base";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
  ATTR_ENDPOINT,
  ATTR_JWKS_URL,
  ATTR_OUTCOME,
  ATTR_STATUS_CODE,
  ENDPOINT_JWKS,
  ENDPOINT_PAR,
  METRIC_DPOP_PROOF_TOTAL,
  METRIC_REQUEST_DURATION,
  METRIC_STATUS_LIST_TOTAL,
  OTelAdapter,
  OUTCOME_ERROR,
  OUTCOME_OK,
  SPAN_PREFIX,
  fetchJwks,
} from "../src/index.js";

/**
 * A synchronously-collectable `MetricReader`. `PeriodicExportingMetricReader`
 * pushes on a timer; the tests need to inspect counters / histograms the
 * moment after they fire, so we subclass `MetricReader` and expose a
 * `collectNow()` helper backed by the inherited `collect()` API.
 */
class TestMetricReader extends MetricReader {
  // eslint-disable-next-line @typescript-eslint/require-await
  protected override async onShutdown(): Promise<void> {
    /* no-op */
  }

  // eslint-disable-next-line @typescript-eslint/require-await
  protected override async onForceFlush(): Promise<void> {
    /* no-op */
  }

  async collectNow(): Promise<CollectionResult> {
    return this.collect();
  }
}

interface Harness {
  tracerProvider: BasicTracerProvider;
  spanExporter: InMemorySpanExporter;
  meterProvider: MeterProvider;
  reader: TestMetricReader;
  metricExporter: InMemoryMetricExporter;
}

function newHarness(): Harness {
  const spanExporter = new InMemorySpanExporter();
  const tracerProvider = new BasicTracerProvider({
    spanProcessors: [new SimpleSpanProcessor(spanExporter)],
  });

  const metricExporter = new InMemoryMetricExporter(
    AggregationTemporality.CUMULATIVE,
  );
  const reader = new TestMetricReader();
  const meterProvider = new MeterProvider({ readers: [reader] });

  return { tracerProvider, spanExporter, meterProvider, reader, metricExporter };
}

async function shutdownHarness(h: Harness): Promise<void> {
  await h.tracerProvider.shutdown();
  await h.meterProvider.shutdown();
}

/** Build a stock `fetch` that yields the supplied responses in order. */
function fakeFetch(responses: Array<Response | Error>): typeof fetch {
  let i = 0;
  return (async (_url: string | URL | Request, _init?: RequestInit) => {
    const item = responses[Math.min(i, responses.length - 1)];
    i += 1;
    if (item instanceof Error) throw item;
    return item;
  }) as typeof fetch;
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

/** Records every outbound request `fakeFetch` sees. */
function recordingFetch(responses: Array<Response | Error>): {
  fetchImpl: typeof fetch;
  seen: Array<{ url: string; headers: Headers; method: string }>;
} {
  const seen: Array<{ url: string; headers: Headers; method: string }> = [];
  let i = 0;
  const fetchImpl = (async (
    url: string | URL | Request,
    init?: RequestInit,
  ) => {
    const targetUrl =
      typeof url === "string"
        ? url
        : url instanceof URL
          ? url.toString()
          : url instanceof Request
            ? url.url
            : String(url);
    const headers = new Headers(
      init?.headers ?? (url instanceof Request ? url.headers : undefined),
    );
    const method = (
      init?.method ?? (url instanceof Request ? url.method : "GET")
    ).toUpperCase();
    seen.push({ url: targetUrl, headers, method });
    const item = responses[Math.min(i, responses.length - 1)];
    i += 1;
    if (item instanceof Error) throw item;
    return item;
  }) as typeof fetch;
  return { fetchImpl, seen };
}

function findHistogramPoint(
  rm: ResourceMetrics,
  metricName: string,
  endpoint: string,
  outcome: string,
): { count: number; sum: number } | null {
  for (const sm of rm.scopeMetrics) {
    for (const m of sm.metrics) {
      if (m.descriptor.name !== metricName) continue;
      for (const dp of m.dataPoints) {
        const attrs = dp.attributes as Record<string, unknown>;
        if (
          attrs[ATTR_ENDPOINT] === endpoint &&
          attrs[ATTR_OUTCOME] === outcome
        ) {
          const v = dp.value as { count: number; sum: number };
          return { count: v.count, sum: v.sum };
        }
      }
    }
  }
  return null;
}

function findCounterSum(
  rm: ResourceMetrics,
  metricName: string,
  attrFilter?: (attrs: Record<string, unknown>) => boolean,
): number {
  let total = 0;
  let matched = false;
  for (const sm of rm.scopeMetrics) {
    for (const m of sm.metrics) {
      if (m.descriptor.name !== metricName) continue;
      for (const dp of m.dataPoints) {
        const attrs = dp.attributes as Record<string, unknown>;
        if (attrFilter && !attrFilter(attrs)) continue;
        total += dp.value as number;
        matched = true;
      }
    }
  }
  if (!matched && attrFilter) return 0;
  return total;
}

function hasOidPayMetric(rm: ResourceMetrics): boolean {
  for (const sm of rm.scopeMetrics) {
    for (const m of sm.metrics) {
      if (m.descriptor.name.startsWith("oid4pay_sdk_")) return true;
    }
  }
  return false;
}

function findSpanByName(
  spans: readonly ReadableSpan[],
  name: string,
): ReadableSpan | undefined {
  return spans.find((s) => s.name === name);
}

describe("OTelAdapter", () => {
  let h: Harness;

  beforeEach(() => {
    h = newHarness();
  });

  afterEach(async () => {
    await shutdownHarness(h);
  });

  it("default-off: client without OTel emits zero spans + zero metrics", async () => {
    // The SDK is used the canonical way without ever constructing
    // an OTelAdapter. Even though the harness providers exist, the
    // SDK has no path to them, so no span / metric escapes.
    const fetchImpl = fakeFetch([jsonResponse(200, { keys: [] })]);
    const result = await fetchJwks("https://as.example.com/jwks.json", {
      fetchImpl,
      sleep: () => Promise.resolve(),
    });
    expect(result).toEqual({ keys: [] });

    const spans = h.spanExporter.getFinishedSpans();
    expect(spans).toHaveLength(0);

    const collected = await h.reader.collectNow();
    expect(hasOidPayMetric(collected.resourceMetrics)).toBe(false);
  });

  it("JWKS fetch emits a span with the expected attributes", async () => {
    const adapter = new OTelAdapter({
      tracerProvider: h.tracerProvider,
      meterProvider: h.meterProvider,
    });
    const fetchImpl = fakeFetch([jsonResponse(200, { keys: [] })]);
    const jwksUrl = "https://as.example.com/oauth/jwks.json";

    const result = await fetchJwks(jwksUrl, {
      fetchImpl,
      sleep: () => Promise.resolve(),
      observer: adapter.asObserver(),
    });
    expect(result).toEqual({ keys: [] });

    const spans = h.spanExporter.getFinishedSpans();
    // The observer bridge opens exactly one JWKS span per attempt.
    const jwksSpan = findSpanByName(spans, SPAN_PREFIX + ENDPOINT_JWKS);
    expect(jwksSpan).toBeDefined();
    if (!jwksSpan) return;
    expect(jwksSpan.attributes[ATTR_ENDPOINT]).toBe(ENDPOINT_JWKS);
    expect(jwksSpan.attributes[ATTR_JWKS_URL]).toBe(jwksUrl);

    const collected = await h.reader.collectNow();
    const dp = findHistogramPoint(
      collected.resourceMetrics,
      METRIC_REQUEST_DURATION,
      ENDPOINT_JWKS,
      OUTCOME_OK,
    );
    expect(dp).not.toBeNull();
    expect(dp?.count).toBe(1);
  });

  it("recordDpopProof increments the counter", async () => {
    const adapter = new OTelAdapter({
      tracerProvider: h.tracerProvider,
      meterProvider: h.meterProvider,
    });
    adapter.recordDpopProof("EdDSA", "jti-1");
    adapter.recordDpopProof("EdDSA", "jti-2");

    const collected = await h.reader.collectNow();
    const total = findCounterSum(
      collected.resourceMetrics,
      METRIC_DPOP_PROOF_TOTAL,
    );
    expect(total).toBe(2);
  });

  it("recordStatusListCheck increments the counter", async () => {
    const adapter = new OTelAdapter({
      tracerProvider: h.tracerProvider,
      meterProvider: h.meterProvider,
    });
    adapter.recordStatusListCheck(OUTCOME_OK, "mandate-abc");
    adapter.recordStatusListCheck(OUTCOME_ERROR, "mandate-def");

    const collected = await h.reader.collectNow();
    const okTotal = findCounterSum(
      collected.resourceMetrics,
      METRIC_STATUS_LIST_TOTAL,
      (attrs) => attrs[ATTR_OUTCOME] === OUTCOME_OK,
    );
    const errTotal = findCounterSum(
      collected.resourceMetrics,
      METRIC_STATUS_LIST_TOTAL,
      (attrs) => attrs[ATTR_OUTCOME] === OUTCOME_ERROR,
    );
    expect(okTotal).toBe(1);
    expect(errTotal).toBe(1);
  });

  it("traceparent propagation: outbound HTTP carries the W3C traceparent header", async () => {
    const adapter = new OTelAdapter({
      tracerProvider: h.tracerProvider,
      meterProvider: h.meterProvider,
    });
    const { fetchImpl: recorded, seen } = recordingFetch([
      jsonResponse(200, { keys: [] }),
    ]);

    // Wrap the recording fetch with the adapter's instrumented fetch
    // and pin the endpoint label to PAR (the JWKS endpoint resolver
    // would otherwise tag this URL as `jwks`).
    const parFetch = ((url: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
      return runInstrumented(adapter, ENDPOINT_PAR, recorded, url, init);
    }) as typeof fetch;

    // Open a parent span so the adapter's per-call span has a real
    // parent context; the W3C propagator only injects a non-zero
    // traceparent when a sampled span is active on the context.
    const parentSpan = h.tracerProvider.getTracer("test").startSpan("parent");
    try {
      await context.with(trace.setSpan(context.active(), parentSpan), async () => {
        await parFetch("https://as.example.com/oauth/par", {
          method: "POST",
          body: "x",
        });
      });
    } finally {
      parentSpan.end();
    }

    expect(seen).toHaveLength(1);
    const traceparent = seen[0].headers.get("traceparent");
    expect(traceparent).not.toBeNull();
    expect(traceparent ?? "").toMatch(/^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/);

    // The span also stamps the http status code.
    const spans = h.spanExporter.getFinishedSpans();
    const parSpan = findSpanByName(spans, SPAN_PREFIX + ENDPOINT_PAR);
    expect(parSpan).toBeDefined();
    expect(parSpan?.attributes[ATTR_STATUS_CODE]).toBe(200);

    // Duration sample lands under endpoint=par outcome=ok.
    const collected = await h.reader.collectNow();
    const dp = findHistogramPoint(
      collected.resourceMetrics,
      METRIC_REQUEST_DURATION,
      ENDPOINT_PAR,
      OUTCOME_OK,
    );
    expect(dp).not.toBeNull();
    expect(dp?.count).toBe(1);
  });

  it("constructor requires both tracerProvider and meterProvider", () => {
    // Missing both.
    expect(
      () =>
        new OTelAdapter(
          // @ts-expect-error: deliberately passing an invalid shape.
          {},
        ),
    ).toThrow(/tracerProvider is required/);
    // Missing meterProvider.
    expect(
      () =>
        new OTelAdapter({
          tracerProvider: h.tracerProvider,
          // @ts-expect-error: deliberately omitting meterProvider.
          meterProvider: undefined,
        }),
    ).toThrow(/meterProvider is required/);
    // Missing tracerProvider.
    expect(
      () =>
        new OTelAdapter({
          // @ts-expect-error: deliberately omitting tracerProvider.
          tracerProvider: undefined,
          meterProvider: h.meterProvider,
        }),
    ).toThrow(/tracerProvider is required/);
  });
});

/**
 * The `OTelAdapter#fetchImpl` is bound to the global `fetch`. For the
 * traceparent propagation test we need to thread our recording
 * `fetch` underneath the instrumented wrapper, so we patch the global
 * `fetch` for the duration of the call. This mirrors how a consumer
 * would inject a recording fetch via dependency injection in their
 * own service.
 */
async function runInstrumented(
  adapter: OTelAdapter,
  endpoint: string,
  underlying: typeof fetch,
  url: Parameters<typeof fetch>[0],
  init?: Parameters<typeof fetch>[1],
): Promise<Response> {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = underlying;
  try {
    return await adapter.fetchImplFor(endpoint)(url, init);
  } finally {
    globalThis.fetch = originalFetch;
  }
}
