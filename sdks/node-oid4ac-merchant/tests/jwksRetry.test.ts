/**
 * JWKS retry policy tests (SDK hardening).
 *
 * SDK hardening contract:
 *
 * - JWKS fetch retries with exponential backoff + jitter (max 3
 *   retries, base 100ms, max 5s).
 * - 5xx server errors retry.
 * - 4xx errors do not retry; surface immediately.
 * - Transport errors retry (treated as 5xx-equivalent).
 * - After the retry budget is exhausted, the SDK throws NetworkError.
 *
 * These tests inject a synthetic `fetchImpl` and a no-op `sleep` so
 * the suite stays sub-millisecond.
 */

import { describe, expect, it } from "vitest";

import { NetworkError, fetchJwks } from "../src/index.js";
import type { Observer } from "../src/index.js";

const noopSleep = (_ms: number): Promise<void> => Promise.resolve();

function fakeFetch(responses: Array<Response | Error>): typeof fetch {
  let i = 0;
  return (async (_url: string | URL) => {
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

describe("fetchJwks retry policy", () => {
  it("retries on 5xx and succeeds on second attempt", async () => {
    const responses = [jsonResponse(503, {}), jsonResponse(200, { keys: [] })];
    const fetchImpl = fakeFetch(responses);
    const result = await fetchJwks("https://example.com/jwks.json", {
      fetchImpl,
      sleep: noopSleep,
    });
    expect(result).toEqual({ keys: [] });
  });

  it("does not retry on 4xx", async () => {
    const responses = [jsonResponse(404, { error: "not found" })];
    const fetchImpl = fakeFetch(responses);
    await expect(
      fetchJwks("https://example.com/jwks.json", {
        fetchImpl,
        sleep: noopSleep,
      }),
    ).rejects.toMatchObject({
      name: "NetworkError",
      code: "jwks_fetch_4xx",
      retryable: false,
      statusCode: 404,
    });
  });

  it("exhausts retry budget (default 3) and throws NetworkError", async () => {
    const responses = [
      jsonResponse(500, {}),
      jsonResponse(502, {}),
      jsonResponse(503, {}),
      jsonResponse(504, {}),
    ];
    const fetchImpl = fakeFetch(responses);
    let err: unknown = null;
    try {
      await fetchJwks("https://example.com/jwks.json", {
        fetchImpl,
        sleep: noopSleep,
      });
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(NetworkError);
    expect((err as NetworkError).code).toBe("jwks_fetch_5xx");
    expect((err as NetworkError).retryable).toBe(true);
  });

  it("retries on transport errors", async () => {
    const responses: Array<Response | Error> = [
      new TypeError("fetch failed: ECONNREFUSED"),
      jsonResponse(200, { keys: [{ kid: "k1" }] }),
    ];
    const fetchImpl = fakeFetch(responses);
    const result = await fetchJwks("https://example.com/jwks.json", {
      fetchImpl,
      sleep: noopSleep,
    });
    expect(result).toEqual({ keys: [{ kid: "k1" }] });
  });

  it("does not retry on invalid JSON", async () => {
    const responses = [
      new Response("not json", { status: 200, headers: { "content-type": "text/plain" } }),
    ];
    const fetchImpl = fakeFetch(responses);
    await expect(
      fetchJwks("https://example.com/jwks.json", {
        fetchImpl,
        sleep: noopSleep,
      }),
    ).rejects.toMatchObject({ code: "jwks_invalid_json", retryable: false });
  });

  it("does not retry on invalid shape", async () => {
    const responses = [jsonResponse(200, { not_jwks: true })];
    const fetchImpl = fakeFetch(responses);
    await expect(
      fetchJwks("https://example.com/jwks.json", {
        fetchImpl,
        sleep: noopSleep,
      }),
    ).rejects.toMatchObject({ code: "jwks_invalid_shape", retryable: false });
  });

  it("emits Observer events for retry + ok", async () => {
    const responses = [jsonResponse(503, {}), jsonResponse(200, { keys: [] })];
    const fetchImpl = fakeFetch(responses);
    const events: string[] = [];
    const observer: Observer = {
      onJwksFetchStart: () => events.push("start"),
      onJwksFetchOk: () => events.push("ok"),
      onJwksFetchError: () => events.push("error"),
      onJwksRetry: () => events.push("retry"),
      onVerifyStart: () => {},
      onVerifyOk: () => {},
      onVerifyError: () => {},
    };
    await fetchJwks("https://example.com/jwks.json", {
      fetchImpl,
      sleep: noopSleep,
      observer,
    });
    expect(events).toEqual(["start", "error", "retry", "start", "ok"]);
  });
});
