/**
 * JWKS transport policy: https only (http for loopback hosts), a 1 MiB
 * body cap and a timeout that covers the body read.
 */

import { describe, expect, it } from "vitest";

import { JWKSCache, MAX_JWKS_BYTES, NetworkError, fetchJwks } from "../src/index.js";

const noopSleep = (_ms: number): Promise<void> => Promise.resolve();

function fakeFetch(response: Response): typeof fetch {
  return (async () => response) as unknown as typeof fetch;
}

const neverCalled = (() => {
  throw new Error("fetch must not be called");
}) as unknown as typeof fetch;

describe("fetchJwks transport policy", () => {
  it.each([
    "http://example.com/jwks.json",
    "http://192.0.2.1/jwks.json",
    "ftp://example.com/jwks.json",
    "file:///etc/passwd",
    "not a url",
  ])("refuses %s before any request", async (url) => {
    await expect(
      fetchJwks(url, { fetchImpl: neverCalled, sleep: noopSleep }),
    ).rejects.toMatchObject({ name: "NetworkError", retryable: false });
    await expect(
      new JWKSCache({ fetchImpl: neverCalled }).get(url),
    ).rejects.toBeInstanceOf(NetworkError);
  });

  it("names jwks_url_insecure for plain http on a public host", async () => {
    await expect(
      fetchJwks("http://example.com/jwks.json", { fetchImpl: neverCalled }),
    ).rejects.toMatchObject({ code: "jwks_url_insecure" });
  });

  it.each([
    "http://localhost:8080/jwks.json",
    "http://127.0.0.1:8080/jwks.json",
    "http://[::1]:8080/jwks.json",
  ])("allows %s for local development", async (url) => {
    const fetchImpl = fakeFetch(new Response('{"keys":[]}', { status: 200 }));
    await expect(fetchJwks(url, { fetchImpl })).resolves.toEqual({ keys: [] });
  });

  it("refuses a body whose content-length is over 1 MiB", async () => {
    const big = new Response("{}", {
      status: 200,
      headers: { "content-length": String(MAX_JWKS_BYTES + 1) },
    });
    await expect(
      fetchJwks("https://example.com/jwks.json", { fetchImpl: fakeFetch(big) }),
    ).rejects.toMatchObject({ code: "jwks_body_too_large", retryable: false });
  });

  it("refuses a streamed body over 1 MiB even with no content-length", async () => {
    const chunk = new Uint8Array(64 * 1024).fill(0x20);
    let sent = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        controller.enqueue(chunk);
        sent += chunk.byteLength;
        if (sent > 4 * MAX_JWKS_BYTES) {
          controller.close();
        }
      },
    });
    const big = new Response(stream, { status: 200 });
    await expect(
      fetchJwks("https://example.com/jwks.json", { fetchImpl: fakeFetch(big) }),
    ).rejects.toMatchObject({ code: "jwks_body_too_large" });
    // The read stopped near the cap instead of draining the stream.
    expect(sent).toBeLessThan(MAX_JWKS_BYTES + 8 * chunk.byteLength);
  });

  it("accepts a body just under the cap", async () => {
    const pad = " ".repeat(MAX_JWKS_BYTES - 100);
    const ok = new Response(`{"keys":[]}${pad}`, { status: 200 });
    await expect(
      fetchJwks("https://example.com/jwks.json", { fetchImpl: fakeFetch(ok) }),
    ).resolves.toEqual({ keys: [] });
  });

  it("times out a hung request with a retryable NetworkError", async () => {
    const hung = ((_url: string, init?: RequestInit) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new Error("aborted")));
      })) as unknown as typeof fetch;
    await expect(
      fetchJwks("https://example.com/jwks.json", {
        fetchImpl: hung,
        timeoutSeconds: 0.01,
        maxRetries: 0,
      }),
    ).rejects.toMatchObject({ code: "jwks_fetch_transport_error", retryable: true });
  });

  it("times out a body that stalls after the headers", async () => {
    const stalled = ((_url: string, init?: RequestInit) => {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          init?.signal?.addEventListener("abort", () => controller.error(new Error("aborted")));
        },
      });
      return Promise.resolve(new Response(stream, { status: 200 }));
    }) as unknown as typeof fetch;
    await expect(
      fetchJwks("https://example.com/jwks.json", {
        fetchImpl: stalled,
        timeoutSeconds: 0.01,
        maxRetries: 0,
      }),
    ).rejects.toMatchObject({ code: "jwks_fetch_transport_error", retryable: true });
  });
});
