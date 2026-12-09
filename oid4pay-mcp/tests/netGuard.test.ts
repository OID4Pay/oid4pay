// The outbound network policy: https only, no private or loopback hosts,
// no redirects, bounded response bodies.

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  ALLOW_LOOPBACK_HTTP_ENV,
  APPROVE_ORIGINS_ENV,
  MAX_RESPONSE_BYTES,
  NetworkPolicyError,
  __setResolverForTest,
  assertPublicHost,
  checkApproveUrl,
  guardedFetch,
  isLoopbackHost,
  nonPublicReason,
  readJsonCapped,
  readTextCapped,
  requireHttps,
} from "../src/lib/netGuard.js";

afterEach(() => {
  delete process.env[ALLOW_LOOPBACK_HTTP_ENV];
  delete process.env[APPROVE_ORIGINS_ENV];
  vi.unstubAllGlobals();
});

describe("requireHttps", () => {
  it("accepts https and returns the parsed URL", () => {
    expect(requireHttps("https://as.oid4pay.com/x", "u").host).toBe(
      "as.oid4pay.com",
    );
  });

  it.each([
    "http://as.oid4pay.com",
    "http://127.0.0.1:8080",
    "http://localhost:3000",
    "ftp://as.oid4pay.com",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "not a url",
    "https://user:pw@as.oid4pay.com",
  ])("refuses %s by default", (url) => {
    expect(() => requireHttps(url, "the url")).toThrow(NetworkPolicyError);
  });

  it("names the value in the error", () => {
    expect(() => requireHttps("http://a.example", "merchant_base_api")).toThrow(
      /merchant_base_api must be an https URL/,
    );
  });

  it("allows http only for a loopback host and only behind the test-only flag", () => {
    process.env[ALLOW_LOOPBACK_HTTP_ENV] = "1";
    expect(requireHttps("http://127.0.0.1:8080/x", "u").port).toBe("8080");
    expect(requireHttps("http://localhost:3000", "u").hostname).toBe("localhost");
    expect(requireHttps("http://[::1]:3000", "u").hostname).toBe("[::1]");
    // A non-loopback host stays https-only with the flag set.
    expect(() => requireHttps("http://as.oid4pay.com", "u")).toThrow(
      /must be an https URL/,
    );
    expect(() => requireHttps("http://10.0.0.5", "u")).toThrow(/https/);
  });

  it("is off unless the flag is exactly 1 or true", () => {
    process.env[ALLOW_LOOPBACK_HTTP_ENV] = "yes";
    expect(() => requireHttps("http://127.0.0.1", "u")).toThrow(/https/);
    process.env[ALLOW_LOOPBACK_HTTP_ENV] = "";
    expect(() => requireHttps("http://127.0.0.1", "u")).toThrow(/https/);
  });
});

describe("address classification", () => {
  it.each([
    ["127.0.0.1", /loopback/],
    ["127.255.0.9", /loopback/],
    ["10.1.2.3", /private/],
    ["172.16.0.1", /private/],
    ["172.31.255.255", /private/],
    ["192.168.1.1", /private/],
    ["169.254.169.254", /link-local/],
    ["0.0.0.0", /unspecified/],
    ["100.64.0.1", /shared/],
    ["224.0.0.1", /multicast/],
    ["255.255.255.255", /reserved/],
    ["::1", /loopback/],
    ["::", /unspecified/],
    ["fe80::1", /link-local/],
    ["fc00::1", /unique local/],
    ["fd12:3456:789a::1", /unique local/],
    ["ff02::1", /multicast/],
    ["::ffff:127.0.0.1", /loopback/],
    ["::ffff:7f00:1", /loopback/],
    ["::ffff:10.0.0.1", /private/],
    ["64:ff9b::a00:1", /private/],
    ["2001:db8::1", /documentation/],
  ])("%s is not public", (ip, reason) => {
    expect(nonPublicReason(ip)).toMatch(reason);
  });

  it.each([
    "8.8.8.8",
    "93.184.216.34",
    "172.32.0.1",
    "172.15.255.255",
    "1.1.1.1",
    "2606:4700:4700::1111",
    "::ffff:8.8.8.8",
  ])("%s is public", (ip) => {
    expect(nonPublicReason(ip)).toBeUndefined();
  });

  it("recognises loopback host names", () => {
    expect(isLoopbackHost("localhost")).toBe(true);
    expect(isLoopbackHost("app.localhost")).toBe(true);
    expect(isLoopbackHost("127.0.0.1")).toBe(true);
    expect(isLoopbackHost("[::1]")).toBe(true);
    expect(isLoopbackHost("shop.example.com")).toBe(false);
    expect(isLoopbackHost("10.0.0.1")).toBe(false);
  });
});

describe("assertPublicHost (DNS lookup before connecting)", () => {
  beforeEach(() => {
    __setResolverForTest(async () => ["93.184.216.34"]);
  });

  const url = (u: string): URL => new URL(u);

  it("passes a host that resolves to public addresses", async () => {
    await expect(
      assertPublicHost(url("https://shop.example.com/x"), "u"),
    ).resolves.toBeUndefined();
  });

  it("refuses a name that resolves to a private address", async () => {
    __setResolverForTest(async () => ["10.0.0.7"]);
    await expect(
      assertPublicHost(url("https://internal.example.com"), "offer_url"),
    ).rejects.toThrow(/offer_url resolves to a non-public address \(10\.0\.0\.7/);
  });

  it("refuses when any one answer is private (split answers)", async () => {
    __setResolverForTest(async () => ["93.184.216.34", "169.254.169.254"]);
    await expect(
      assertPublicHost(url("https://mixed.example.com"), "u"),
    ).rejects.toThrow(/169\.254\.169\.254/);
  });

  it("refuses a name that does not resolve", async () => {
    __setResolverForTest(async () => {
      throw new Error("ENOTFOUND");
    });
    await expect(
      assertPublicHost(url("https://nowhere.example.com"), "u"),
    ).rejects.toThrow(/cannot resolve/);
    __setResolverForTest(async () => []);
    await expect(
      assertPublicHost(url("https://empty.example.com"), "u"),
    ).rejects.toThrow(/did not resolve/);
  });

  it.each([
    "https://127.0.0.1/",
    "https://127.1/",
    "https://2130706433/",
    "https://0x7f.0.0.1/",
    "https://10.0.0.1/",
    "https://192.168.0.10:8443/",
    "https://169.254.169.254/latest/meta-data",
    "https://[::1]/",
    "https://[fd00::1]/",
    "https://[::ffff:127.0.0.1]/",
    "https://0.0.0.0/",
    "https://localhost/",
    "https://api.localhost/",
  ])("refuses the literal host in %s without a lookup", async (u) => {
    let lookups = 0;
    __setResolverForTest(async () => {
      lookups += 1;
      return ["93.184.216.34"];
    });
    await expect(assertPublicHost(url(u), "u")).rejects.toThrow(
      NetworkPolicyError,
    );
    expect(lookups).toBe(0);
  });

  it("lets loopback through only behind the test-only flag", async () => {
    process.env[ALLOW_LOOPBACK_HTTP_ENV] = "1";
    await expect(
      assertPublicHost(url("http://127.0.0.1:9000"), "u"),
    ).resolves.toBeUndefined();
    await expect(
      assertPublicHost(url("http://localhost:9000"), "u"),
    ).resolves.toBeUndefined();
    // Private ranges stay refused even then.
    await expect(
      assertPublicHost(url("https://10.0.0.1"), "u"),
    ).rejects.toThrow(/non-public/);
  });
});

describe("guardedFetch", () => {
  beforeEach(() => {
    __setResolverForTest(async () => ["93.184.216.34"]);
  });

  function okFetch(): { impl: typeof fetch; calls: Array<[string, RequestInit]> } {
    const calls: Array<[string, RequestInit]> = [];
    const impl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push([String(input), init ?? {}]);
      return new Response("{}", { status: 200 });
    }) as typeof fetch;
    return { impl, calls };
  }

  it("refuses a non-https URL before any request", async () => {
    const { impl, calls } = okFetch();
    await expect(
      guardedFetch(impl, "http://shop.example.com/x", {}, { what: "store_url" }),
    ).rejects.toThrow(/store_url must be an https URL/);
    expect(calls).toHaveLength(0);
  });

  it("sets redirect: error by default and keeps an explicit choice", async () => {
    const { impl, calls } = okFetch();
    await guardedFetch(impl, "https://as.oid4pay.com/a");
    await guardedFetch(impl, "https://as.oid4pay.com/b", { redirect: "manual" });
    expect(calls[0]![1].redirect).toBe("error");
    expect(calls[1]![1].redirect).toBe("manual");
  });

  it("resolves the host and refuses a private answer before the runtime fetch is called", async () => {
    const spy = vi.fn(async () => new Response("{}"));
    vi.stubGlobal("fetch", spy);
    __setResolverForTest(async () => ["192.168.1.20"]);
    await expect(
      guardedFetch(
        undefined,
        "https://rebind.example.com/offer",
        {},
        { what: "offer_url", publicOnly: true },
      ),
    ).rejects.toThrow(/non-public address/);
    expect(spy).not.toHaveBeenCalled();
  });

  it("calls the runtime fetch for a public host", async () => {
    const spy = vi.fn(async () => new Response("{}"));
    vi.stubGlobal("fetch", spy);
    await guardedFetch(
      undefined,
      "https://shop.example.com/offer",
      {},
      { publicOnly: true },
    );
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it("refuses an IP-literal private host even when a fetch is injected", async () => {
    const { impl, calls } = okFetch();
    await expect(
      guardedFetch(impl, "https://169.254.169.254/", {}, { publicOnly: true }),
    ).rejects.toThrow(/non-public/);
    expect(calls).toHaveLength(0);
  });

  it("resolves the host before an injected fetch is called, too", async () => {
    const { impl, calls } = okFetch();
    __setResolverForTest(async () => ["10.9.9.9"]);
    await expect(
      guardedFetch(impl, "https://rebind.example.com/", {}, { publicOnly: true }),
    ).rejects.toThrow(/non-public address \(10\.9\.9\.9/);
    expect(calls).toHaveLength(0);
  });

  it("does not apply the address policy to a URL the operator chose (publicOnly off)", async () => {
    const { impl, calls } = okFetch();
    await guardedFetch(impl, "https://10.1.1.1/", {});
    expect(calls).toHaveLength(1);
  });
});

describe("response body cap", () => {
  it("reads a body under the cap", async () => {
    const res = new Response(JSON.stringify({ a: 1 }));
    expect(await readJsonCapped(res)).toEqual({ a: 1 });
  });

  it("refuses a body over 1 MiB while streaming", async () => {
    const chunk = new Uint8Array(64 * 1024).fill(97);
    let sent = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (sent > MAX_RESPONSE_BYTES + chunk.length) {
          controller.close();
          return;
        }
        sent += chunk.length;
        controller.enqueue(chunk);
      },
    });
    await expect(readTextCapped(new Response(stream))).rejects.toThrow(
      /exceeds the 1048576 byte limit/,
    );
    // The reader stopped early instead of draining the whole stream.
    expect(sent).toBeLessThanOrEqual(MAX_RESPONSE_BYTES + 2 * chunk.length);
  });

  it("refuses at once when content-length declares more than the cap", async () => {
    const res = new Response("{}", {
      headers: { "content-length": String(MAX_RESPONSE_BYTES + 1) },
    });
    await expect(readTextCapped(res)).rejects.toThrow(/exceeds/);
  });

  it("accepts a body of exactly the cap", async () => {
    const res = new Response("a".repeat(MAX_RESPONSE_BYTES));
    expect((await readTextCapped(res)).length).toBe(MAX_RESPONSE_BYTES);
  });
});

describe("checkApproveUrl", () => {
  const AS = "https://as.oid4pay.com";

  it("accepts the AS origin and the hosted wallet portal", () => {
    expect(checkApproveUrl(`${AS}/approve?x=1`, AS)).toBe(`${AS}/approve?x=1`);
    expect(
      checkApproveUrl("https://wallet.oid4pay.com/approve?a=1", AS),
    ).toBe("https://wallet.oid4pay.com/approve?a=1");
  });

  it.each([
    "https://evil.example/approve",
    "https://as.oid4pay.com.evil.example/approve",
    "https://wallet.oid4pay.com@evil.example/approve",
    "http://wallet.oid4pay.com/approve",
    "https://as.oid4pay.com:8443/approve",
    "javascript:alert(1)",
    "https://sub.wallet.oid4pay.com/approve",
  ])("refuses %s", (u) => {
    expect(() => checkApproveUrl(u, AS)).toThrow(NetworkPolicyError);
  });

  it("limits another AS to its own origin unless the operator lists a wallet origin", () => {
    const other = "https://as.example.org";
    expect(() =>
      checkApproveUrl("https://wallet.oid4pay.com/approve", other),
    ).toThrow(/not on the registered Authorization Server origin/);
    process.env[APPROVE_ORIGINS_ENV] = "https://wallet.example.org";
    expect(checkApproveUrl("https://wallet.example.org/a", other)).toBe(
      "https://wallet.example.org/a",
    );
  });
});
