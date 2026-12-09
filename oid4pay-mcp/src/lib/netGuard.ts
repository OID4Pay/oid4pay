// Outbound network policy of the MCP server.
//
// The model that drives the tools is untrusted: a prompt injection can
// make it name any URL. Every outbound request therefore goes through
// this module:
//
//   - requireHttps: every URL must be https. Plain http is allowed only
//     for a loopback host, and only while the test-only environment flag
//     OID4PAY_MCP_ALLOW_LOOPBACK_HTTP is set (it is off by default).
//   - assertPublicHost: a URL a caller or a merchant supplied must not
//     reach a loopback, link-local, private (RFC 1918 and ULA),
//     unspecified, multicast or otherwise reserved address. The host is
//     resolved with a DNS lookup before the connection is made and every
//     answer is checked.
//   - guardedFetch: runs both checks, refuses redirects, and hands the
//     request to the fetch implementation.
//   - readJsonCapped / readTextCapped: response bodies are read up to
//     1 MiB; a larger body is refused.
//
// The lookup happens before the connection, so the guard narrows the
// window for a rebinding answer but cannot close it: the runtime fetch
// resolves the name again when it connects.

import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

/** Test-only switch: allow http (and loopback hosts) for local servers. */
export const ALLOW_LOOPBACK_HTTP_ENV = "OID4PAY_MCP_ALLOW_LOOPBACK_HTTP";

/** The largest response body the MCP server reads. */
export const MAX_RESPONSE_BYTES = 1024 * 1024;

export class NetworkPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "NetworkPolicyError";
  }
}

function loopbackHttpAllowed(): boolean {
  const v = process.env[ALLOW_LOOPBACK_HTTP_ENV];
  return v === "1" || v === "true";
}

function bareHost(host: string): string {
  const h = host.toLowerCase();
  const unbracketed = h.startsWith("[") && h.endsWith("]") ? h.slice(1, -1) : h;
  return unbracketed.endsWith(".") ? unbracketed.slice(0, -1) : unbracketed;
}

/** True for localhost, *.localhost, 127.0.0.0/8 and ::1. */
export function isLoopbackHost(host: string): boolean {
  const h = bareHost(host);
  if (h === "localhost" || h.endsWith(".localhost")) {
    return true;
  }
  const kind = isIP(h);
  if (kind === 4) {
    return h.startsWith("127.");
  }
  if (kind === 6) {
    const groups = expandIpv6(h);
    if (groups === undefined) {
      return false;
    }
    const v4 = embeddedIpv4(groups);
    if (v4 !== undefined) {
      return v4[0] === 127;
    }
    return groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
  }
  return false;
}

/**
 * Parse a URL and require https. Plain http passes only for a loopback
 * host while OID4PAY_MCP_ALLOW_LOOPBACK_HTTP is set. Credentials in the
 * URL are refused. `what` names the value in the error message.
 */
export function requireHttps(url: string, what: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new NetworkPolicyError(`${what} is not a valid URL`);
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new NetworkPolicyError(`${what} must not carry credentials`);
  }
  if (parsed.protocol === "https:") {
    return parsed;
  }
  if (
    parsed.protocol === "http:" &&
    loopbackHttpAllowed() &&
    isLoopbackHost(parsed.hostname)
  ) {
    return parsed;
  }
  throw new NetworkPolicyError(`${what} must be an https URL`);
}

// ---------------------------------------------------------------------------
// Address classification
// ---------------------------------------------------------------------------

function parseIpv4(text: string): [number, number, number, number] | undefined {
  const parts = text.split(".");
  if (parts.length !== 4) {
    return undefined;
  }
  const out: number[] = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) {
      return undefined;
    }
    const n = Number(p);
    if (n > 255) {
      return undefined;
    }
    out.push(n);
  }
  return out as [number, number, number, number];
}

// Eight 16-bit groups of an IPv6 address, or undefined when it does not parse.
function expandIpv6(text: string): number[] | undefined {
  let t = text;
  const zone = t.indexOf("%");
  if (zone >= 0) {
    t = t.slice(0, zone);
  }
  // A dotted IPv4 tail stands for the last two groups.
  const lastColon = t.lastIndexOf(":");
  const tail = t.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseIpv4(tail);
    if (v4 === undefined) {
      return undefined;
    }
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    t = `${t.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = t.split("::");
  if (halves.length > 2) {
    return undefined;
  }
  const head = halves[0] === "" ? [] : (halves[0] ?? "").split(":");
  const rest =
    halves.length === 2 ? (halves[1] === "" ? [] : (halves[1] ?? "").split(":")) : [];
  let groups: string[];
  if (halves.length === 2) {
    const missing = 8 - head.length - rest.length;
    if (missing < 1) {
      return undefined;
    }
    groups = [...head, ...Array<string>(missing).fill("0"), ...rest];
  } else {
    groups = head;
  }
  if (groups.length !== 8) {
    return undefined;
  }
  const out: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) {
      return undefined;
    }
    out.push(parseInt(g, 16));
  }
  return out;
}

// The IPv4 address an IPv6 address embeds (IPv4-mapped, NAT64, or the
// deprecated IPv4-compatible form), if any.
function embeddedIpv4(
  g: number[],
): [number, number, number, number] | undefined {
  const quad = (hi: number, lo: number): [number, number, number, number] => [
    hi >> 8,
    hi & 255,
    lo >> 8,
    lo & 255,
  ];
  const zeros5 = g.slice(0, 5).every((x) => x === 0);
  // ::ffff:a.b.c.d (IPv4-mapped).
  if (zeros5 && g[5] === 0xffff) {
    return quad(g[6] as number, g[7] as number);
  }
  // ::a.b.c.d (IPv4-compatible); :: and ::1 are not embedded addresses.
  if (zeros5 && g[5] === 0 && !(g[6] === 0 && (g[7] as number) <= 1)) {
    return quad(g[6] as number, g[7] as number);
  }
  // 64:ff9b::/96 (NAT64).
  if (
    g[0] === 0x64 &&
    g[1] === 0xff9b &&
    g.slice(2, 6).every((x) => x === 0)
  ) {
    return quad(g[6] as number, g[7] as number);
  }
  return undefined;
}

function nonPublicIpv4(a: [number, number, number, number]): string | undefined {
  const [o1, o2, o3] = a;
  if (o1 === 0) return "unspecified (0.0.0.0/8)";
  if (o1 === 10) return "private (10.0.0.0/8)";
  if (o1 === 100 && o2 >= 64 && o2 <= 127) return "shared address space (100.64.0.0/10)";
  if (o1 === 127) return "loopback (127.0.0.0/8)";
  if (o1 === 169 && o2 === 254) return "link-local (169.254.0.0/16)";
  if (o1 === 172 && o2 >= 16 && o2 <= 31) return "private (172.16.0.0/12)";
  if (o1 === 192 && o2 === 0 && o3 === 0) return "reserved (192.0.0.0/24)";
  if (o1 === 192 && o2 === 0 && o3 === 2) return "documentation (192.0.2.0/24)";
  if (o1 === 192 && o2 === 168) return "private (192.168.0.0/16)";
  if (o1 === 198 && (o2 === 18 || o2 === 19)) return "benchmarking (198.18.0.0/15)";
  if (o1 === 198 && o2 === 51 && o3 === 100) return "documentation (198.51.100.0/24)";
  if (o1 === 203 && o2 === 0 && o3 === 113) return "documentation (203.0.113.0/24)";
  if (o1 >= 224) return "multicast or reserved (224.0.0.0/3)";
  return undefined;
}

/**
 * The reason an IP literal is not a public address, or undefined when it
 * is one. A text that is not an IP literal is reported as non-public.
 */
export function nonPublicReason(ip: string): string | undefined {
  const text = bareHost(ip);
  const kind = isIP(text);
  if (kind === 4) {
    const v4 = parseIpv4(text);
    return v4 === undefined ? "not an IPv4 address" : nonPublicIpv4(v4);
  }
  if (kind === 6) {
    const g = expandIpv6(text);
    if (g === undefined) {
      return "not an IPv6 address";
    }
    if (g.every((x) => x === 0)) return "unspecified (::)";
    if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return "loopback (::1)";
    const v4 = embeddedIpv4(g);
    if (v4 !== undefined) {
      const inner = nonPublicIpv4(v4);
      return inner === undefined ? undefined : `embedded IPv4 ${inner}`;
    }
    const first = g[0] as number;
    if ((first & 0xfe00) === 0xfc00) return "unique local (fc00::/7)";
    if ((first & 0xffc0) === 0xfe80) return "link-local (fe80::/10)";
    if ((first & 0xffc0) === 0xfec0) return "site-local (fec0::/10)";
    if ((first & 0xff00) === 0xff00) return "multicast (ff00::/8)";
    if (first === 0x2001 && g[1] === 0x0db8) return "documentation (2001:db8::/32)";
    if (first === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) {
      return "discard-only (100::/64)";
    }
    return undefined;
  }
  return "not an IP address";
}

type Resolver = (host: string) => Promise<string[]>;

async function systemResolver(host: string): Promise<string[]> {
  const answers = await lookup(host, { all: true, verbatim: true });
  return answers.map((a) => a.address);
}

let resolver: Resolver = systemResolver;

/** Test hook: replace the DNS lookup; pass null to restore the system one. */
export function __setResolverForTest(fn: Resolver | null): void {
  resolver = fn ?? systemResolver;
}

/**
 * Refuse a URL whose host is, or resolves to, a loopback, link-local,
 * private, unspecified or reserved address. Every address the lookup
 * returns must be public. With the test-only loopback flag set, loopback
 * addresses pass.
 */
export async function assertPublicHost(url: URL, what: string): Promise<void> {
  const host = bareHost(url.hostname);
  const allowLoopback = loopbackHttpAllowed();
  if (isIP(host) !== 0) {
    refuseIfNonPublic(host, host, what, allowLoopback);
    return;
  }
  if (isLoopbackHost(host)) {
    if (allowLoopback) {
      return;
    }
    throw new NetworkPolicyError(`${what} points at a loopback host (${host})`);
  }
  let addresses: string[];
  try {
    addresses = await resolver(host);
  } catch (err) {
    throw new NetworkPolicyError(
      `${what}: cannot resolve ${host}: ${(err as Error).message}`,
    );
  }
  if (addresses.length === 0) {
    throw new NetworkPolicyError(`${what}: ${host} did not resolve`);
  }
  for (const address of addresses) {
    refuseIfNonPublic(address, host, what, allowLoopback);
  }
}

function refuseIfNonPublic(
  address: string,
  host: string,
  what: string,
  allowLoopback: boolean,
): void {
  const reason = nonPublicReason(address);
  if (reason === undefined) {
    return;
  }
  if (allowLoopback && isLoopbackHost(address)) {
    return;
  }
  throw new NetworkPolicyError(
    `${what} resolves to a non-public address (${address}, ${reason}); refusing to connect to ${host}`,
  );
}

// ---------------------------------------------------------------------------
// approve_url
// ---------------------------------------------------------------------------

/** Extra https origins (comma separated) a self-hosted wallet portal uses. */
export const APPROVE_ORIGINS_ENV = "OID4PAY_MCP_APPROVE_ORIGINS";

// The hosted Authorization Server hands out approve links on its wallet
// portal, which is a different origin.
const HOSTED_APPROVE_ORIGINS: Record<string, string[]> = {
  "https://as.oid4pay.com": ["https://wallet.oid4pay.com"],
};

/**
 * Check that an approve_url the AS returned is https and on the origin of
 * the registered AS (or on the wallet portal origin that AS is known to
 * use, or an origin listed in OID4PAY_MCP_APPROVE_ORIGINS). The URL is
 * shown to the human, who opens it; an off-origin link is refused.
 * Returns the normalised URL.
 */
export function checkApproveUrl(approveUrl: string, asUrl: string): string {
  const parsed = requireHttps(approveUrl, "approve_url");
  const asOrigin = new URL(asUrl).origin;
  const allowed = new Set<string>([
    asOrigin,
    ...(HOSTED_APPROVE_ORIGINS[asOrigin] ?? []),
  ]);
  for (const entry of (process.env[APPROVE_ORIGINS_ENV] ?? "").split(",")) {
    const trimmed = entry.trim();
    if (trimmed.length > 0) {
      allowed.add(requireHttps(trimmed, APPROVE_ORIGINS_ENV).origin);
    }
  }
  if (!allowed.has(parsed.origin)) {
    throw new NetworkPolicyError(
      `approve_url is on ${parsed.origin}, not on the registered Authorization Server origin ${asOrigin}; refusing to hand it to the human`,
    );
  }
  return parsed.toString();
}

// ---------------------------------------------------------------------------
// guardedFetch and capped body readers
// ---------------------------------------------------------------------------

export interface GuardedFetchOptions {
  /** Names the URL in error messages. */
  what?: string;
  /**
   * The URL came from the model, a merchant or the directory: also refuse
   * non-public hosts. Left false for the registered Authorization Server,
   * which the operator chose.
   */
  publicOnly?: boolean;
}

/**
 * Send one request under the network policy. Requires https, refuses
 * redirects unless the caller asks otherwise, and, for `publicOnly`
 * URLs, resolves the host and checks every address first, whichever
 * fetch implementation sends the request.
 */
export async function guardedFetch(
  fetchImpl: typeof fetch | undefined,
  url: string,
  init: RequestInit = {},
  options: GuardedFetchOptions = {},
): Promise<Response> {
  const what = options.what ?? "request URL";
  const parsed = requireHttps(url, what);
  if (options.publicOnly === true) {
    await assertPublicHost(parsed, what);
  }
  const send = fetchImpl ?? globalThis.fetch;
  return send(parsed.toString(), { redirect: "error", ...init });
}

/** Read a response body as text, refusing more than `maxBytes` (1 MiB). */
export async function readTextCapped(
  res: Response,
  maxBytes: number = MAX_RESPONSE_BYTES,
): Promise<string> {
  const declared = res.headers.get("content-length");
  if (declared !== null && /^\d+$/.test(declared) && Number(declared) > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    throw new NetworkPolicyError(
      `response body of ${declared} bytes exceeds the ${maxBytes} byte limit`,
    );
  }
  if (res.body === null) {
    return "";
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new NetworkPolicyError(
        `response body exceeds the ${maxBytes} byte limit`,
      );
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf-8");
}

/** Read a response body as JSON under the 1 MiB cap. */
export async function readJsonCapped(
  res: Response,
  maxBytes: number = MAX_RESPONSE_BYTES,
): Promise<unknown> {
  return JSON.parse(await readTextCapped(res, maxBytes)) as unknown;
}
