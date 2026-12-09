/**
 * JWKS resolution for the OID4Pay merchant SDK (Node).
 *
 * The AS publishes a JWKS at `/oauth/jwks.json`. The SDK fetches the
 * document on first use, caches it in memory per process, and looks
 * up keys by `kid`. A `kid` miss triggers a single re-fetch; a
 * still-missing key is refused.
 *
 * The fetch retries with exponential backoff + jitter on 5xx
 * responses and transport errors (max 3 retries, base 100ms, max 5s).
 * 4xx responses and redirects surface immediately; a redirect is never
 * followed. The fetch surfaces a
 * `NetworkError` on failure (not a generic `Error`) so the caller
 * can branch on `err.code` / `err.retryable`.
 *
 * Every fetch is https only (http is allowed for localhost, 127.0.0.1
 * and ::1, for local development), the response body is capped at 1 MiB,
 * and the timeout covers the body read as well as the response headers.
 */

import { NetworkError } from "./errors.js";
import type { JWKSet } from "./jwk.js";
import { NoopObserver, type Observer } from "./observability.js";

/**
 * JWKS cache lifetime, in seconds: the default and the ceiling. A response
 * without Cache-Control is cached this long, one with a shorter max-age for
 * that long, and one marked no-store not at all. Longer values are clamped.
 */
export const DEFAULT_JWKS_TTL_SECONDS = 300;
export const DEFAULT_FETCH_TIMEOUT_SECONDS = 5;
export const DEFAULT_MAX_RETRIES = 3;
export const DEFAULT_RETRY_BASE_MS = 100;
export const DEFAULT_RETRY_MAX_MS = 5000;
/** A JWKS larger than this is refused. */
export const MAX_JWKS_BYTES = 1024 * 1024;

const LOCAL_HOSTS: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

/**
 * Refuse a JWKS URL that is not https, other than http on a loopback
 * host. Throws a non-retryable `NetworkError`.
 */
export function assertJwksUrl(jwksUrl: string): void {
  let url: URL;
  try {
    url = new URL(jwksUrl);
  } catch {
    throw new NetworkError({
      code: "jwks_url_invalid",
      message: `JWKS URL ${JSON.stringify(jwksUrl)} is not a valid URL`,
      retryable: false,
    });
  }
  if (url.protocol === "https:") {
    return;
  }
  if (url.protocol === "http:" && LOCAL_HOSTS.has(url.hostname)) {
    return;
  }
  throw new NetworkError({
    code: "jwks_url_insecure",
    message: `JWKS URL ${JSON.stringify(jwksUrl)} must use https (http is allowed only for localhost, 127.0.0.1 and ::1)`,
    retryable: false,
  });
}

/** What the cache reads from a response besides the document. */
interface FetchMeta {
  /** Cache-Control max-age in seconds, capped at DEFAULT_JWKS_TTL_SECONDS. */
  maxAge: number | null;
  noStore: boolean;
}

/** Read max-age and no-store from a Cache-Control header value. */
export function parseCacheControl(header: string | null): FetchMeta {
  let maxAge: number | null = null;
  let noStore = false;
  for (const raw of (header ?? "").split(",")) {
    const directive = raw.trim().toLowerCase();
    if (directive === "no-store") {
      noStore = true;
    } else if (directive.startsWith("max-age=")) {
      const value = directive.slice("max-age=".length).replace(/^"|"$/g, "");
      if (/^[0-9]+$/.test(value)) {
        maxAge = Math.min(Number(value), DEFAULT_JWKS_TTL_SECONDS);
      }
    }
  }
  return { maxAge, noStore };
}

function tooLarge(jwksUrl: string): NetworkError {
  return new NetworkError({
    code: "jwks_body_too_large",
    message: `JWKS body for ${jwksUrl} exceeds ${MAX_JWKS_BYTES} bytes`,
    retryable: false,
  });
}

/** Read a response body as text, refusing more than MAX_JWKS_BYTES. */
async function readCappedText(response: Response, jwksUrl: string): Promise<string> {
  const declared = response.headers.get("content-length");
  if (declared !== null) {
    const length = Number(declared);
    if (Number.isFinite(length) && length > MAX_JWKS_BYTES) {
      await response.body?.cancel().catch(() => undefined);
      throw tooLarge(jwksUrl);
    }
  }
  if (response.body === null) {
    return "";
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    total += value.byteLength;
    if (total > MAX_JWKS_BYTES) {
      await reader.cancel().catch(() => undefined);
      throw tooLarge(jwksUrl);
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

export interface FetchJwksOptions {
  timeoutSeconds?: number;
  fetchImpl?: typeof fetch;
  maxRetries?: number;
  baseMs?: number;
  maxMs?: number;
  sleep?: (ms: number) => Promise<void>;
  observer?: Observer;
}

function computeBackoffMs(attempt: number, baseMs: number, maxMs: number): number {
  const exp = Math.min(baseMs * 2 ** attempt, maxMs);
  return Math.floor(Math.random() * (exp + 1));
}

const defaultSleep = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms));

export async function fetchJwks(
  jwksUrl: string,
  options: FetchJwksOptions = {},
): Promise<JWKSet> {
  return (await fetchJwksWithMeta(jwksUrl, options)).jwks;
}

async function fetchJwksWithMeta(
  jwksUrl: string,
  options: FetchJwksOptions,
): Promise<{ jwks: JWKSet; meta: FetchMeta }> {
  const timeoutSeconds =
    options.timeoutSeconds ?? DEFAULT_FETCH_TIMEOUT_SECONDS;
  const fetchImpl = options.fetchImpl ?? fetch;
  const maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
  const baseMs = options.baseMs ?? DEFAULT_RETRY_BASE_MS;
  const maxMs = options.maxMs ?? DEFAULT_RETRY_MAX_MS;
  const sleep = options.sleep ?? defaultSleep;
  const observer = options.observer ?? new NoopObserver();

  assertJwksUrl(jwksUrl);

  let lastErr: NetworkError | null = null;
  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    if (attempt > 0) {
      const delayMs = computeBackoffMs(attempt - 1, baseMs, maxMs);
      observer.onJwksRetry(jwksUrl, attempt, delayMs);
      await sleep(delayMs);
    }
    const controller = new AbortController();
    const timeoutHandle = setTimeout(
      () => controller.abort(),
      timeoutSeconds * 1000,
    );
    let payload: unknown;
    let meta: FetchMeta;
    try {
      let response: Response;
      try {
        observer.onJwksFetchStart(jwksUrl, attempt);
        response = await fetchImpl(jwksUrl, {
          method: "GET",
          signal: controller.signal,
          // A redirect is never followed. Node returns the 3xx response;
          // a browser-style fetch returns an opaque redirect.
          redirect: "manual",
        });
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        lastErr = new NetworkError({
          code: "jwks_fetch_transport_error",
          message: `JWKS fetch failed for ${jwksUrl}: ${message}`,
          retryable: true,
        });
        observer.onJwksFetchError(jwksUrl, attempt, lastErr.message);
        continue;
      }
      if (
        response.type === "opaqueredirect" ||
        (response.status >= 300 && response.status < 400)
      ) {
        await response.body?.cancel().catch(() => undefined);
        throw new NetworkError({
          code: "jwks_redirect_refused",
          message: `JWKS fetch for ${jwksUrl} answered with a redirect (HTTP ${response.status}); redirects are not followed`,
          retryable: false,
          statusCode: response.status === 0 ? undefined : response.status,
        });
      }
      if (response.status >= 500) {
        lastErr = new NetworkError({
          code: "jwks_fetch_5xx",
          message: `JWKS fetch returned HTTP ${response.status} for ${jwksUrl}`,
          retryable: true,
          statusCode: response.status,
        });
        observer.onJwksFetchError(jwksUrl, attempt, lastErr.message);
        continue;
      }
      if (!response.ok) {
        // 4xx: no retry.
        throw new NetworkError({
          code: "jwks_fetch_4xx",
          message: `JWKS fetch returned HTTP ${response.status} for ${jwksUrl}`,
          retryable: false,
          statusCode: response.status,
        });
      }
      meta = parseCacheControl(response.headers.get("cache-control"));
      let text: string;
      try {
        text = await readCappedText(response, jwksUrl);
      } catch (err) {
        if (err instanceof NetworkError) {
          throw err;
        }
        const message = err instanceof Error ? err.message : String(err);
        lastErr = new NetworkError({
          code: "jwks_fetch_transport_error",
          message: `JWKS body read failed for ${jwksUrl}: ${message}`,
          retryable: true,
        });
        observer.onJwksFetchError(jwksUrl, attempt, lastErr.message);
        continue;
      }
      try {
        payload = JSON.parse(text);
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        throw new NetworkError({
          code: "jwks_invalid_json",
          message: `JWKS body for ${jwksUrl} is not valid JSON: ${message}`,
          retryable: false,
        });
      }
    } finally {
      clearTimeout(timeoutHandle);
    }
    if (
      payload === null ||
      typeof payload !== "object" ||
      !Array.isArray((payload as { keys?: unknown }).keys)
    ) {
      throw new NetworkError({
        code: "jwks_invalid_shape",
        message: `JWKS body for ${jwksUrl} does not match {'keys': [...]} shape`,
        retryable: false,
      });
    }
    observer.onJwksFetchOk(jwksUrl, attempt);
    return { jwks: payload as JWKSet, meta };
  }
  if (lastErr !== null) {
    throw lastErr;
  }
  /* istanbul ignore next */
  throw new NetworkError({
    code: "jwks_fetch_unreachable",
    message: `JWKS fetch failed for ${jwksUrl}`,
    retryable: true,
  });
}

interface CacheEntry {
  expiresAt: number;
  jwks: JWKSet;
}

export interface JWKSCacheOptions {
  ttlSeconds?: number;
  timeoutSeconds?: number;
  fetchImpl?: typeof fetch;
  maxRetries?: number;
  observer?: Observer;
}

export class JWKSCache {
  private readonly ttlSeconds: number;
  private readonly timeoutSeconds: number;
  private readonly fetchImpl: typeof fetch;
  private readonly maxRetries: number;
  private readonly observer: Observer;
  private readonly entries: Map<string, CacheEntry> = new Map();
  private readonly inflight: Map<string, Promise<{ jwks: JWKSet; meta: FetchMeta }>> = new Map();

  constructor(options: JWKSCacheOptions = {}) {
    this.ttlSeconds = Math.min(
      options.ttlSeconds ?? DEFAULT_JWKS_TTL_SECONDS,
      DEFAULT_JWKS_TTL_SECONDS,
    );
    this.timeoutSeconds =
      options.timeoutSeconds ?? DEFAULT_FETCH_TIMEOUT_SECONDS;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
    this.observer = options.observer ?? new NoopObserver();
  }

  async get(
    jwksUrl: string,
    options: { forceRefresh?: boolean } = {},
  ): Promise<JWKSet> {
    const forceRefresh = options.forceRefresh ?? false;
    const now = Date.now() / 1000;
    const entry = this.entries.get(jwksUrl);
    if (entry && !forceRefresh && entry.expiresAt > now) {
      return entry.jwks;
    }
    let inflight = this.inflight.get(jwksUrl);
    if (inflight === undefined) {
      inflight = fetchJwksWithMeta(jwksUrl, {
        timeoutSeconds: this.timeoutSeconds,
        fetchImpl: this.fetchImpl,
        maxRetries: this.maxRetries,
        observer: this.observer,
      }).finally(() => {
        this.inflight.delete(jwksUrl);
      });
      this.inflight.set(jwksUrl, inflight);
    }
    const { jwks: fresh, meta } = await inflight;
    const ttl =
      meta.maxAge === null ? this.ttlSeconds : Math.min(this.ttlSeconds, meta.maxAge);
    if (meta.noStore || ttl <= 0) {
      this.entries.delete(jwksUrl);
    } else {
      this.entries.set(jwksUrl, {
        expiresAt: Date.now() / 1000 + ttl,
        jwks: fresh,
      });
    }
    return fresh;
  }

  invalidate(jwksUrl?: string): void {
    if (jwksUrl === undefined) {
      this.entries.clear();
      return;
    }
    this.entries.delete(jwksUrl);
  }
}
