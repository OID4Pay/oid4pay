// A merchant world for order-bound payment tests.
//
// It plays every party an order-bound payment touches besides the AS:
//
//   - the store catalog at /.well-known/oid4ac-catalog (its items carry
//     an absolute `offer_url`),
//   - one RFC 9421 signed per-order offer per catalog item, signed live
//     with a fresh ML-DSA-65 merchant key, alg="ml-dsa-65" (signatures
//     live 300 s, so a fixed fixture would expire),
//   - the OID4Pay directory row of the merchant (verified, with its
//     jwks_url and payment_api_base) and the merchant JWKS (the AKP
//     signing key next to an X25519 encryption key, which the agent
//     skips),
//   - the merchant payment API: POST {base}/oid4ac/nonce and
//     POST {base}/oid4ac/payment.
//
// Every other request goes to the fallback fetch (the fake AS).

import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";

import { canonicalJsonBytes } from "../src/lib/canonicalJson.js";
import type { Catalog, CatalogItem } from "../src/lib/catalog.js";
import {
  generateKeyPair as generateMlDsaKeyPair,
  publicJwk,
  sign as mlDsaSign,
} from "../src/lib/mldsa.js";
import {
  buildServer,
  __setOid4PayFetchForTest,
  type ServerOptions,
} from "../src/server/index.js";
import {
  __clearPendingApprovalsForTest,
  loadOrCreateKeys,
  writeRegistration,
} from "../src/server/state.js";

import { buildFakeAs, type FakeAsConfig } from "./fakeAs.js";

export const WORLD_STORE_URL = "https://shop.example.com";
export const WORLD_MERCHANT = "https://shop.example.com";
export const WORLD_PAYMENT_API_BASE = "https://shop.example.com/agent/store-1";
export const WORLD_CATALOG_URL = `${WORLD_STORE_URL}/.well-known/oid4ac-catalog`;
const DIRECTORY_URL = "https://discover.oid4pay.com/merchants";
const JWKS_URL = `${WORLD_MERCHANT}/.well-known/jwks.json`;
const OFFER_PREFIX = `${WORLD_STORE_URL}/oid4ac/offer/`;
const KEY_ID = "merchant-kid-1";

export interface WorldResponse {
  status: number;
  body: unknown;
}

export interface WorldCall {
  url: string;
  body: Record<string, unknown>;
  headers: Record<string, string>;
}

export interface OfferOverride {
  total_minor?: number;
  currency?: string;
  sku?: string;
}

export interface OrderWorld {
  /** Requests the merchant payment API received. */
  nonceCalls: WorldCall[];
  paymentCalls: WorldCall[];
  /** Per-order offer URLs fetched. */
  offerFetches: string[];
  /** Catalog to serve; items gain an absolute offer_url. */
  setCatalog(catalog: Catalog): void;
  /** Serve a non-200 catalog answer instead. */
  setCatalogResponse(response: WorldResponse): void;
  /** Change the signed offer served for one catalog SKU. */
  overrideOffer(sku: string, override: OfferOverride): void;
  /** The answer of POST {base}/oid4ac/payment. */
  setPaymentResponse(response: WorldResponse): void;
  /** The answer of POST {base}/oid4ac/nonce. */
  setNonceResponse(response: WorldResponse): void;
  offerUrl(sku: string): string;
  /** The signed offer body the world serves for a SKU. */
  offerBody(sku: string): Record<string, unknown>;
  /** A dispatching fetch; unknown URLs go to `fallback`. */
  fetchFor(fallback: typeof fetch): typeof fetch;
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(typeof body === "string" ? body : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function headerMap(init?: RequestInit): Record<string, string> {
  const out: Record<string, string> = {};
  const h = init?.headers;
  if (h instanceof Headers) {
    h.forEach((v, k) => (out[k.toLowerCase()] = v));
  } else if (Array.isArray(h)) {
    for (const [k, v] of h) out[k.toLowerCase()] = v;
  } else if (h !== undefined && h !== null) {
    for (const [k, v] of Object.entries(h as Record<string, string>)) {
      out[k.toLowerCase()] = v;
    }
  }
  return out;
}

function signedOfferResponse(
  targetUri: string,
  body: Record<string, unknown>,
  secretKey: Uint8Array,
): Response {
  const bytes = canonicalJsonBytes(body);
  const contentType = "application/json";
  const contentDigest = `sha-256=:${createHash("sha256").update(bytes).digest("base64")}:`;
  const created = Math.floor(Date.now() / 1000) - 1;
  const expires = created + 300;
  const paramsText =
    `("@method" "@target-uri" "@authority" "content-type" "content-digest")` +
    `;created=${created};expires=${expires};keyid="${KEY_ID}";alg="ml-dsa-65"` +
    `;nonce="${randomBytes(12).toString("base64url")}"`;
  const signatureBase = [
    `"@method": GET`,
    `"@target-uri": ${targetUri}`,
    `"@authority": ${new URL(targetUri).host.toLowerCase()}`,
    `"content-type": ${contentType}`,
    `"content-digest": ${contentDigest}`,
    `"@signature-params": ${paramsText}`,
  ].join("\n");
  // Pure ML-DSA-65, empty context, over the signature base; sf-binary
  // is the padded standard base64 of the 3309 bytes.
  const signature = Buffer.from(
    mlDsaSign(Buffer.from(signatureBase, "utf-8"), secretKey),
  ).toString("base64");
  return new Response(bytes.toString("utf-8"), {
    status: 200,
    headers: {
      "content-type": contentType,
      "content-digest": contentDigest,
      "signature-input": `sig1=${paramsText}`,
      signature: `sig1=:${signature}:`,
    },
  });
}

export function buildOrderWorld(): OrderWorld {
  const merchantKey = generateMlDsaKeyPair(KEY_ID);
  const jwk = publicJwk(merchantKey, "sig");
  const encJwk = {
    ...generateKeyPairSync("x25519").publicKey.export({ format: "jwk" }),
    use: "enc",
    kid: "merchant-enc-1",
  };
  let catalog: Catalog = { merchant_id: "world-store", items: [] };
  let catalogResponse: WorldResponse | undefined;
  const overrides = new Map<string, OfferOverride>();
  let paymentResponse: WorldResponse = {
    status: 200,
    body: {
      order_id: "order-world-1",
      settlement: { id: "set-world-1", status: "succeeded" },
      receipt: "eyJhbGciOiJNTC1EU0EtNjUifQ.eyJvcmRlciI6MX0.c2ln",
    },
  };
  let nonceResponse: WorldResponse | undefined;
  let nonceCounter = 0;

  const world: OrderWorld = {
    nonceCalls: [],
    paymentCalls: [],
    offerFetches: [],
    setCatalog(next) {
      catalog = next;
      catalogResponse = undefined;
    },
    setCatalogResponse(response) {
      catalogResponse = response;
    },
    overrideOffer(sku, override) {
      overrides.set(sku, override);
    },
    setPaymentResponse(response) {
      paymentResponse = response;
    },
    setNonceResponse(response) {
      nonceResponse = response;
    },
    offerUrl(sku) {
      return `${OFFER_PREFIX}${encodeURIComponent(sku)}`;
    },
    offerBody(sku) {
      const item = catalog.items.find((i) => i.sku === sku);
      const override = overrides.get(sku) ?? {};
      const unit = override.total_minor ?? item?.amount_minor ?? 100;
      return {
        offer_id: `ORD-${sku}`,
        merchant: WORLD_MERCHANT,
        total_minor: unit,
        currency: override.currency ?? item?.currency?.toUpperCase() ?? "EUR",
        line_items: [
          {
            sku: override.sku ?? sku,
            title: item?.name ?? sku,
            quantity: 1,
            unit_minor: unit,
          },
        ],
        valid_until: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
      };
    },
    fetchFor(fallback) {
      return (async (
        input: RequestInfo | URL,
        init?: RequestInit,
      ): Promise<Response> => {
        const url =
          input instanceof URL
            ? input.toString()
            : typeof input === "string"
              ? input
              : (input as Request).url;
        if (url === WORLD_CATALOG_URL) {
          if (catalogResponse !== undefined) {
            return jsonResponse(catalogResponse.status, catalogResponse.body);
          }
          return jsonResponse(200, {
            ...catalog,
            items: catalog.items.map((item: CatalogItem) => ({
              ...item,
              offer_url: item.offer_url ?? world.offerUrl(item.sku),
            })),
          });
        }
        if (url.startsWith(OFFER_PREFIX)) {
          world.offerFetches.push(url);
          const sku = decodeURIComponent(url.slice(OFFER_PREFIX.length));
          return signedOfferResponse(url, world.offerBody(sku), merchantKey.secretKey);
        }
        if (url.startsWith(`${DIRECTORY_URL}?`)) {
          const audience = new URL(url).searchParams.get("merchant_audience");
          const rows =
            audience === WORLD_MERCHANT
              ? [
                  {
                    id: "world-merchant",
                    merchant_audience: WORLD_MERCHANT,
                    catalog_url: WORLD_CATALOG_URL,
                    jwks_url: JWKS_URL,
                    contact_email: "ops@shop.example.com",
                    business_name: "World Store",
                    kvk_number: "00000000",
                    country: "NL",
                    accepts_currency: ["EUR"],
                    accepts_rail: ["card"],
                    verification_status: "verified",
                    payment_api_base: WORLD_PAYMENT_API_BASE,
                    created_at: "2026-10-01T00:00:00Z",
                  },
                ]
              : [];
          return jsonResponse(200, {
            merchants: rows,
            total: rows.length,
            page: 1,
            page_size: 1,
          });
        }
        if (url === JWKS_URL) {
          return jsonResponse(200, { keys: [encJwk, jwk] });
        }
        if (url === `${WORLD_PAYMENT_API_BASE}/oid4ac/nonce`) {
          world.nonceCalls.push({
            url,
            body: JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>,
            headers: headerMap(init),
          });
          if (nonceResponse !== undefined) {
            return jsonResponse(nonceResponse.status, nonceResponse.body);
          }
          nonceCounter += 1;
          return jsonResponse(200, {
            nonce: `world-nonce-${nonceCounter}`,
            ttl_seconds: 300,
          });
        }
        if (url === `${WORLD_PAYMENT_API_BASE}/oid4ac/payment`) {
          world.paymentCalls.push({
            url,
            body: JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>,
            headers: headerMap(init),
          });
          return jsonResponse(paymentResponse.status, paymentResponse.body);
        }
        return fallback(input, init);
      }) as typeof fetch;
    },
  };
  return world;
}

// ---------------------------------------------------------------------------
// The MCP server wired to the fake AS and the merchant world
// ---------------------------------------------------------------------------

export const WORLD_AS_URL = "https://as.oid4pay.com";
export const WORLD_REDIRECT_URI = "https://agent.oid4pay.local/oid4ac/callback";

export interface ToolReply {
  isError: boolean;
  text: string;
  json(): Record<string, unknown>;
}

export interface McpWorld {
  world: OrderWorld;
  as: Awaited<ReturnType<typeof buildFakeAs>>;
  callTool(name: string, args: Record<string, unknown>): Promise<ToolReply>;
  /** Number of PAR requests the AS received. */
  parCount(): number;
  close(): Promise<void>;
}

export interface McpWorldOptions {
  /** Write the registration record (default true); false = a fresh agent. */
  registered?: boolean;
  /** Options handed to buildServer. */
  server?: ServerOptions;
  fake?: Partial<FakeAsConfig>;
  /**
   * Answer an AS request in place of the fake AS (return undefined to
   * let the fake answer). Receives the request path and a `forward`
   * that fetches the fake AS answer, for a test that rewrites it.
   */
  interceptAs?: (
    path: string,
    forward: () => Promise<Response>,
  ) => Response | Promise<Response> | undefined;
}

/**
 * A registered agent in a temp data dir, the MCP server on an in-memory
 * transport, the fake AS and the merchant world behind one dispatching
 * fetch. close() restores the global fetch and the environment.
 */
export async function startMcpWorld(
  options: McpWorldOptions = {},
): Promise<McpWorld> {
  const dir = await mkdtemp(join(tmpdir(), "oid4pay-mcp-world-"));
  const previousDir = process.env.OID4PAY_MCP_DATA_DIR;
  process.env.OID4PAY_MCP_DATA_DIR = dir;
  await loadOrCreateKeys();
  if (options.registered !== false) {
    await writeRegistration({
      client_id: "client-world",
      as_url: WORLD_AS_URL,
      registered_at: Math.floor(Date.now() / 1000),
    });
  }
  const as = await buildFakeAs({ asUrl: WORLD_AS_URL, ...options.fake });
  const asFetch = (async (
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response> => {
    if (options.interceptAs !== undefined) {
      const url =
        input instanceof URL
          ? input.toString()
          : typeof input === "string"
            ? input
            : (input as Request).url;
      const answer = await options.interceptAs(new URL(url).pathname, () =>
        as.fetchImpl(input, init),
      );
      if (answer !== undefined) {
        return answer;
      }
    }
    return as.fetchImpl(input, init);
  }) as typeof fetch;
  const world = buildOrderWorld();
  const dispatch = world.fetchFor(asFetch);
  const originalFetch = globalThis.fetch;
  globalThis.fetch = dispatch;
  __setOid4PayFetchForTest(dispatch);
  const server = buildServer(options.server);
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test-client", version: "0.0.0" });
  await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);
  return {
    world,
    as,
    async callTool(name, args) {
      const reply = await client.callTool({ name, arguments: args });
      const content = reply.content as Array<{ type: string; text: string }>;
      const text = content[0]?.text ?? "";
      return {
        isError: reply.isError === true,
        text,
        json: () => JSON.parse(text) as Record<string, unknown>,
      };
    },
    parCount: () =>
      as.state.events.filter((e) => e.url.endsWith("/oauth/par")).length,
    async close() {
      await client.close();
      await server.close();
      globalThis.fetch = originalFetch;
      __setOid4PayFetchForTest(null);
      __clearPendingApprovalsForTest();
      if (previousDir === undefined) {
        delete process.env.OID4PAY_MCP_DATA_DIR;
      } else {
        process.env.OID4PAY_MCP_DATA_DIR = previousDir;
      }
      await rm(dir, { recursive: true, force: true });
    },
  };
}
