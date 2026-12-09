// agent_browse_merchant verifies the merchant's catalog signature.
//
// The directory proxies the merchant's signed catalog page. The agent
// checks the in-body ML-DSA-65 RFC 9421 signature against the JWKS of the
// merchant's verified directory registration before the catalog reaches
// the model.

import { createHash, randomBytes } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";

import { canonicalJsonBytes } from "../src/lib/canonicalJson.js";
import {
  browseVerifiedMerchant,
  CatalogVerificationError,
} from "../src/lib/catalogVerify.js";
import { UnverifiedCatalogError } from "../src/lib/discovery.js";
import {
  generateKeyPair,
  publicJwk,
  sign as mlDsaSign,
} from "../src/lib/mldsa.js";
import { buildServer } from "../src/server/index.js";

const DIRECTORY = "https://discover.oid4pay.com";
const MERCHANT = "https://shop.example.com";
const CATALOG_URL = `${MERCHANT}/.well-known/oid4ac-catalog`;
const JWKS_URL = `${MERCHANT}/.well-known/jwks.json`;
const KEY_ID = "catalog-kid-1";
const MERCHANT_ID = "merchant-1";

const key = generateKeyPair(KEY_ID);
const otherKey = generateKeyPair(KEY_ID);

function iso(unix: number): string {
  return new Date(unix * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

// The merchant side: serve a page the way the merchant SDK does.
function signedCatalog(
  signer: typeof key,
  overrides: {
    now?: number;
    ttl?: number;
    catalogUrl?: string;
    merchant?: string;
  } = {},
): Record<string, unknown> {
  const now = overrides.now ?? Math.floor(Date.now() / 1000);
  const ttl = overrides.ttl ?? 300;
  const catalogUrl = overrides.catalogUrl ?? CATALOG_URL;
  const body: Record<string, unknown> = {
    "@context": "https://oid4pay.com/contexts/oid4ac-catalog/v1",
    "@type": "OID4ACCatalog",
    merchant: overrides.merchant ?? MERCHANT,
    version: "1.0",
    catalog_url: catalogUrl,
    generated_at: iso(now),
    expires_at: iso(now + ttl),
    page: { number: 1, size: 50, total_pages: 1, total_items: 1 },
    next: null,
    items: [
      {
        "@type": "Offer",
        sku: "mug",
        name: "Mug",
        amount_minor: 1499,
        currency: "EUR",
        in_stock: true,
        offer_url: "/offers/mug",
      },
    ],
  };
  const digest = `sha-256=:${createHash("sha256")
    .update(canonicalJsonBytes(body))
    .digest("base64")}:`;
  const params =
    `("@method" "@target-uri" "@authority" "content-type" "content-digest")` +
    `;keyid="${KEY_ID}";created=${now};expires=${now + ttl};alg="ml-dsa-65"` +
    `;nonce="${randomBytes(12).toString("base64url")}"`;
  const base = [
    `"@method": GET`,
    `"@target-uri": ${catalogUrl}`,
    `"@authority": ${new URL(catalogUrl).host}`,
    `"content-type": application/json`,
    `"content-digest": ${digest}`,
    `"@signature-params": ${params}`,
  ].join("\n");
  const signature = Buffer.from(
    mlDsaSign(Buffer.from(base, "utf-8"), signer.secretKey),
  ).toString("base64");
  return {
    ...body,
    content_digest: digest,
    signature_input: `catalog-sig=${params}`,
    signature: `catalog-sig=:${signature}:`,
  };
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function directoryFetch(options: {
  catalog: unknown;
  registration?: Record<string, unknown>;
}): typeof fetch {
  return (async (input: RequestInfo | URL): Promise<Response> => {
    const url = typeof input === "string" ? input : input.toString();
    if (url === `${DIRECTORY}/merchants/${MERCHANT_ID}/catalog-preview`) {
      return json(200, options.catalog);
    }
    if (url.startsWith(`${DIRECTORY}/merchants?`)) {
      return json(200, {
        merchants: [
          {
            id: MERCHANT_ID,
            merchant_audience: MERCHANT,
            catalog_url: CATALOG_URL,
            jwks_url: JWKS_URL,
            verification_status: "verified",
            ...options.registration,
          },
        ],
        total: 1,
        page: 1,
        page_size: 1,
      });
    }
    if (url === JWKS_URL) {
      return json(200, { keys: [publicJwk(key, "sig")] });
    }
    return json(404, {});
  }) as typeof fetch;
}

describe("browseVerifiedMerchant", () => {
  it("returns the catalog with signature_verified once the merchant signature verifies", async () => {
    const fetchImpl = directoryFetch({ catalog: signedCatalog(key) });
    const page = await browseVerifiedMerchant(MERCHANT_ID, { fetchImpl });
    expect(page.signature_verified).toBe(true);
    expect(page.verified_key_id).toBe(KEY_ID);
    expect(page.items).toHaveLength(1);
  });

  it("refuses an item changed after signing (content digest)", async () => {
    const catalog = signedCatalog(key);
    (catalog.items as Array<Record<string, unknown>>)[0]!.amount_minor = 1;
    await expect(
      browseVerifiedMerchant(MERCHANT_ID, {
        fetchImpl: directoryFetch({ catalog }),
      }),
    ).rejects.toMatchObject({ code: "catalog_body_digest_mismatch" });
  });

  it("refuses a catalog signed with a key that is not in the merchant JWKS", async () => {
    await expect(
      browseVerifiedMerchant(MERCHANT_ID, {
        fetchImpl: directoryFetch({ catalog: signedCatalog(otherKey) }),
      }),
    ).rejects.toThrow(/offer_signature_invalid/);
  });

  it("refuses a catalog that names a merchant other than the one asked for", async () => {
    await expect(
      browseVerifiedMerchant(MERCHANT_ID, {
        fetchImpl: directoryFetch({
          catalog: signedCatalog(key),
          registration: { id: "someone-else" },
        }),
      }),
    ).rejects.toMatchObject({ code: "catalog_merchant_mismatch" });
  });

  it("refuses a catalog_url that differs from the registered one", async () => {
    await expect(
      browseVerifiedMerchant(MERCHANT_ID, {
        fetchImpl: directoryFetch({
          catalog: signedCatalog(key),
          registration: { catalog_url: "https://shop.example.com/other" },
        }),
      }),
    ).rejects.toMatchObject({ code: "catalog_url_mismatch" });
  });

  it("refuses an expired catalog", async () => {
    const old = Math.floor(Date.now() / 1000) - 3600;
    await expect(
      browseVerifiedMerchant(MERCHANT_ID, {
        fetchImpl: directoryFetch({ catalog: signedCatalog(key, { now: old }) }),
      }),
    ).rejects.toMatchObject({ code: "catalog_expired" });
  });

  it("refuses a catalog without signature members", async () => {
    const catalog = signedCatalog(key);
    delete catalog.signature;
    await expect(
      browseVerifiedMerchant(MERCHANT_ID, {
        fetchImpl: directoryFetch({ catalog }),
      }),
    ).rejects.toBeInstanceOf(UnverifiedCatalogError);
  });

  it("refuses a merchant the directory does not list as verified", async () => {
    await expect(
      browseVerifiedMerchant(MERCHANT_ID, {
        fetchImpl: directoryFetch({
          catalog: signedCatalog(key),
          registration: { verification_status: "pending" },
        }),
      }),
    ).rejects.toThrow(/merchant_not_in_directory/);
  });

  it("exposes CatalogVerificationError for callers", () => {
    expect(new CatalogVerificationError("x", "y").code).toBe("x");
  });
});

describe("agent_browse_merchant tool", () => {
  let originalFetch: typeof fetch;
  beforeEach(() => {
    originalFetch = globalThis.fetch;
  });
  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  async function call(catalog: unknown): Promise<{ isError: boolean; text: string }> {
    globalThis.fetch = directoryFetch({ catalog });
    const server = buildServer();
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "test-client", version: "0.0.0" });
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const reply = await client.callTool({
        name: "agent_browse_merchant",
        arguments: { merchant_id: MERCHANT_ID },
      });
      const content = reply.content as Array<{ text: string }>;
      return { isError: reply.isError === true, text: content[0]?.text ?? "" };
    } finally {
      await client.close();
      await server.close();
    }
  }

  it("returns a verified catalog", async () => {
    const reply = await call(signedCatalog(key));
    expect(reply.isError).toBe(false);
    expect(JSON.parse(reply.text)).toMatchObject({ signature_verified: true });
  });

  it("refuses a catalog whose signature does not verify", async () => {
    const reply = await call(signedCatalog(otherKey));
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/rejected the catalog/);
  });
});
