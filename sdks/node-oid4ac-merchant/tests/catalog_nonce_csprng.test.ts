import { describe, it, expect } from "vitest";
import { generateKeyPair, privateJwk, serveCatalog, type CatalogItem } from "../src/index.js";

function nonceOf(body: Record<string, unknown>): string {
  const sigInput = String(body["signature_input"]);
  const m = sigInput.match(/nonce="([^"]*)"/);
  if (!m) throw new Error(`no nonce in signature_input: ${sigInput}`);
  return m[1];
}

describe("serve-catalog nonce randomness", () => {
  it("uses a CSPRNG, not Math.random (RFC 9421 nonce MUST be unpredictable)", () => {
    const privateKey = privateJwk(generateKeyPair("k1"));
    const items: CatalogItem[] = [
      {
        sku: "x",
        name: "X",
        amountMinor: 100,
        currency: "EUR",
        inStock: true,
        offerUrl: "https://shop.example/offer/x",
      },
    ];
    const args = {
      merchantAudience: "https://shop.example",
      items,
      merchantSigningKey: privateKey,
      keyid: "k1",
      now: 1700000000,
      catalogUrl: "https://shop.example/.well-known/oid4ac-catalog",
    };

    // If the nonce were derived from Math.random, a constant stub would
    // make every byte identical and the two nonces equal. A CSPRNG
    // (crypto.randomBytes) ignores the stub, so the nonces differ.
    const orig = Math.random;
    Math.random = () => 0.5;
    try {
      const a = nonceOf(serveCatalog(args));
      const b = nonceOf(serveCatalog(args));
      expect(a).not.toBe(b);
    } finally {
      Math.random = orig;
    }
  });
});
