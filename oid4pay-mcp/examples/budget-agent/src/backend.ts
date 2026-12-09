// The builder backend: the payee of the agent's payments.
//
// With OID4Pay Approvals your agent pays YOU, and you charge the human on
// your own payment provider. This server plays your backend in that role:
//
//   POST /orders                 your agent asks for an order; the backend sets the price
//   GET  /offers/{order_id}      the signed per-order offer the agent verifies
//   POST /oid4ac/nonce           a single-use nonce bound to one order
//   POST /oid4ac/payment         the agent presents its mandate: verify it, charge,
//                                report the outcome to OID4Pay, answer the agent
//   GET  /.well-known/jwks.json  the public key your directory registration points at
//
// Test mode only: chargeOnYourProvider() below is a stub and charges nothing.
// Orders and nonces live in memory, so this is a demonstration, not a server
// to deploy as it is.
//
// OID4Pay signs and verifies with ML-DSA-65 only: the payee key, the offer
// signatures and the merchant assertion are ML-DSA-65. The agent's payment
// request carries about 13 KB in its Authorization and DPoP headers, more
// than the 16 KB default of node:http leaves room for once other headers
// are added, so the server takes headers up to 64 KB.

import { createHash, randomBytes, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { dirname } from "node:path";

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  JWKSCache,
  MandateVerifyError,
  canonicalOfferDigest,
  verifyMandate,
} from "@oid4pay/oid4ac-merchant";

import { reportExternalPayment, type PayeeKey } from "./report.ts";

const PORT = Number(process.env.PORT ?? "8787");
// The https origin where the agent and OID4Pay reach this server. It is also
// your merchant audience: the payee named in every mandate for your orders.
const PUBLIC_URL = requiredEnv("PUBLIC_URL");
const AUDIENCE = new URL(PUBLIC_URL).origin;
const ISSUER = (process.env.OID4PAY_AS_URL ?? "https://as.oid4pay.com").replace(/\/+$/, "");
const KEY_FILE = process.env.PAYEE_KEY_FILE ?? ".data/payee-key.json";

// The backend, not the agent, decides what an order costs.
const CATALOGUE: Record<string, { title: string; unitMinor: number }> = {
  "coffee-beans": { title: "Coffee beans, 1 kg", unitMinor: 1200 },
  headphones: { title: "Headphones", unitMinor: 3500 },
};
const CURRENCY = "EUR";
const NONCE_TTL_SECONDS = 120;

// The per-order offer body the agent verifies (integers only).
interface OrderOffer {
  offer_id: string;
  merchant: string;
  total_minor: number;
  currency: string;
  line_items: Array<{ sku: string; title: string; quantity: number; unit_minor: number }>;
  valid_until: string;
}

interface Order {
  offer: OrderOffer;
  // Binds the mandate to this order: the digest of the offer without valid_until.
  offerDigest: string;
  status: "open" | "charging" | "paid" | "failed" | "processing";
}

const key = loadOrCreatePayeeKey(KEY_FILE);
const jwksCache = new JWKSCache();
const orders = new Map<string, Order>();
const nonces = new Map<string, { orderId: string; expiresAt: number }>();

// ML-DSA-65 DPoP proofs and access tokens are large: allow 64 KB of headers.
createServer({ maxHeaderSize: 65536 }, (req, res) => {
  route(req, res).catch((err: unknown) => {
    console.error("request failed:", err);
    if (!res.headersSent) sendJson(res, 500, { error: "server_error" });
  });
}).listen(PORT, () => {
  console.log(`Payee backend on port ${PORT}. Register these values in the OID4Pay directory:`);
  console.log(`  merchant audience  ${AUDIENCE}`);
  console.log(`  jwks_url           ${AUDIENCE}/.well-known/jwks.json`);
  console.log(`  payment_api_base   ${AUDIENCE}`);
});

async function route(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const path = new URL(req.url ?? "/", AUDIENCE).pathname;
  const offerMatch = /^\/offers\/([A-Za-z0-9_-]+)$/.exec(path);
  if (req.method === "GET" && path === "/.well-known/jwks.json") {
    return sendJson(res, 200, { keys: [key.publicJwk] });
  }
  if (req.method === "POST" && path === "/orders") return createOrder(req, res);
  if (req.method === "GET" && offerMatch?.[1] !== undefined) return serveOffer(res, offerMatch[1]);
  if (req.method === "POST" && path === "/oid4ac/nonce") return issueNonce(req, res);
  if (req.method === "POST" && path === "/oid4ac/payment") return takePayment(req, res);
  sendJson(res, 404, { error: "not_found" });
}

// Your agent asks for an order. Protect this route with your own
// authentication: only your agent should create orders.
async function createOrder(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const { sku } = await readJson(req);
  const item = typeof sku === "string" ? CATALOGUE[sku] : undefined;
  if (typeof sku !== "string" || item === undefined) {
    return sendJson(res, 400, { error: "unknown_sku" });
  }
  const offer: OrderOffer = {
    offer_id: randomUUID(),
    merchant: AUDIENCE,
    total_minor: item.unitMinor,
    currency: CURRENCY,
    line_items: [{ sku, title: item.title, quantity: 1, unit_minor: item.unitMinor }],
    valid_until: new Date(Date.now() + 15 * 60_000).toISOString(),
  };
  const { valid_until: _validUntil, ...digested } = offer;
  orders.set(offer.offer_id, {
    offer,
    offerDigest: canonicalOfferDigest(digested),
    status: "open",
  });
  sendJson(res, 201, {
    order_id: offer.offer_id,
    offer_url: offerUrl(offer.offer_id),
    total_minor: offer.total_minor,
    currency: offer.currency,
  });
}

// The per-order offer, signed again on every request (RFC 9421,
// alg="ml-dsa-65", at most 300 seconds). The agent verifies it against your
// directory JWKS and refuses any other algorithm.
function serveOffer(res: ServerResponse, orderId: string): void {
  const order = orders.get(orderId);
  if (order === undefined) return sendJson(res, 404, { error: "unknown_order" });
  const url = offerUrl(orderId);
  // canonicalOfferDigest is the base64url SHA-256 of the canonical JSON body;
  // Content-Digest carries the same hash in standard base64.
  const sha256 = Buffer.from(canonicalOfferDigest(order.offer), "base64url").toString("base64");
  const contentDigest = `sha-256=:${sha256}:`;
  const created = Math.floor(Date.now() / 1000);
  const params =
    `("@method" "@target-uri" "@authority" "content-type" "content-digest")` +
    `;created=${created};expires=${created + 300};keyid="${key.kid}"` +
    `;alg="ml-dsa-65";nonce="${randomBytes(16).toString("base64url")}"`;
  const signatureBase = [
    `"@method": GET`,
    `"@target-uri": ${url}`,
    `"@authority": ${new URL(url).host.toLowerCase()}`,
    `"content-type": application/json`,
    `"content-digest": ${contentDigest}`,
    `"@signature-params": ${params}`,
  ].join("\n");
  // Pure ML-DSA-65 with the empty context; the Signature header carries the
  // 3309 bytes in standard base64.
  const signature = Buffer.from(
    ml_dsa65.sign(Buffer.from(signatureBase, "utf-8"), key.secretKey),
  ).toString("base64");
  res.writeHead(200, {
    "content-type": "application/json",
    "cache-control": "no-store",
    "content-digest": contentDigest,
    "signature-input": `sig1=${params}`,
    signature: `sig1=:${signature}:`,
  });
  res.end(JSON.stringify(order.offer));
}

// A single-use nonce bound to one open order. The agent puts it in the
// key-binding JWT of its mandate presentation.
async function issueNonce(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const { offer_id: orderId } = await readJson(req);
  const order = typeof orderId === "string" ? orders.get(orderId) : undefined;
  if (typeof orderId !== "string" || order === undefined || order.status !== "open") {
    return sendJson(res, 404, { error: "unknown_order" });
  }
  const nonce = randomBytes(24).toString("base64url");
  nonces.set(nonce, { orderId, expiresAt: Date.now() + NONCE_TTL_SECONDS * 1000 });
  sendJson(res, 200, { nonce, ttl_seconds: NONCE_TTL_SECONDS });
}

// The agent presents its mandate for one order. The request also carries a
// DPoP proof; this example does not check it, because the key-binding JWT in
// the presentation already proves the agent holds the mandate key for this
// nonce and this audience.
async function takePayment(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const body = await readJson(req);
  const nonce = typeof body["nonce"] === "string" ? body["nonce"] : "";
  const presentation = typeof body["presentation"] === "string" ? body["presentation"] : "";
  const issued = nonces.get(nonce);
  nonces.delete(nonce); // single use, whatever happens next
  const order = issued !== undefined ? orders.get(issued.orderId) : undefined;
  if (issued === undefined || issued.expiresAt < Date.now() || order === undefined) {
    return sendJson(res, 400, { error: "nonce_invalid" });
  }
  if (order.status !== "open") return sendJson(res, 409, { error: "order_not_open" });
  order.status = "charging"; // one payment per order, even for concurrent requests
  const { offer } = order;

  // 1. Verify the mandate before anything else. Every expected value comes
  //    from YOUR order, never from the request body.
  let mandate;
  try {
    mandate = await verifyMandate(presentation, AUDIENCE, {
      jwksUrl: `${ISSUER}/oauth/jwks.json`,
      jwksCache,
      expectedIssuer: ISSUER,
      expectedNonce: nonce,
      expectedOfferDigest: order.offerDigest,
      expectedAmountMinor: offer.total_minor,
      expectedCurrency: offer.currency,
      expectedPayee: AUDIENCE,
    });
  } catch (err) {
    order.status = "open";
    if (err instanceof MandateVerifyError) {
      console.warn(`order ${offer.offer_id}: mandate refused (${err.code})`);
      return sendJson(res, 403, { error: "mandate_refused", failure_code: err.code });
    }
    throw err;
  }
  console.log(
    `order ${offer.offer_id}: mandate ${mandate.mandateId} of agent ${mandate.agentClientId} verified`,
  );

  // 2. Charge the human on your own payment provider.
  const charge = await chargeOnYourProvider(offer);

  // 3. Report the outcome to OID4Pay. A succeeded report answers with a
  //    signed receipt; a failed one gives the budget its amount back.
  let result;
  try {
    result = await reportExternalPayment({
      issuer: ISSUER,
      audience: AUDIENCE,
      key,
      report: {
        presentation,
        orderId: offer.offer_id,
        offerDigest: order.offerDigest,
        amountMinor: offer.total_minor,
        currency: offer.currency,
        idempotencyKey: `order-${offer.offer_id}`,
        outcome: charge.ok ? "succeeded" : "failed",
        pspReference: charge.reference,
        ...(charge.failureCode !== undefined ? { failureCode: charge.failureCode } : {}),
      },
    });
  } catch (err) {
    // OID4Pay could not be reached. The charge stands: send the same report
    // again later (same idempotency key) and tell the agent it is not final.
    order.status = "processing";
    console.error(`order ${offer.offer_id}: report not sent yet, retry it later:`, err);
    return sendJson(res, 202, { order_id: offer.offer_id, settlement: { status: "processing" } });
  }
  if (!result.ok) {
    // OID4Pay refused the report, for example because the human revoked the
    // budget a moment ago. Do not keep money the mandate no longer covers.
    if (charge.ok) await refundOnYourProvider(charge.reference);
    order.status = "failed";
    console.warn(`order ${offer.offer_id}: report refused (${result.error})`);
    return sendJson(res, 402, { error: "payment_not_recorded", failure_code: result.error });
  }
  const { recorded } = result;
  order.status = recorded.status === "succeeded" ? "paid" : "failed";
  console.log(`order ${offer.offer_id}: reported ${recorded.status} as ${recorded.settlement_id}`);
  sendJson(res, 200, {
    order_id: offer.offer_id,
    settlement: {
      id: recorded.settlement_id,
      status: recorded.status,
      ...(charge.failureCode !== undefined ? { failure_code: charge.failureCode } : {}),
    },
    receipt: recorded.receipt,
  });
}

// Replace with a call to your payment provider. This stub charges nothing.
async function chargeOnYourProvider(
  offer: OrderOffer,
): Promise<{ ok: boolean; reference: string; failureCode?: string }> {
  console.log(`order ${offer.offer_id}: test charge of ${offer.total_minor} ${offer.currency}`);
  return { ok: true, reference: `test_${randomUUID()}` };
}

// Replace with a refund (or a void) on your payment provider.
async function refundOnYourProvider(reference: string): Promise<void> {
  console.log(`refund ${reference} on your payment provider`);
}

function offerUrl(orderId: string): string {
  return new URL(`/offers/${orderId}`, AUDIENCE).toString();
}

// The payee key signs your offers and your merchant assertions. Its public
// half is what your directory registration publishes. Created on the first
// start for a local trial; keep it in your secret store in production.
//
// The file holds the ML-DSA-65 key as its AKP private JWK:
//   {"kty":"AKP","alg":"ML-DSA-65","pub":"...","kid":"...","priv":"..."}
// `priv` is the 32-byte seed, the whole private key; `kid` is the RFC 7638
// thumbprint. A file that holds any other key type is not converted:
// delete it and start again.
function loadOrCreatePayeeKey(file: string): PayeeKey & { publicJwk: Record<string, string> } {
  if (!existsSync(file)) {
    const seed = randomBytes(32);
    const pub = Buffer.from(ml_dsa65.keygen(seed).publicKey).toString("base64url");
    const jwk = { kty: "AKP", alg: "ML-DSA-65", pub, kid: thumbprint(pub), priv: seed.toString("base64url") };
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, JSON.stringify(jwk), { mode: 0o600 });
  }
  const stored = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
  if (stored["kty"] !== "AKP" || stored["alg"] !== "ML-DSA-65") {
    console.error(
      `${file} holds a ${String(stored["kty"])} key; OID4Pay accepts ML-DSA-65 only and ` +
        "refuses offers and merchant assertions it signs. Delete the file and start " +
        "the backend again: it creates an ML-DSA-65 key and serves it at /.well-known/jwks.json, " +
        "the jwks_url of your directory registration.",
    );
    process.exit(1);
  }
  const seed = Buffer.from(String(stored["priv"]), "base64url");
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  const pub = Buffer.from(publicKey).toString("base64url");
  if (seed.length !== 32 || pub !== stored["pub"] || typeof stored["kid"] !== "string") {
    console.error(`${file} is damaged: its seed does not give its public key. Restore it from your secret store.`);
    process.exit(1);
  }
  const kid = stored["kid"];
  return { kid, secretKey, publicJwk: { kty: "AKP", alg: "ML-DSA-65", pub, kid, use: "sig" } };
}

// RFC 7638 thumbprint of an AKP key: SHA-256 over {"alg","kty","pub"}.
function thumbprint(pub: string): string {
  const members = JSON.stringify({ alg: "ML-DSA-65", kty: "AKP", pub });
  return createHash("sha256").update(members).digest("base64url");
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
    size += bytes.length;
    if (size > 64 * 1024) throw new Error("request body too large");
    chunks.push(bytes);
  }
  try {
    const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    return parsed !== null && typeof parsed === "object" ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
  res.end(JSON.stringify(body));
}

function requiredEnv(name: string): string {
  const value = process.env[name];
  if (value === undefined || value.length === 0) {
    console.error(`Set ${name}. See README.md.`);
    process.exit(1);
  }
  return value;
}
