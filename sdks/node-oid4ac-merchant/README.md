# @oid4pay/oid4ac-merchant (Node / TypeScript)

[![release](https://img.shields.io/github/v/release/OID4Pay/oid4pay)](https://github.com/OID4Pay/oid4pay/releases)
[![license](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

The OID4Pay merchant SDK for Node. Verifies SD-JWT VC mandates and
RFC 9421 signed offers against the OID4Pay protocol surface. OID4Pay
signs with ML-DSA-65 (RFC 9964) and nothing else; see
[ML-DSA-65 keys](#ml-dsa-65-keys).

Stability: beta (`0.1.x`). Semantic Versioning: additive fields ride
a minor bump; wire-version bumps land via a major release.

Compatible with Express, Next.js, SvelteKit (server adapters), and
any Node 20.19+ runtime (the floor of `@noble/post-quantum`, which
supplies ML-DSA-65). Ships `dist/index.d.ts` so TypeScript
consumers get full IntelliSense out of the box.

ESM only. The package is an ES module with a top-level `await` (it loads the
optional OpenTelemetry peers on demand), so `require()` fails with
`ERR_REQUIRE_ASYNC_MODULE`. From CommonJS, load it with a dynamic import:

```js
const { verifyMandate } = await import("@oid4pay/oid4ac-merchant");
```

## Try the verifier

`examples/try-the-verifier.mjs` mints a fresh sample mandate with a stand-in
issuer, checks it with `verifyMandate`, and then shows what a merchant refuses:
a different order, an amount over the limit, another shop, an expired mandate
and another agent. It runs offline and makes no payment.

```sh
npm install https://github.com/OID4Pay/oid4pay/releases/download/v0.1.0/oid4pay-oid4ac-merchant-0.1.0.tgz
node node_modules/@oid4pay/oid4ac-merchant/examples/try-the-verifier.mjs
```


## Install

The package is not on the npm registry yet. Install it from the
[v0.1.0 GitHub release](https://github.com/OID4Pay/oid4pay/releases/tag/v0.1.0):

```sh
npm install https://github.com/OID4Pay/oid4pay/releases/download/v0.1.0/oid4pay-oid4ac-merchant-0.1.0.tgz
```

## Quick start (5 lines)

```ts
import { verifyMandate } from "@oid4pay/oid4ac-merchant";

const result = await verifyMandate(presentation, "https://shop.example.com",
  { jwks: asJwks, expectedIssuer: "https://as.oid4pay.com",
    expectedNonce: nonce, expectedOfferDigest: digest });
console.log(result.mandateId, result.amountMinor, result.currency);
```

## Required options

The SDK has no insecure default. Each verifier refuses to run, before any
network or crypto work, when a required option is missing or empty:

| Call | Required | Error when missing |
|---|---|---|
| `verifyMandate` | `expectedIssuer`, `expectedNonce` | `MandateVerifyError`, code `invalid_options` |
| `verifyOffer` | `expectedTargetUri`, the URL the offer was fetched from | `OfferVerifyError`, code `invalid_options` |
| `verifyCatalog` | `expectedMerchant`; `catalogUrl` (the URL you fetched) is pinned when given | `OfferVerifyError`, code `invalid_options` |

The message names the missing option. There is no flag to turn a check off.

A call that configures only `trustedIssuers` (at least one entry, and no AS
JWKS) needs no `expectedIssuer`: the list is the pin. An empty list does not
satisfy the requirement, and with an AS JWKS next to `trustedIssuers` the
`expectedIssuer` is required, so OID4Pay mandates route to the AS keys.

A signature may live at most 300 seconds for an offer and 600 seconds for a
catalog (`expires - created`); a longer one is refused with
`offer_signature_lifetime_exceeded` or `catalog_signature_lifetime_exceeded`.
A KB-JWT whose payload is not a JSON object is refused with
`kb_jwt_payload_invalid`.

## ML-DSA-65 keys

Every OID4Pay signature is ML-DSA-65: the mandate the
Authorization Server issues, the agent's KB-JWT, and the RFC 9421
signatures on offers and catalogs. A key is an AKP JWK,
`{"kty":"AKP","alg":"ML-DSA-65","pub":...}`; the private JWK adds
`priv`, the base64url 32-byte seed, which is the whole private key.
Anything signed with Ed25519 or P-256 is refused.

A merchant that signs catalogs or offers makes a key once:

```ts
import { generateKeyPair, privateJwk, publicJwk, serveCatalog } from "@oid4pay/oid4ac-merchant";

const pair = generateKeyPair("shop-2026-12");
const signingKey = privateJwk(pair); // keep in your secret store; never publish
const jwksEntry = publicJwk(pair, "sig"); // add to the merchant JWKS

const catalog = serveCatalog({
  merchantAudience: "https://shop.example.com",
  items,
  merchantSigningKey: signingKey,
  keyid: signingKey.kid!,
});
```

`serveCatalog` refuses an Ed25519 or P-256 key (a `KeyObject`, an OKP
or EC JWK) with an `MlDsaKeyError` that names these steps. When you
rotate keys, remove the retired key from the merchant JWKS once the new
one is published.

A JWKS may carry other keys (for example an X25519 `use: "enc"`
key). The verifiers pass over every entry
that is not an AKP ML-DSA-65 signing key and refuse only when the key a
`kid` or `keyid` names is not one.

Sizes to plan for: a mandate presentation is about 14 KB (the issuer
JWT about 5.3 KB, the KB-JWT about 8.2 KB because it carries the
holder's 1952-byte public key). Carry it in a request body: in a
header it exceeds nginx's default `large_client_header_buffers` (8 KB)
and comes close to Node's default 16 KB header limit. A signed offer's
`Signature` header is about 4.4 KB (3309 signature bytes). nginx's
default `proxy_buffer_size` is one memory page (4 KB on most Linux
hosts), which that header alone exceeds, so an nginx in front of an
offer or catalog endpoint needs a larger one (for example 16k) or it
answers 502.

## Network policy: retries + structured errors

The JWKS fetch path retries with exponential backoff + jitter on
5xx responses and transport errors (3 retries, base 100ms, max 5s).
4xx responses surface immediately. Failures throw
`NetworkError({ code, retryable, statusCode })`; verifier failures
throw `MandateVerifyError` / `OfferVerifyError`.

Every JWKS fetch, whichever verifier starts it, is https only (plain http
is allowed for `localhost`, `127.0.0.1` and `::1`, for local development),
caps the response body at 1 MiB (`MAX_JWKS_BYTES`) and times out after 5
seconds, the timeout covering the body read. A redirect is never followed.
A URL, redirect or body that breaks these rules throws a non-retryable
`NetworkError` (`jwks_url_insecure`, `jwks_url_invalid`,
`jwks_redirect_refused`, `jwks_body_too_large`).

`JWKSCache` keeps a document for the shorter of its `ttlSeconds` and the
response's `Cache-Control: max-age`, never more than 300 seconds (also the
default when there is no header), and keeps nothing marked `no-store`.

Inside `verifyMandate` and `verifyCatalog` a failed JWKS fetch surfaces as
code `jwks_fetch_failed` on the `MandateVerifyError` or `OfferVerifyError`;
its `cause` is the `NetworkError`, so `err.cause.code` names the specific
failure. `fetchJwks` and `JWKSCache.get` throw the `NetworkError` itself.

## Observability

The SDK ships two observability surfaces. Both are OFF by default:
the SDK never imports `@opentelemetry/*` at install time, so a
consumer without OpenTelemetry has zero overhead and no transitive
dependency cost.

### Minimal: structural `Observer` shim

The lightweight `OpenTelemetryObserver` accepts any object exposing
`startSpan(name)` and stamps each JWKS lifecycle event as a span.
Use this when you do not want to pin a specific OpenTelemetry version.

```ts
import { trace } from "@opentelemetry/api";
import { JWKSCache, OpenTelemetryObserver } from "@oid4pay/oid4ac-merchant";

const cache = new JWKSCache({
  observer: new OpenTelemetryObserver(trace.getTracer("oid4pay.sdk")),
});
```

### Full: `OTelAdapter`

The full adapter (`OTelAdapter`) wires the SDK into your provider
graph so AS round-trips surface as W3C-Trace-Context-propagating
spans plus three pinned metrics. The adapter is OFF by default;
spans, metrics, and structured logs only fire after a consumer
constructs `new OTelAdapter({ tracerProvider, meterProvider })` and
threads it into the SDK surface.

`@opentelemetry/api` (1.9 or later) and `@opentelemetry/core` (2.8 or
later; earlier releases carry a baggage-propagation advisory) are
declared as optional peer dependencies. The SDK installs cleanly without
them; install the peers only when you intend to construct an
`OTelAdapter`. Your tracer and meter providers come from your own
OpenTelemetry SDK setup.

```ts
import { trace, metrics } from "@opentelemetry/api";
import {
  JWKSCache,
  OTelAdapter,
  ENDPOINT_PAR,
} from "@oid4pay/oid4ac-merchant";

const adapter = new OTelAdapter({
  tracerProvider: trace.getTracerProvider(),
  meterProvider: metrics.getMeterProvider(),
});

// 1. JWKS lifecycle spans + duration histogram samples.
const cache = new JWKSCache({ observer: adapter.asObserver() });

// 2. Instrumented fetch: outbound HTTP carries the W3C `traceparent`
//    header and emits a CLIENT-kind span tagged with the endpoint.
const asResponse = await adapter.fetchImplFor(ENDPOINT_PAR)(
  "https://as.oid4pay.com/oauth/par",
  { method: "POST", body },
);

// 3. Consumer-driven recorders for state the SDK does not own
//    (DPoP proof minting, W3C VC Status List queries).
adapter.recordDpopProof("ML-DSA-65");
adapter.recordStatusListCheck("ok");
```

Span shape (per AS round-trip):

| Attribute | Type | Notes |
|---|---|---|
| `oid4pay.endpoint` | string | `par`, `token`, `jwks`, `status_list`, ... |
| `oid4pay.status_code` | number | HTTP status when known |
| `oid4pay.mandate_id` | string | when known (via `withMandateContext`) |
| `oid4pay.agent_client_id` | string | when known (via `withMandateContext`) |
| `oid4pay.alg` | string | JWT / JWS alg when known |
| `oid4pay.dpop_jti` | string | DPoP proof jti when known |

W3C Trace Context (`traceparent` + `tracestate`) is injected into
every outbound request the adapter's instrumented `fetch` makes.

Metrics:

| Metric | Type | Unit | Labels |
|---|---|---|---|
| `oid4pay_sdk_request_duration_seconds` | histogram (f64) | s | `endpoint`, `outcome` |
| `oid4pay_sdk_dpop_proof_total` | counter (i64) | | |
| `oid4pay_sdk_status_list_check_total` | counter (i64) | | `outcome` |

Scope cap:
`verifyMandate` / `verifyOffer` per-step instrumentation (issuer JWT
verify, KB-JWT verify, disclosure unfold) is not currently emitted.
The adapter wraps the HTTP round-trip surface and the
consumer-driven recorder methods. Callers who need per-step spans
wrap `verifyMandate` / `verifyOffer` themselves.

## Usage

### Verify a mandate

```ts
import { verifyMandate } from "@oid4pay/oid4ac-merchant";

const result = await verifyMandate(presentation, "https://shop.example.com", {
  jwksUrl: "https://as.oid4pay.com/oauth/jwks.json",
  expectedIssuer: "https://as.oid4pay.com",
  expectedNonce: nonceYouMintedForThisPresentation,
  expectedOfferDigest: offerDigestYouSigned,
});

console.log(result.mandateId, result.amountMinor, result.currency);
```

### Accept credentials from trusted issuers (AP2, Verifiable Intent)

By default `verifyMandate` accepts only mandates issued by the OID4Pay
Authorization Server. To also accept SD-JWT VC credentials from other
issuers, such as AP2 or Verifiable Intent shaped credentials, list
each issuer explicitly:

```ts
import { JWKSCache, verifyMandate } from "@oid4pay/oid4ac-merchant";

const jwksCache = new JWKSCache();
const result = await verifyMandate(presentation, "https://shop.example.com", {
  // OID4Pay mandates: the AS issuer and its JWKS.
  jwksUrl: "https://as.oid4pay.com/oauth/jwks.json",
  expectedIssuer: "https://as.oid4pay.com",
  jwksCache,
  // Every other accepted issuer: exact `iss` to its JWKS (or https JWKS URL).
  trustedIssuers: [
    {
      issuer: "https://credentials.issuer.example",
      jwksUrl: "https://credentials.issuer.example/jwks.json",
      vct: ["mandate.checkout.1"],
    },
  ],
  expectedNonce: nonceYouMintedForThisPresentation,
  expectedAmountMinor: 4200,
  expectedCurrency: "EUR",
  expectedPayee: "https://shop.example.com",
});

if (result.profile === "oid4ac") {
  // OID4Pay mandate: mandateId, agentClientId and principalId are set.
} else {
  // Trusted-issuer credential: see result.issuer and result.vct.
  // mandateId, agentClientId and principalId are null when absent.
}
```

How a presentation is routed and checked:

- The credential `iss` selects the profile. `expectedIssuer` selects
  the OID4Pay profile and the AS JWKS; an entry's `issuer` selects that
  entry's JWKS. Any other `iss` fails with `untrusted_issuer` before a
  key is used. `expectedIssuer` is required when the AS JWKS and
  `trustedIssuers` are both configured.
- OID4Pay mandates keep every requirement: `ML-DSA-65` for the issuer
  JWT and the KB-JWT, the OID4Pay `vct`, `oid4ac_version`,
  `mandate_id`, `agent_client_id` and `sub`.
  The AS issuer cannot be listed as a trusted issuer, and an OID4Pay
  mandate type from any other issuer is refused.
- A trusted-issuer credential is checked for its signature (`EdDSA`
  or `ES256`, the third party's own algorithms; an entry may narrow this with
  `algorithms`), `typ`,
  `vct` (present, and in the entry's `vct` list when set), `iat` and
  `exp` (both required), `nbf`, `aud` when present, holder binding,
  the KB-JWT (`typ`, `iat`, `aud`, `nonce`, `sd_hash`), `_sd_alg`
  (`sha-256` only), and the shape of `amount_minor`, `currency` and
  `merchant` when present. OID4Pay-only claims are not required.
- Issuer keys come only from the configured JWKS; `jku`, `x5c` and
  embedded `jwk` headers on the issuer JWT are never used. A JWKS URL
  must be https and goes through the same cache and `kid`-miss refresh
  as the AS JWKS (an entry may carry its own `jwksCache`).
- `expectedAmountMinor`, `expectedCurrency` and `expectedPayee` (the
  `merchant` claim) apply to both profiles: when set, the credential
  must carry the claim with exactly that value.

Without `trustedIssuers` only OID4Pay mandates verify, and
the result type stays `VerifiedMandate`. New error codes:
`untrusted_issuer` and `issuer_config_invalid` (with `trustedIssuers`);
`holder_binding_mismatch`, `amount_mismatch`, `currency_mismatch` and
`payee_mismatch` (both profiles).

Not supported yet: verification of a Verifiable Intent delegation
chain (each presentation is verified as a single credential), nested or
recursive selective disclosure (refused, see below), and claim names
other than `amount_minor`, `currency` and `merchant` for amount,
currency and payee.

### Verify a signed offer

```ts
import { verifyOffer, type OfferSignatureHeaders } from "@oid4pay/oid4ac-merchant";

const headers: OfferSignatureHeaders = {
  signatureInput: response.headers.get("signature-input")!,
  signature: response.headers.get("signature")!,
  contentDigest: response.headers.get("content-digest")!,
  contentType: response.headers.get("content-type")!,
  method: "GET",
  targetUri: response.url,
};
await verifyOffer(body, headers, merchantJwks, {
  // The URL you fetched the offer from: required.
  expectedTargetUri: response.url,
});
```

### Verify a signed catalog

```ts
import { verifyCatalog } from "@oid4pay/oid4ac-merchant";

const catalogUrl = "https://shop.example.com/.well-known/oid4ac-catalog";
const body = await (await fetch(catalogUrl)).json();
const catalog = await verifyCatalog(
  body,
  "https://shop.example.com/.well-known/jwks.json", // or a parsed JWKS
  {
    // The merchant you meant to read: required.
    expectedMerchant: "https://shop.example.com",
    // The URL you fetched: pinned against the signed catalog_url.
    catalogUrl,
  },
);
console.log(catalog.items.length, catalog.keyid);
```

## Wire shapes

Implements the OID4AC wire shapes:

- SD-JWT VC mandate (issuer JWT + disclosures + KB-JWT)
- RFC 9421 HTTP Message Signature for signed offers
- RFC 8707 audience binding
- algorithm whitelist

Accepted SD-JWT VC shapes:

- Issuer JWT header `typ`: `dc+sd-jwt` or `vc+sd-jwt` (the SD-JWT VC
  media type is moving from the second to the first; both verify the
  same way). Any other `typ` is refused.
- A KB-JWT (`typ: kb+jwt`) is always required.
- Disclosures: top-level claims and elements of top-level arrays only.
  A disclosure named `_sd` or `...`, or named like a claim already at
  the top level (including `_sd_alg`), is refused; a digest may appear
  only once in the issuer payload; an `_sd` key or a `...` array
  element below the top level, in the payload or inside a disclosed
  value, is refused rather than skipped. All of these fail with
  `invalid_mandate_format`.
- Holder binding: `cnf.jkt` (RFC 9449) or `cnf.jwk` (RFC 7800). For
  `cnf.jwk` the SDK computes the RFC 7638 thumbprint; a credential
  carrying both must have them agree (`holder_binding_mismatch`). The
  KB-JWT key is a header `jwk` whose thumbprint matches the binding, or
  the `cnf.jwk` key itself. `result.cnfJkt` is the holder key
  thumbprint either way.
- Holder keys: AKP ML-DSA-65 for an OID4Pay mandate; the KB-JWT header
  `jwk` is exactly `{"kty":"AKP","alg":"ML-DSA-65","pub":...}`. Ed25519
  (`EdDSA`) or P-256 (`ES256`) only for a trusted issuer's credential.

## Canonical JSON interop

Catalog and offer string fields are hashed over a canonical JSON form,
so the digest does not depend on the language that produced it. It
covers non-ASCII text (accented names like `café` or `naïve`), the characters
`<`, `>`, and `&`, and the line and paragraph separators U+2028 and
U+2029, which are all emitted as raw UTF-8.

## Algorithm whitelist

Enforced at every JWS / JWT verify call, the SDK accepts exactly
these algorithms:

| Surface | Accepted | Refused |
|---|---|---|
| SD-JWT VC issuer JWT, OID4Pay AS | `ML-DSA-65` | `EdDSA`, `ES256`, `none`, `HS256`, `RS256`, `PS256` |
| KB-JWT of an OID4Pay mandate | `ML-DSA-65` | `EdDSA`, `ES256`, `none`, `HS256`, `RS256`, `PS256` |
| SD-JWT VC issuer JWT and KB-JWT, trusted third-party issuer | `EdDSA`, `ES256` | `none`, `HS256`, `RS256`, `PS256` |
| Signed offer (RFC 9421) | `ml-dsa-65` | `ed25519`, `ecdsa-p256-sha256`, `hmac-sha256`, `rsa-pss-sha512` |
| Signed catalog (RFC 9421) | `ml-dsa-65` | `ed25519`, `ecdsa-p256-sha256`, `hmac-sha256`, `rsa-pss-sha512` |

The algorithm is checked first, before a JWKS is fetched or a key is
looked up. The key must then be of the algorithm's type: an AKP JWK
with `"alg":"ML-DSA-65"` for every OID4Pay signature (the RFC 9421
`alg` is the lowercase `ml-dsa-65`; neither spelling stands in for the
other), `EdDSA` with OKP Ed25519 and `ES256` with EC P-256 on the
trusted-issuer path.

Algorithm names appear verbatim from the wire; the verifier refuses
to fall back to a different family even when the JWS / signature
input lists a permitted algorithm in a different position.

## Threat model: what we verify and what we don't

The SDK is the merchant-side verifier. The merchant runs it inside
their own service, so application-local state (mandate replay store,
per-store rate limiters, shared JWKS cache) lives in merchant
infrastructure, not in the SDK.

**The SDK verifies:**

- The SD-JWT VC issuer JWT signature against the AS JWKS, with an
  explicit `ML-DSA-65`-only algorithm gate that runs before the JWKS
  is fetched. `EdDSA`, `ES256`, `alg=none`, `HS256`, and `RS256` are
  refused.
- With `trustedIssuers`: the issuer JWT `iss` is in the configured
  list, and the signature verifies under that issuer's own JWKS
  (`EdDSA` or `ES256`).
- Every canonical SD-JWT VC claim (`iss`, `vct`, `oid4ac_version`,
  `iat`, `exp`, `cnf.jkt` or `cnf.jwk`, `mandate_id`,
  `agent_client_id`, `sub`) for OID4Pay mandates; the shared claims
  listed above for trusted-issuer credentials.
- The merchant audience appears in the mandate's `aud` claim
  (RFC 8707). A trusted-issuer credential without `aud` is bound to
  the merchant by the KB-JWT `aud` alone.
- The Key-Binding JWT: `typ`, `alg`, key bound by `cnf.jkt` or
  `cnf.jwk`, signature, `iat` window, `aud`, `nonce`,
  and `sd_hash` over the SD-JWT VC bytes.
- The RFC 9421 signed offer / catalog: `expires > now`, `created`
  skew, mandatory components (`@method`, `@target-uri`,
  `@authority`, `content-type`, `content-digest`), `Content-Digest`
  matches the canonical SHA-256 of the body, signature verifies
  under the merchant's per-store JWKS key.
- The optional disclosed `offer_digest` claim against the digest
  the caller pins via `expectedOfferDigest`.

**The SDK does NOT verify:**

- **Single-use of the mandate's `mandate_id`.** A presented mandate
  could be replayed against the merchant; the SDK has no per-call
  state. Merchants MUST persist `mandate_id` (with TTL = `exp`) and
  refuse a second presentation. A trusted-issuer credential may have
  no `mandate_id`: key the store on its `jti` when present, else on
  the SHA-256 of the issuer JWT payload segment. Never key it on the
  signature or the whole presentation string: ECDSA signatures are
  malleable, so one credential can be presented with different
  signature bytes.
- **First-use of the `nonce`.** The merchant mints a fresh nonce
  per pending presentation and passes it as `expectedNonce`. The
  SDK checks equality. The merchant MUST persist the nonce so a
  KB-JWT minted against a captured nonce cannot replay.
- **JWKS cache invalidation across processes.** The `JWKSCache` is
  per-process. A multi-worker Node merchant (cluster / pm2) SHOULD
  share a JWKS cache via Redis or pass a pre-fetched JWKS to the
  verifier from a central refresh job.
- **Rate-limiting / abuse detection.** A merchant SHOULD wrap the
  verifier call in a per-`agentClientId` rate limiter so a brute-
  force agent cannot exhaust the JWKS-fetch budget.

## Version compatibility

| SDK version | OID4AC wire version |
|---|---|
| 0.1.x | 1.0, ML-DSA-65 only |

Wire-version bumps land via a major SDK release; additive fields
ride a minor bump.

## Licence

MIT
