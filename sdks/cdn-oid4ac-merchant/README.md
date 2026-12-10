# @oid4pay/cdn-oid4ac-merchant

[![release](https://img.shields.io/github/v/release/OID4Pay/oid4pay)](https://github.com/OID4Pay/oid4pay/releases)
[![license](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

Browser-hosted CDN bundle for the OID4Pay merchant SDK. One
`<script>` tag adds agentic checkout to any storefront on Wix,
Squarespace, or raw HTML.

Stability: beta (`0.1.x`). Bundle size: ~16 KB gzipped (budget: 30 KB),
most of it the bundled ML-DSA-65 verifier.

The bundle verifies ML-DSA-65 signatures only. Once published, it is
served from the `/oid4ac-merchant/v1/` path of the CDN host (see
[Version compatibility](#version-compatibility)).

`crypto.subtle` (SHA-256, used for every digest) exists only in a secure
context, so the bundle works on https pages and on `localhost`; on a plain
http page the verifiers throw and the button opens the wallet without a digest.

## Install

Add one `<script>` tag to the storefront page. There is no npm or
build step for the browser bundle; it loads from the CDN path once the
bundle is published there. The CDN host `cdn.oid4pay.com` is not live
yet. Until it is, build the bundle yourself (see [Build](#build)) and
host `dist/loader.umd.js` on your own origin. The built file is also in
the [v0.1.0 GitHub release](https://github.com/OID4Pay/oid4pay/releases/tag/v0.1.0): `package/dist/loader.umd.js`
inside `oid4pay-cdn-oid4ac-merchant-0.1.0.tgz`, with its `.sri` file next to it.

The file the CDN serves as `loader.js` is `dist/loader.umd.js` from this
package. Its Subresource Integrity value is in `dist/loader.umd.js.sri`
(a single `sha384-...` line; `dist/loader.umd.js.sri.json` carries the
same value for tooling). Pin it, so a corrupted or substituted file is
refused by the browser.

## Quick start

```html
<script src="https://cdn.oid4pay.com/oid4ac-merchant/v1/loader.js"
        integrity="sha384-..."
        crossorigin="anonymous"
        data-merchant-id="merchant_abc123"></script>

<div data-oid4ac-offer
     data-sku="demo-tote"
     data-amount-minor="1250"
     data-currency="EUR">
  <button>Pay with Agent</button>
</div>
```

Replace `sha384-...` with the line from `dist/loader.umd.js.sri` of the
version you host. `crossorigin="anonymous"` is required for the browser to
check `integrity` on a cross-origin script.

The bundle observes the DOM for `[data-oid4ac-offer]` elements and
wires their button to open the OID4Pay wallet handoff at
`wallet.oid4pay.com/approve`.

### Data attributes

On the loader `<script>` tag:

| Attribute | Meaning |
|---|---|
| `data-merchant-id` | Your merchant id. Required: the loader reads its settings only from a script tag that carries it. |
| `data-wallet-origin` | Wallet origin, default `https://wallet.oid4pay.com`. Must be an https origin (http only for `localhost`, `127.0.0.1` and `::1`); any other value is ignored and logged. |

On each `[data-oid4ac-offer]` element:

| Attribute | Meaning |
|---|---|
| `data-sku` | Product SKU. Required. |
| `data-amount-minor` | Price in minor units (1250 is 12.50). Required. |
| `data-currency` | ISO 4217 code. Required. |
| `data-merchant-id` | Overrides the loader's merchant id for this offer. |
| `data-availability` | Defaults to `InStock`. |
| `data-offer-digest` | A digest you computed; skips the in-browser digest. |

The values come from the page DOM, which any script or browser extension
on the page can change. Treat them as untrusted hints: the wallet must
check the amount against a signed offer before it shows or approves
anything. The digest the button sends is computed over these DOM
attributes (a small schema.org Offer body), so it is not the digest
of the signed offer or catalog item your server produces; do not compare
the two.

## Browser surface

The bundle exposes a global namespace `window.OID4Pay`:

- `OID4Pay.configure({ merchantId, walletOrigin })`
  overrides defaults at runtime. `walletOrigin` must be https (http for
  `localhost`, `127.0.0.1` and `::1`); anything else throws an
  `OfferVerifyError` with code `invalid_options`.
- `OID4Pay.mountOID4ACButtons(root)` re-scans `root` for new
  `[data-oid4ac-offer]` elements.
- `OID4Pay.openApproveModal(offer)` opens the wallet approve flow for
  a given offer object without a click event (the same machinery the
  mounted button invokes).
- `OID4Pay.canonicalOfferDigest(body)` computes the SHA-256 digest
  of an Offer JSON-LD body (canonical JSON, see below).
- `OID4Pay.verifyOffer(offerBody, signatureHeaders, merchantJwks, { expectedTargetUri })`
  verifies an RFC 9421 signed offer (`alg="ml-dsa-65"`) in the browser
  with the bundled ML-DSA-65 verifier; any browser with the Web Crypto
  digest and ES2022 runs it. `expectedTargetUri`, the URL you fetched the
  offer from, is required.
- `OID4Pay.verifyCatalog(catalogResponse, merchantJwksOrUrl, { expectedMerchant, catalogUrl? })`
  verifies the signed `OID4ACCatalog` body served from
  `/.well-known/oid4ac-catalog` (the signature is read from the catalog
  body, not a separate headers argument) and resolves to a
  `VerifiedCatalog` whose `.items` you rank. `expectedMerchant` is
  required; `catalogUrl`, the URL you fetched, is pinned against the
  signed `catalog_url` when given.
- `OID4Pay.pickInStock(items)` returns the in-stock entries of a
  verified catalog's `items` array.
- `OID4Pay.pickCheapestMatching(items, skuPattern)` returns the
  cheapest in-stock item whose SKU matches `skuPattern` (glob `*`
  wildcard, else case-insensitive substring), or null when nothing
  matches.
- `OID4Pay.version` is the bundle version string.

### Required options

A missing or empty required option rejects with `OfferVerifyError`, code
`invalid_options`, before any network or crypto work. The message names
the option, and there is no flag to switch a check off:

| Call | Required |
|---|---|
| `verifyOffer` | `expectedTargetUri` |
| `verifyCatalog` | `expectedMerchant` |

### Fetching the merchant JWKS

`verifyOffer` takes a parsed JWKS and never fetches. `verifyCatalog`
accepts either a parsed JWKS or a URL string. Given a URL, it fetches the
JWKS itself, under these rules: https only (http is allowed for
`localhost`, `127.0.0.1` and `::1`), a 1 MiB cap on the body, a
timeout of 5 seconds (`jwksTimeoutMs` changes it) that covers the body
read, and no redirect is ever followed. There are no retries and no cache.
A violation, a redirect, a bad status or a malformed body rejects with
`OfferVerifyError`, code `jwks_fetch_failed`; its `cause` is the
`NetworkError` carrying the specific code.

A signature may live at most 300 seconds for an offer and 600 seconds for a
catalog (`expires - created`); a longer one is refused with
`offer_signature_lifetime_exceeded` or `catalog_signature_lifetime_exceeded`.

## Error types

The module entry point exports `OfferVerifyError`, `NetworkError`, and
`MandateVerifyError`. Each carries a stable, language-independent
`code` string for programmatic handling. `OfferVerifyError` is thrown
by the offer and catalog verifiers, and by `configure` for a bad origin.
`verifyCatalog` throws `OfferVerifyError` with code `jwks_fetch_failed` when
its JWKS fetch fails; the error's `cause` is a `NetworkError` whose `code`
is one of `jwks_url_insecure`, `jwks_url_invalid`, `jwks_redirect_refused`,
`jwks_body_too_large`, `jwks_fetch_transport_error`, `jwks_fetch_4xx`,
`jwks_fetch_5xx`, `jwks_invalid_json`, `jwks_invalid_shape`. `MandateVerifyError` is
exported but never thrown by this bundle: it does not verify SD-JWT VC
mandates, so the class is there only so a merchant page that wraps that
flow can raise a consistently shaped error.

## Build

```
npm install
npm run build
```

Output: `dist/loader.umd.js` (CDN-ready; also the `unpkg` and `jsdelivr`
entry of this package) and `dist/loader.esm.js` (modern module import),
each with a `.sri` file. No source maps are shipped. A `.d.ts` is shipped
for window-bound globals (see `dist/loader.esm.d.ts`). The package
`exports` map exposes `./dist/*`, so `@oid4pay/cdn-oid4ac-merchant/dist/loader.umd.js`
resolves.

## Observability

The bundle dispatches `CustomEvent('oid4pay:metric', { detail })` on
every verifier and JWKS event. Wire one listener:

```js
window.addEventListener("oid4pay:metric", (ev) => {
  // ev.detail = { kind, name?, code?, attempt?, delayMs?, urlHint? }
  analytics.send("oid4pay." + ev.detail.kind, ev.detail);
});
```

The emitters never log the `Authorization` header, raw signature
bytes, or SD-JWT VC compact strings.

## Algorithm whitelist

OID4Pay signs with ML-DSA-65 (RFC 9964, FIPS 204) and nothing else.
WebCrypto has no ML-DSA, so the bundle carries `@noble/post-quantum`
(0.7.1, pinned exactly) and verifies with it; SHA-256 still comes from
the Web Crypto API.

| Surface | Accepted | Refused |
|---|---|---|
| Signed offer (RFC 9421) | `ml-dsa-65` | `ed25519`, `ecdsa-p256-sha256`, `hmac-sha256`, `rsa-pss-sha512`, any other |
| Signed catalog (RFC 9421) | `ml-dsa-65` | `ed25519`, `ecdsa-p256-sha256`, `hmac-sha256`, `rsa-pss-sha512`, any other |

The `alg` is checked before the `keyid` is looked up. The `keyid` must
name an AKP JWK whose `alg` is `ML-DSA-65`,
`{"kty":"AKP","alg":"ML-DSA-65","pub":...}`; neither alg spelling
stands in for the other. The merchant JWKS may carry other keys (an
X25519 `use: "enc"` key, for example): the verifier passes over every
member that is not a signing key and refuses only when the key the
`keyid` names is not an ML-DSA-65 key. A signature is 3309 bytes, so
the `Signature` header or catalog `signature` field is about 4.4 KB.

## Canonical JSON interop

Catalog and offer string fields are hashed as canonical JSON (sorted
keys, compact separators, UTF-8), including non-ASCII text (accented names like `café` or `naïve`), the characters
`<`, `>`, and `&`, and the line and paragraph separators U+2028 and
U+2029, which are all emitted as raw UTF-8.

## Threat model: what we verify and what we don't

The CDN bundle is the browser-side helper. The browser is a hostile
environment for trust-rooted code; the bundle's verifier scope is
deliberately narrow.

**The CDN verifies:**

- The RFC 9421 signed offer: `expires > now`, `created` skew,
  mandatory components (`@method`, `@target-uri`, `@authority`,
  `content-type`, `content-digest`), `Content-Digest` matches the
  canonical SHA-256 of the body, signature verifies under the
  merchant's per-store JWKS key (ML-DSA-65 only).
- The signed catalog body: the same canonical digest / signature
  pipeline as a signed offer, applied to the `OID4ACCatalog` body
  served from `/.well-known/oid4ac-catalog`.

**The CDN does NOT verify:**

- **SD-JWT VC mandates.** Mandate verification is deliberately kept
  out of the browser because (a) the merchant nonce / offer-digest
  store is application-private and (b) a browser-side verifier would
  expose the full disclosed claim set to the storefront DOM.
- **Re-fetch of the merchant JWKS on `keyid` miss.** The browser
  context is short-lived; a `keyid` miss surfaces as
  `offer_keyid_unknown` and the merchant typically resolves by
  re-fetching the offer / catalog with the up-to-date JWKS URL in
  the next request.
- **The amounts in the page markup.** `data-amount-minor`, `data-sku`
  and `data-currency` are read from the DOM and are untrusted until the
  wallet checks them against a signed offer.
- **Per-page rate limiting.** A storefront SHOULD enforce
  per-merchant rate limits at the edge (Cloudflare Workers, etc.);
  the CDN bundle is a pure verifier and does not throttle on
  its own.

## Version compatibility

| Bundle version | URL path | OID4AC wire version |
|---|---|---|
| 0.1.x | `/oid4ac-merchant/v1/` | 1.0, ML-DSA-65 offers only |

The bundle is served from that path once published; the CDN host
`cdn.oid4pay.com` is not live yet. A breaking change ships under a new path and the old bundle
stays at its path indefinitely, so a pinned `integrity` never stops
matching.

## Licence

MIT
