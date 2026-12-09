# Changelog

All notable changes to `@oid4pay/cdn-oid4ac-merchant` are documented
here. This file follows the [Keep a Changelog](https://keepachangelog.com/)
format and the bundle follows [Semantic Versioning](https://semver.org/).

## 0.1.0 - Initial public release

- Verifies RFC 9421 signed offers in the browser. ML-DSA-65 only
  (`alg="ml-dsa-65"`, RFC 9964, FIPS 204); every other algorithm,
  including `ed25519` and `ecdsa-p256-sha256`, is refused at the
  algorithm gate with `offer_alg_rejected`.
- Verifies `Content-Digest` against the canonical SHA-256 of the offer
  body, the mandatory covered components, `created` skew and `expires`.
- Resolves the signing key from the merchant JWKS by `keyid`; the key
  must be an AKP JWK with `"alg":"ML-DSA-65"`. Members that are not
  signing keys (an X25519 `use: "enc"` key, for example) are passed over.
- Verifies the OID4AC signed catalog served from
  `/.well-known/oid4ac-catalog` through the same pipeline
  (`verifyCatalog`), with `pickInStock` and `pickCheapestMatching`
  selection helpers.
- Computes the canonical offer digest (`canonicalOfferDigest`) with the
  same canonical JSON form as the server SDKs, so the digest of a given
  body is identical in every SDK. The button's own digest is computed over
  the offer attributes in the page DOM, not over the signed body, so it
  differs from the digest of a signed offer or catalog item; DOM amounts
  are untrusted until the wallet checks them against a signed offer.
- Auto-mounts a "Pay With Agent" button on any `[data-oid4ac-offer]`
  element and opens the wallet approve flow as a sandboxed modal, with
  popup and same-tab navigation fallbacks for locked-down CSP hosts.
- Exposes `OID4Pay.configure({ merchantId, walletOrigin })` and the
  `version` string (global and ESM named export). The wallet origin, from
  `configure` or the loader's `data-wallet-origin`, must be https (http for
  `localhost`, `127.0.0.1` and `::1`).
- Required options, refused with `OfferVerifyError` code `invalid_options`
  before any network or crypto work (no opt-out flag): `verifyOffer` needs
  `expectedTargetUri` and `verifyCatalog` needs `expectedMerchant`; the
  fetched URL is pinned when `catalogUrl` is given. A malformed
  `catalog_url` raises `catalog_signature_malformed`.
- `verifyCatalog` given a JWKS URL fetches it https only (http for
  `localhost`, `127.0.0.1` and `::1`), caps the body at 1 MiB, times out
  after 5 seconds and never follows a redirect. A failed fetch is
  `OfferVerifyError` code `jwks_fetch_failed` whose `cause` is a
  `NetworkError` (`jwks_url_insecure`, `jwks_url_invalid`,
  `jwks_redirect_refused`, `jwks_body_too_large`, and the transport, status
  and body codes). `verifyOffer` never fetches. There is no retry and no
  cache.
- Signature lifetimes are capped at 300 seconds for an offer and 600 seconds
  for a catalog (`offer_signature_lifetime_exceeded`,
  `catalog_signature_lifetime_exceeded`).
- Structured error types (`OfferVerifyError`, `NetworkError`,
  `MandateVerifyError`) with stable `code` strings.
- Observability: dispatches `CustomEvent('oid4pay:metric')` on every
  verifier and JWKS event, with no overhead when no listener is
  attached.
- Ships UMD and ESM bundles with Subresource Integrity manifests, built
  with esbuild and published without source maps. Bundles
  `@noble/post-quantum` 0.7.1 (pinned exactly, a dev dependency because the
  bundle inlines it), about 16 KB gzipped, inside a 30 KB budget.
- ESM-only npm package; `exports` also exposes `./dist/*` (the UMD file is
  the `unpkg` and `jsdelivr` entry). Building and testing need Node 20.19
  or later.

[Keep a Changelog]: https://keepachangelog.com/
[Semantic Versioning]: https://semver.org/
