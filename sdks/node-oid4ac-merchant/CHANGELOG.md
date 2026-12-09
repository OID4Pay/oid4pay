# Changelog

All notable changes to `@oid4pay/oid4ac-merchant` are documented here.
This file follows the [Keep a Changelog](https://keepachangelog.com/)
format and the package follows [Semantic Versioning](https://semver.org/).

## 0.1.0 - Initial public release

- ML-DSA-65 only (RFC 9964, FIPS 204). Keys are AKP JWKs
  (`{"kty":"AKP","alg":"ML-DSA-65","pub":...}`; a private JWK adds `priv`,
  the base64url 32-byte seed). Key helpers: `generateKeyPair`,
  `privateJwk`, `publicJwk`, `keyPairFromPrivateJwk`, `jwkThumbprint`,
  `MlDsaKeyError`.
- `verifyMandate` verifies OID4AC SD-JWT VC mandates: the issuer JWT and the
  holder key-binding JWT (KB-JWT) must be `ML-DSA-65`. Any other `alg`
  (EdDSA, ES256, HS256, RS256, `none`) is refused at the header, before a
  JWKS is fetched or a key is looked at. A header naming `crit` is refused.
  Issuer media types `dc+sd-jwt` and `vc+sd-jwt` are accepted.
- Holder binding through `cnf.jkt` (RFC 9449) or `cnf.jwk` (RFC 7800), with
  RFC 7638 thumbprints. Strict SD-JWT disclosure handling: reserved or
  duplicate names, repeated digests, malformed `_sd` entries and nested or
  recursive selective disclosure are refused.
- Required options, checked before any network or crypto work and refused
  with code `invalid_options` (no opt-out flag): `verifyMandate` needs
  `expectedIssuer` and `expectedNonce`; `verifyOffer` needs
  `expectedTargetUri`; `verifyCatalog` needs `expectedMerchant` and pins
  the fetched URL when `catalogUrl` is given.
  A call that configures only trusted issuers (at least one entry, and no AS
  JWKS) needs no expected issuer, since the list is the pin; an empty list
  does not satisfy the requirement, and an AS JWKS next to trusted issuers
  needs the expected issuer.
  Optional pins: `expectedOfferDigest`, `expectedAmountMinor`,
  `expectedCurrency` and `expectedPayee`.
- Every JWKS fetch is https only (http for `localhost`, `127.0.0.1` and
  `::1`), caps the body at 1 MiB, times out after 5 seconds including the
  body read, and never follows a redirect; violations throw a non-retryable
  `NetworkError` (`jwks_url_insecure`, `jwks_url_invalid`,
  `jwks_redirect_refused`, `jwks_body_too_large`). Inside `verifyMandate`
  and `verifyCatalog` a failed fetch is code `jwks_fetch_failed`, with the
  `NetworkError` as `cause`.
- Signature lifetimes are capped at 300 seconds for an offer and 600 seconds
  for a catalog (`offer_signature_lifetime_exceeded`,
  `catalog_signature_lifetime_exceeded`). A KB-JWT payload that is not a
  JSON object is `kb_jwt_payload_invalid`; a malformed `catalog_url` raises
  the typed verifier error, never a `TypeError`.
- ESM only; use `import()` from CommonJS.
- `trustedIssuers` option: SD-JWT VC credentials from explicitly listed
  third-party issuers (AP2 or Verifiable Intent shaped) verify under their
  own algorithms (`EdDSA` or `ES256`) on one isolated code path. An OID4Pay
  mandate never verifies on it.
- `verifyOffer`, `verifyCatalog` and `serveCatalog`: RFC 9421 HTTP Message
  Signatures with `alg="ml-dsa-65"` over schema.org Offer JSON-LD, with
  `Content-Digest` checks, a required target URI pin and `pickCheapestMatching` and
  `pickInStock` selection helpers.
- Structured errors (`MandateVerifyError`, `OfferVerifyError`,
  `NetworkError`) carrying stable `code` strings that do not change between
  releases.
- JWKS fetch through an in-process cache (300 s TTL and ceiling, shortened
  by a `Cache-Control: max-age`, skipped for `no-store`, forced refresh on a
  `kid` miss), with retry, exponential backoff and jitter on transport and
  5xx failures.
- Optional, off-by-default observability: a structural `Observer` shim and
  an `OTelAdapter` that bridges the JWKS fetch lifecycle into spans and a
  duration histogram and propagates W3C `traceparent`. The OpenTelemetry
  peers (`@opentelemetry/api` 1.9 or later, `@opentelemetry/core` 2.8 or
  later) are optional and loaded lazily, so the package imports without
  them.
- `examples/try-the-verifier.mjs`, run with `npx @oid4pay/oid4ac-merchant`: mints a
  sample mandate and shows what a merchant accepts and refuses. Offline, no
  payment.
- Requires Node 20.19 or later, the floor of `@noble/post-quantum` 0.7.1
  (pinned exactly), which supplies ML-DSA-65.
