# Changelog

All notable changes to `oid4pay-oid4ac` (Python) are documented here.
This file follows the [Keep a Changelog](https://keepachangelog.com/)
format and the package follows [Semantic Versioning](https://semver.org/).

## 0.1.0 - Initial public release

- Requires `joserfc` 1.7.6 or later (earlier releases carry published
  advisories) and, for the `otel` extra, OpenTelemetry 1.45.2 or later.
- Signs and verifies with ML-DSA-65 only (FIPS 204, JOSE form of
  RFC 9964; JWK `kty` `AKP`). A mandate, its KB-JWT, an RFC 9421 offer
  or catalog signature that names any other algorithm (`EdDSA`,
  `ES256`, `RS256`, HMAC, `none`) is refused at the algorithm gate,
  before any key is resolved or any JWKS is fetched.
- `verify_mandate` verifies OID4AC SD-JWT VC mandates: issuer JWT
  signature against the Authorization Server JWKS, canonical claim set
  (including `exp`, `nbf` and `iat` windows), RFC 8707 audience binding,
  disclosure unfolding with strict structure checks, and the Key-Binding
  JWT proof of possession. Holder binding through `cnf.jkt` (RFC 9449) or
  `cnf.jwk` (RFC 7800), with RFC 7638 thumbprints over `alg`, `kty`, `pub`.
  Issuer JWT media types `dc+sd-jwt` and `vc+sd-jwt` are accepted.
- Required pins: `verify_mandate` needs `expected_issuer` and
  `expected_nonce`; `verify_offer` needs `expected_target_uri`;
  `verify_catalog` needs `expected_merchant`. A missing or empty value
  raises the SDK error with code `invalid_options` and a message naming
  the option, before any network or crypto work. There is no opt-out
  flag. The KB-JWT nonce is checked on every presentation.
  A call that configures only trusted issuers (at least one entry, and no AS
  JWKS) needs no expected issuer, since the list is the pin; an empty list
  does not satisfy the requirement, and an AS JWKS next to trusted issuers
  needs the expected issuer.
- Optional pins on the verified mandate: `expected_offer_digest`,
  `expected_amount_minor`, `expected_currency` and `expected_payee`.
- Optional `trusted_issuers` (a list of `TrustedIssuer`): SD-JWT VC
  credentials from explicitly listed third-party issuers (such as AP2 or
  Verifiable Intent shaped credentials) verify under their issuer's own
  algorithm (`ML-DSA-65`, `EdDSA` or `ES256`) in one isolated module, and
  return a `VerifiedTrustedCredential`. This is the only path on which a
  classical signature verifies.
- `verify_offer` verifies RFC 9421 signed offers: signature-base
  assembly, `Content-Digest` body integrity (RFC 9530), and the
  `ml-dsa-65` signature under an AKP JWK. A signature may live at most
  300 seconds (`expires - created`) for an offer and 600 seconds for a
  catalog; a longer one is refused.
- `serve_catalog` and `verify_catalog` sign and verify OID4AC catalogs
  with per-item canonical `offer_digest`; `pick_in_stock` and
  `pick_cheapest_matching` select items from a verified catalog.
  `merchant_signing_key` is a private AKP JWK or a `cryptography`
  `MLDSA65PrivateKey`.
- `JWKSCache`: thread-safe in-process JWKS cache with a 300 second TTL
  and ceiling (shortened by a `Cache-Control: max-age`, skipped for
  `no-store`) and a `kid`-miss refresh. JWKS fetches retry with exponential backoff
  and jitter on 5xx and transport errors; 4xx surfaces immediately.
  Entries with `use=enc` are skipped. Every JWKS fetch requires `https`
  (plain `http` only for `localhost`, `127.0.0.1` and `::1`), never
  follows a redirect, reads at most 1 MiB and runs inside a 5 second
  timeout; violations raise a non-retryable `NetworkError`
  (`jwks_url_insecure`, `jwks_url_invalid`, `jwks_redirect_refused`,
  `jwks_body_too_large`). Inside `verify_mandate` and `verify_catalog` a
  failed fetch is code `jwks_fetch_failed`, with the `NetworkError` as
  `__cause__`. A KB-JWT payload that is not a JSON object is
  `kb_jwt_payload_invalid`.
- Structured errors (`MandateVerifyError`, `OfferVerifyError`,
  `NetworkError`) with stable, language-independent `code` strings, all
  deriving from the common base `OID4PayError`. They keep their
  `ValueError` / `RuntimeError` bases. Malformed input of any kind
  raises one of them, never a bare exception.
- `python -m oid4pay_oid4ac.try_the_verifier` mints a sample mandate and
  shows what a merchant accepts and refuses. Offline, no payment.
- Optional OpenTelemetry adapter behind the `[otel]` extra, off by
  default: the SDK core never imports OpenTelemetry until a consumer
  constructs the adapter.
- Python 3.10 or later; requires `cryptography` 50 up to (not
  including) 53 for ML-DSA-65. Ships a `py.typed` marker.
