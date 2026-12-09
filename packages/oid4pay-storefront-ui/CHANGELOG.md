# Changelog

All notable changes to `@oid4pay/storefront-ui` are documented here.
This file follows the [Keep a Changelog](https://keepachangelog.com/)
format and the package follows [Semantic Versioning](https://semver.org/).

## 0.1.0 - Initial public release

- Svelte 5 components for the OID4Pay "Pay With Agent" storefront checkout, for SvelteKit:
  `<PayWithAgentRadio>` (a cart radio that appears only when the merchant has opted in),
  `<AgentCheckoutSheet>` (a bottom sheet with a QR carrying the `oid4ac://pay?...` URI, mandate-status
  polling and a same-device deep-link fallback), `<AgentCheckoutStatus>` (waiting, presented,
  verifying, succeeded, failed) and `<OfferSignatureBadge>`.
- `useAgentCheckout(...)`: a runes-based store factory that owns the poll loop and exposes status,
  mandate id, transaction id, receipt and the encoded URI.
- Offer verification is ML-DSA-65 only. `verifyOfferSignature` and `verifyOfferOnMount` check an RFC 9421
  signature with `alg="ml-dsa-65"` against an AKP JWK whose `alg` is `ML-DSA-65`, in the browser or on
  the server, with the package's own verifier on `@noble/post-quantum` 0.7.1 and `@noble/hashes` 2.4.0
  (both pinned exactly). Offers signed with `ed25519` or `ecdsa-p256-sha256` are refused
  (`offer_alg_rejected`), a keyid that names an OKP or EC key is refused (`offer_alg_mismatch`), and
  other members of the merchant JWKS (an X25519 `use: "enc"` key, for example) are passed over.
  `OfferSignatureResult` carries `code`, the verifier's stable error code on a refusal.
- `buildOid4acPayUri`, `qrToDataUrl`, `qrToSvgString` and a Tailwind-aware `cn`. Offer URLs must be
  `https` (`http` only for localhost). A relative offer URL resolves against `location.origin` in a
  browser and throws a typed `Oid4acUriError` elsewhere. `verifyOfferOnMount` applies the same rules.
- `useAgentCheckout` builds `oid4acUri` on each read, so an `amountMinor` or `currency` getter keeps
  the QR code and the deep link in step with a changing cart.
- A `labels` prop on every component covers all user-visible text, with neutral English defaults
  (`defaultLabels`, `resolveLabels`). The attribution line can be changed or hidden. `title`,
  `instructions` and `fallbackButtonLabel` on the sheet keep working.
- Failure text is fully localisable: the checkout store sets no English text of its own. A
  failure shows `labels.errors[errorCode]`, else the merchant backend's `error_description`, else
  the localised failed subtext. `labels.errors` merges over the defaults.
- The sheet uses a per-instance `aria-labelledby` id (`$props.id()`, so Svelte 5.20 or later) and
  falls back to focusing the panel when it holds nothing focusable.
- An example SvelteKit storefront in `examples/sveltekit-storefront-demo`.
- Requires Node 20.19 or later (`engines.node`), the floor of `@noble/post-quantum`.
