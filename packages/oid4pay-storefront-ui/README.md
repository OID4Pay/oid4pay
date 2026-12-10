# @oid4pay/storefront-ui

[![release](https://img.shields.io/github/v/release/OID4Pay/oid4pay)](https://github.com/OID4Pay/oid4pay/releases)
[![license](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

Reusable Svelte 5 components for the OID4Pay "Pay With Agent" storefront
checkout flow. Drop these into any SvelteKit storefront to add an
OID4AC-compatible payment option alongside your existing card checkout.

Ships with:

- `<PayWithAgentRadio>`: cart radio that appears only when its
  `enabled` prop is true (for example when the merchant has opted in).
- `<AgentCheckoutSheet>`: bottom sheet that renders a QR carrying the
  `oid4ac://pay?...` URI, polls the merchant's mandate-status proxy,
  and exposes a deep-link fallback for users on the same device as
  their wallet client.
- `<AgentCheckoutStatus>`: animated status indicator
  (waiting; presented; verifying; succeeded; failed).
- `<OfferSignatureBadge>`: small badge that consumes a signed-offer
  verification result (from `verifyOfferOnMount`, or computed on the
  server) and renders a green tick or a red warning.
- `useAgentCheckout(...)`: runes-based store factory that owns the
  poll loop and exposes status, mandate id, transaction id, receipt,
  and the encoded URI.
- `verifyOfferOnMount(url, { jwks })`: SvelteKit-friendly helper that
  fetches an offer URL and verifies the RFC 9421 signature in the
  browser. OID4Pay signs offers with ML-DSA-65 only (`alg="ml-dsa-65"`,
  an AKP key in the merchant JWKS); `ed25519` and `ecdsa-p256-sha256`
  offers are refused. A refusal carries the verifier's error `code`
  (`offer_alg_rejected`, `offer_signature_invalid`, ...).

## Install

The package is not on the npm registry yet. Install it from the
[v0.1.0 GitHub release](https://github.com/OID4Pay/oid4pay/releases/tag/v0.1.0):

```sh
npm install https://github.com/OID4Pay/oid4pay/releases/download/v0.1.0/oid4pay-storefront-ui-0.1.0.tgz
```

Offer verification needs nothing more: the package carries its own
ML-DSA-65 verifier (`@noble/post-quantum`, pinned to 0.7.1), because
WebCrypto has no ML-DSA. Node 20.19 or later is required to build and
test.

## Styling

The components use Tailwind v4 utility classes and shadcn-style semantic
colours (`bg-background`, `text-muted-foreground`, `bg-primary`, `border-input`,
...). The host app provides the Tailwind runtime, lets Tailwind scan this
package (`@source "../node_modules/@oid4pay/storefront-ui/dist";`), and maps
the semantic colour names to its own CSS variables with an `@theme inline`
block. The demo app's `src/app.css` shows the full mapping. You do not need
`@oid4pay/tokens` (published alongside this package, optional): any CSS
variables work. If you do use it, the variables it ships (`--background`,
`--primary`, ...) can fill the mapping.

## Quick start

```svelte
<script lang="ts">
    import {
        PayWithAgentRadio,
        AgentCheckoutSheet,
        useAgentCheckout
    } from '@oid4pay/storefront-ui';
    import { cart } from '$lib/cart.svelte.js';

    let sheetOpen = $state(false);

    // Getters keep the QR code and the deep link in step with the cart: the
    // store reads these values each time the URI is needed.
    const store = useAgentCheckout({
        merchantOfferUrl: 'https://shop.example.com/api/oid4ac/offer',
        merchantId: 'merch_demo',
        get amountMinor() {
            return cart.amountMinor;
        },
        get currency() {
            return cart.currency;
        },
        mandateStatusUrl: '/api/oid4ac/mandate-status'
    });

    function onRadioCheck() {
        cart.setPaymentMethod('oid4ac');
        sheetOpen = true;
        store.open();
    }

    function onSheetClose() {
        sheetOpen = false;
        store.cancel();
    }
</script>

<PayWithAgentRadio
    enabled={true}
    selected={cart.paymentMethod === 'oid4ac'}
    oncheck={onRadioCheck}
/>

<AgentCheckoutSheet open={sheetOpen} {store} onclose={onSheetClose} />
```

### Offer URL

`merchantOfferUrl` is the URL the agent fetches. Use an absolute `https://`
URL; `http://` is accepted only for localhost (`localhost`, `*.localhost`,
`127.0.0.1`, `[::1]`). A relative URL such as `/api/oid4ac/offer` is resolved
against `location.origin` when the code runs in a browser. Anywhere else (a
server render, a plain Node test) a relative URL cannot be resolved:
`buildOid4acPayUri` throws an `Oid4acUriError` with
`code === 'offer_url_relative_without_origin'`. Other codes are
`offer_url_required`, `offer_url_invalid`, `offer_url_scheme`,
`merchant_id_required`, `amount_invalid` and `currency_invalid`.
`verifyOfferOnMount` applies the same rules and returns the code on a refusal.

The `oid4acUri` getter builds the URI when it is read, so constructing the
store on the server does not throw; read it (by opening the sheet) in the
browser, or pass an absolute URL.

### Labels and text

Every component takes a `labels` prop: a partial object merged over English
defaults. One object can go to all four components; each reads only its own
keys.

```svelte
<script lang="ts">
    import type { StorefrontLabelsInput } from '@oid4pay/storefront-ui';

    const labels: StorefrontLabelsInput = {
        title: 'Mit KI-Agent bezahlen',
        instructions: 'Scannen Sie den Code mit Ihrem KI-Agenten.',
        fallbackButtonLabel: 'In Wallet öffnen',
        closeLabel: 'Schließen',
        cancelLabel: 'Abbrechen',
        radioLabel: 'Mit KI-Agent bezahlen',
        poweredBy: '', // an empty string hides the attribution line
        status: { waiting: { label: 'Warte auf den Agenten' } },
        errors: { agent_checkout_timeout: 'Der Agent hat nicht rechtzeitig geantwortet.' }
    };
</script>

<PayWithAgentRadio enabled selected={false} oncheck={onRadioCheck} {labels} />
<AgentCheckoutSheet open={sheetOpen} {store} onclose={onSheetClose} {labels} />
```

| Key | Used by | Default |
|---|---|---|
| `title`, `instructions`, `fallbackButtonLabel` | sheet | "Pay With Agent", "Scan with your AI agent or any OID4AC-compatible wallet.", "Open in wallet" |
| `closeLabel`, `cancelLabel`, `qrAlt`, `qrErrorPrefix` | sheet | "Close", "Cancel", "OID4AC payment QR code", "QR rendering failed" |
| `status.<state>.label`, `status.<state>.subtext` | status (and the sheet) | one pair per state: idle, waiting, presented, verifying, succeeded, failed |
| `mandateLabel`, `transactionLabel` | status (and the sheet) | "mandate", "txn" |
| `errors[errorCode]` | status (and the sheet) | none; wins over the description the store carries |
| `radioLabel`, `radioDescription`, `poweredBy` | radio | "Pay With Agent", "Scan a QR code with your AI agent to complete this checkout.", "powered by OID4Pay" |
| `badgePending`, `badgeValid`, `badgeInvalid`, `badgeUnknown`, `badgeInvalidDetail` | badge | "Verifying offer", "Signed offer verified", "Offer signature invalid", "Offer not verified", "invalid signature" |

The sheet's `title`, `instructions` and `fallbackButtonLabel` props still work
and take precedence over the same keys in `labels`. The text the store itself
produces on a failure (the timeout message, for example) is English; map the
store's `errorCode` through `labels.errors` to show your own.
`defaultLabels` and `resolveLabels` are exported if you need the full object.

## Tests

```sh
npm install
npm test
```

The tests cover radio render gating, sheet open-on-select, QR URI
shape, status transitions (idle to waiting, presented to succeeded), the
runes-store contract, offer signature verification (ML-DSA-65 vector,
refusals of other algorithms, tampered offers) and an end-to-end
storefront-demo smoke test.

## Demo app

```sh
npm ci && npm run build        # the demo links this package; build it first
cd examples/sveltekit-storefront-demo
npm ci
npm run build
```

The demo composes the components into a three-product storefront with a
mock mandate-status ladder. Not for deployment.

## License

MIT, for the code.

The OID4Pay name and mark are trademarks of OID4Pay B.V. and are not licensed
for any use that implies affiliation with, or endorsement by, OID4Pay B.V.
`<OfferSignatureBadge>` draws the OID4Pay mark next to a verified offer; keep
it only where the offer was verified by this package.
