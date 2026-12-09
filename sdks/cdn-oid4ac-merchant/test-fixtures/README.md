# Cross-host fixtures

Reference HTML snippets the CDN bundle was validated against.
Each fixture is the storefront output before OID4Pay touches it; the
loader script tag plus the `[data-oid4ac-offer]` element are the only
new markup the merchant has to add.

| Fixture | Host | Notes |
|---|---|---|
| `01-raw-html.html` | Plain HTML5 | Static page; loader auto-mounts on `DOMContentLoaded`. |
| `02-wix.html` | Wix HTML embed | Wix wraps user HTML in `<div class="W3LhUVZ">`; the loader walks past the wrapper. |
| `03-squarespace.html` | Squarespace Code Block | Code block sandboxes nothing; same flow as raw HTML. |
| `04-shopify-liquid.html` | Shopify section | Liquid-templated SKU + amount; the loader reads the rendered DOM. |
| `05-webflow.html` | Webflow CMS | CMS-bound `[data-amount-minor]` value; loader observes mutation hydration. |

After installing the bundle, opening any fixture in a real browser
should show the inline "Pay With Agent" button and a modal handoff to
`https://wallet.oid4pay.com/approve?offer=<digest>`. The fixtures
themselves are static, so a quick `python -m http.server` (or any
static server) inside this directory is enough.

## CSP posture

Every fixture is served without `unsafe-inline` / `unsafe-eval`; the
bundle's only injected DOM is programmatic element creation and inline
style properties on those elements. A storefront publisher pinning
`Content-Security-Policy: script-src 'self' https://cdn.oid4pay.com;`
sees the loader execute end-to-end.

## Reproducing a fixture

The HTML in each file is the literal output of the named host's
"raw HTML" or "embed code" feature with the OID4Pay snippet pasted in.
None of these fixtures depend on the host's logged-in administration
state at runtime.
