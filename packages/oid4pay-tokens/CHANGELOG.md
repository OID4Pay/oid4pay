# Changelog

All notable changes to `@oid4pay/tokens` are documented here.
This file follows the [Keep a Changelog](https://keepachangelog.com/)
format and the package follows [Semantic Versioning](https://semver.org/).

## 0.1.0 - Initial public release

- Framework-neutral design tokens as CSS: a cream page with cobalt bands, a sun-yellow highlighter,
  an ink navy for text and a deep navy dark theme. Every text pair meets WCAG 2.1 AA in both themes
  and on the marketing grounds (75 pairs, checked by `scripts/check-contrast.mjs`).
- Colours stored as bare HSL channel triples, so `hsl(var(--primary) / 0.5)` works.
- Layers: `fonts.css`, `primitives.css`, `semantic.css`, `dark-class.css` (`.dark` or
  `.op-theme-dark`), `base.css` (`@layer base`), `theme-brand.css` (`--mk-*` roles for cream, white,
  cobalt and ink grounds) and the `tokens.css` bundle that declares layer order.
- Type: Bricolage Grotesque (display), Instrument Sans (text) and a Geist Mono token for machine
  data, with metric-matched fallback faces. Fluid display sizes. Space, radius, elevation and motion
  scales.
- `fonts/` with the subset variable faces and the SIL Open Font License text; `NOTICE` lists the
  copyright lines.
- `brand/` logo geometry (`mark.js`), SVG marks and lockups, favicon and icon set, web manifest and
  `brand/fingerprint.js`. The MIT licence covers the CSS, tokens and code; the OID4Pay name and the
  marks are trademarks of OID4Pay B.V.
- `npm test` runs the contrast check.
- Checks: `scripts/check-contrast.mjs` and `scripts/check-tw-collisions.mjs`.
