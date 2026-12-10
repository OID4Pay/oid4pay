# @oid4pay/tokens

[![release](https://img.shields.io/github/v/release/OID4Pay/oid4pay)](https://github.com/OID4Pay/oid4pay/releases)
[![license](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

Design tokens for OID4Pay: a cream page with cobalt bands, a sun-yellow highlighter, an ink navy
for text, Bricolage Grotesque and Instrument Sans type, and space, radius, elevation and motion
scales. Every text pair meets WCAG 2.1 AA (checked by
`scripts/check-contrast.mjs`). Framework-neutral CSS that works equally well
with a plain-CSS site or a Tailwind app, so several surfaces resolve to one set
of named values.

## Install

The package is not on the npm registry yet. Install it from the
[v0.1.0 GitHub release](https://github.com/OID4Pay/oid4pay/releases/tag/v0.1.0):

```sh
npm install https://github.com/OID4Pay/oid4pay/releases/download/v0.1.0/oid4pay-tokens-0.1.0.tgz
```

## Layers

| File | What | Layered? |
|---|---|---|
| `fonts.css` | Bricolage Grotesque and Instrument Sans `@font-face` (latin, latin-ext) and metric-matched fallbacks | no |
| `primitives.css` | Raw scales: cobalt, sun, cream, ink, navy, status HSL ramps; type, space, radius, elevation, motion | no (`:root`) |
| `semantic.css` | The light theme as `var()` references: `--primary`, `--background`, `--success`, ... Also `.op-theme-light` for subtrees | no (`:root`) |
| `dark-class.css` | Dark roles on `.dark` (use with a toggle) or `.op-theme-dark` (any subtree) | no |
| `base.css` | Border reset, body typography, focus-visible ring, reduced-motion, `.sr-only` | `@layer base` |
| `theme-brand.css` | Marketing only: the `--mk-*` roles for cream, cobalt and ink grounds, the band colours | no (`:root`) |
| `tokens.css` | Convenience bundle: fonts + primitives + semantic + base | declares layer order |

Colors are stored as bare HSL channel triples, so you write
`hsl(var(--primary))` and can add alpha: `hsl(var(--primary) / 0.5)`.

## Usage

Light only:

```css
@import '@oid4pay/tokens/tokens.css';
```

With a user-controlled dark toggle:

```css
@import '@oid4pay/tokens/tokens.css';
@import '@oid4pay/tokens/dark-class.css';
```

Marketing surface adds the brand theme:

```css
@import '@oid4pay/tokens/theme-brand.css';
```

## Single source of truth

Each token is declared exactly once in `semantic.css` / `dark-class.css`, so
every surface that imports this package resolves to identical values (a cascade
layer cannot change a value declared in a single place). `base.css` stays in
`@layer base` so a consumer's own utilities (for example Tailwind) still win
over the shared resets.

## License

MIT, for the CSS, the tokens and the code.

The OID4Pay name and the marks in `brand/` (the mark, the lockups, the favicon and the icons) are
trademarks of OID4Pay B.V. and are not licensed for any use that implies affiliation with, or
endorsement by, OID4Pay B.V.

## Fonts and brand assets

`fonts/` holds the subset variable font files for Bricolage Grotesque and
Instrument Sans, both under the SIL Open Font License 1.1 (`fonts/OFL.txt`;
copyright lines in `NOTICE`). Geist Mono is named in `--font-mono` but is not
bundled; load it yourself or the monospace system stack applies.

`brand/` holds the single geometry source for the logo (`mark.js`) and the generated SVG, PNG and
icon files (marks, lockups, favicon, icon set and web manifest). Their use is subject to the
trademark note under License.

## Checks

```sh
node scripts/check-contrast.mjs        # every text and UI pair, both themes
node scripts/check-tw-collisions.mjs   # token names that Tailwind v4 also defines (run where tailwindcss is installed)
```
