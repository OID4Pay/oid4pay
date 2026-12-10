# @oid4pay/ui

[![release](https://img.shields.io/github/v/release/OID4Pay/oid4pay)](https://github.com/OID4Pay/oid4pay/releases)
[![license](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

Framework-neutral, **Tailwind-free** Svelte 5 component library for OID4Pay.
Every component styles itself with a scoped `<style>` block driven only by the
[`@oid4pay/tokens`](https://github.com/OID4Pay/oid4pay/tree/main/packages/oid4pay-tokens) custom
properties, so the same components render identically on a prerendered plain-CSS
site and on a Tailwind app (SSR) with no utility-class runtime and no visual
drift. The kit has two parts: generic primitives for any app (buttons, cards,
form fields, status badges, a theme toggle, an accessible drawer) and site
components, the OID4Pay marketing and documentation sections, shipped as a
reference.

## Install

The packages are not on the npm registry yet. Install both from the
[v0.1.0 GitHub release](https://github.com/OID4Pay/oid4pay/releases/tag/v0.1.0) in one command, so `@oid4pay/tokens`
resolves from the release too:

```sh
npm install https://github.com/OID4Pay/oid4pay/releases/download/v0.1.0/oid4pay-tokens-0.1.0.tgz https://github.com/OID4Pay/oid4pay/releases/download/v0.1.0/oid4pay-ui-0.1.0.tgz
```

Then import the token CSS once at the app root and (optionally) a dark strategy:

```css
@import '@oid4pay/tokens/tokens.css';
@import '@oid4pay/tokens/dark-class.css'; /* class-based dark, used with ThemeToggle */
```

## Usage

```svelte
<script>
  import { Button, Card, StatusBadge, Code, ThemeToggle } from '@oid4pay/ui';
</script>

<Card.Root>
  <Card.Header>
    <Card.Title>Mandate</Card.Title>
    <Card.Description>Bound authorisation</Card.Description>
  </Card.Header>
  <Card.Content>
    <StatusBadge variant="success" label="Active" />
    <Code lang="json" src={`{ "amount": "4.99" }`} />
  </Card.Content>
</Card.Root>
```

### No-flash theme init

Add the shipped init script to `<head>` (render-blocking, before stylesheets)
so the correct theme paints on the first frame. It is exported at
`@oid4pay/ui/theme-init.js` (resolves to `dist/theme-init.js`) and reads the
same `localStorage` key (`mode-watcher-mode`) and `dark` class as the runtime
controller.

## Entry points

| Import | What |
|---|---|
| `@oid4pay/ui` | All components + `cn` + the theme controller |
| `@oid4pay/ui/components` | The component barrel only |
| `@oid4pay/ui/theme` | `ThemeToggle` + the `theme` controller and helpers |
| `@oid4pay/ui/utils` | The `cn` class combiner |
| `@oid4pay/ui/theme-init.js` | The no-flash `<head>` script (static asset) |

## Primitives

Generic building blocks, usable in any application.

**Primitives:** `Button` (primary/secondary/ghost/destructive; `href` -> `<a>`),
`Card` (+ Header/Title/Description/Content/Footer), `Badge`, `StatusBadge`,
`StatusBanner` (= `Callout` = `Banner`), `Eyebrow`, `Section` (layout band with a
`tone`, incl. a brand/navy band), `Input`, `Label`, `Breadcrumb`, `PageHeader`,
`EmptyState`, `Skeleton`, `Table` (accessible: always a `<caption>`, `scope=col`
headers, an opt-in `scope=row` header column), `Code` (string-prop wire-shape
block; literal `{`/`}`/`<` are inert).

**A11y:** `NavDrawer` (focus-trapped slide-over, `bind:open`, Escape, focus
restore, reduced-motion), `SkipLink` (visually hidden until focus, targets
`#main`).

**Shell:** `SiteHeader` and `SiteFooter` (composable; the consumer supplies
brand / nav / actions / columns via snippets, integrated mobile drawer).

**Theme:** `ThemeToggle` + the exported `theme` controller (class-based `.dark`).

## Site components

The OID4Pay marketing and documentation sections, shipped as a reference for
the public site: `Hero`, `PageHero`, `SectionHead`, `CtaBand`, `FeatureCard`,
`StepGrid`, `Faq`, `FactsLedger`, `CredibilityStrip`, `EvidenceTrail`,
`FourChecks`, `HowItWorksStory`, `WhereItRuns`, `VerifierTerminal`, `AgentRun`
(a simulated agent run a visitor can try to push out of bounds), `MandateCard`,
`ApprovalCard`, `Bounds`, `BoundsCompare`, `CheckList`, `Fingerprint`, `Photo`,
`Marker`, `Sticker`, `Prose`, `Icon`.

Their default copy is OID4Pay's own and describes the OID4Pay product. Pass your
own text through props and snippets, or treat them as a worked example rather
than a general-purpose kit.

## Design constraints

- **Tailwind-free.** Scoped `<style>` + token custom properties only.
- **SSR / prerender safe.** No module-level `window`/`document`/`localStorage`;
  all browser access is guarded in effects or event handlers.
- **Colorblind-safe status.** `StatusBadge`/`StatusBanner` encode state by icon
  + text + luminance-distinct token color, never hue alone.
- **Svelte 5 runes only**, TypeScript, exported types.

## Build

```sh
npm install
npm run build   # svelte-kit sync && svelte-package -i src/lib -o dist
npm run check   # svelte-check
npm test        # vitest
```

## License

MIT, for the code.

The OID4Pay name and the OID4Pay marks (including the logo drawn by `BrandMark`)
are trademarks of OID4Pay B.V. and are not licensed for any use that implies
affiliation with, or endorsement by, OID4Pay B.V.

A few small icon glyphs are derived from Lucide and Feather (ISC and MIT); see
[`NOTICE`](./NOTICE).
