# Changelog

All notable changes to `@oid4pay/ui` are documented here.
This file follows the [Keep a Changelog](https://keepachangelog.com/)
format and the package follows [Semantic Versioning](https://semver.org/).

## 0.1.0 - Initial public release

- Svelte 5 (runes) component library, Tailwind-free: every component styles itself with a scoped
  `<style>` block driven only by the `@oid4pay/tokens` custom properties, so it renders identically
  on a prerendered plain-CSS site and on a Tailwind app with SSR. TypeScript types throughout.
- Primitives: `Button`, `Card` (+ Header/Title/Description/Content/Footer), `Badge`, `StatusBadge`,
  `StatusBanner`, `Eyebrow`, `Section` (tones including `deep` and `strong`, curved `edges`), `Input`,
  `Label`, `Breadcrumb`, `PageHeader`, `EmptyState`, `Skeleton`, `Table` and `Code` (highlight.js).
- Accessibility components: `NavDrawer` (focus trap, Escape, focus restore) and `SkipLink`.
- Shell: `SiteHeader`, `SiteFooter` and `BrandMark`.
- Theme: `ThemeToggle` and a class-based `theme` controller, plus a no-flash `<head>` script at
  `@oid4pay/ui/theme-init.js`.
- Colorblind-safe status encoding: icon plus text plus a luminance-distinct token colour, never hue
  alone.
- Marketing and documentation components in the OID4Pay look: `Hero`, `PageHero`, `SectionHead`,
  `CtaBand`, `FeatureCard`, `StepGrid`, `Faq`, `VerifierTerminal`, `MandateCard`, `ApprovalCard`,
  `Bounds`, `BoundsCompare`, `CheckList`, `Fingerprint`, `Photo`, `Marker`, `Sticker` and more.
- `AgentRun`: a simulated agent run (transcript, what was signed, what the merchant checked) with
  buttons a visitor can use to push the agent out of bounds. Server-rendered finished state, motion
  only when welcome, pauses off screen, announces a visitor's result once.
- Mandate helpers exported as `MANDATE`, `MANDATE_ITEMS`, `MANDATE_FAULTS`, `MANDATE_SEED` and
  `evaluate`.
- Entry points: `@oid4pay/ui`, `/components`, `/theme`, `/utils`, and `/theme-init.js`.
- `NOTICE` carries the ISC (Lucide) and MIT (Feather) licence texts for the few icon glyphs derived
  from those sets. The OID4Pay name and marks are trademarks of OID4Pay B.V.; the MIT licence covers
  the code only.
- `sideEffects` declares CSS and Svelte files, so bundlers can tree-shake the rest.
