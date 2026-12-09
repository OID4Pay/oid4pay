// Primitives
export { default as Button } from './primitives/Button.svelte';
export type { ButtonVariant, ButtonSize } from './primitives/Button.svelte';
export { default as Badge } from './primitives/Badge.svelte';
export type { BadgeVariant } from './primitives/Badge.svelte';
export { default as StatusBadge } from './primitives/StatusBadge.svelte';
export { default as StatusBanner } from './primitives/StatusBanner.svelte';
// Callout / Banner are the documented names for the block status notice.
export { default as Callout } from './primitives/StatusBanner.svelte';
export { default as Banner } from './primitives/StatusBanner.svelte';
export { STATUS_ICON_PATHS } from './primitives/StatusBanner.svelte';
export type { StatusVariant } from './primitives/StatusBanner.svelte';
export { default as Eyebrow } from './primitives/Eyebrow.svelte';
export type { EyebrowTone } from './primitives/Eyebrow.svelte';
export { default as Section } from './primitives/Section.svelte';
export type { SectionTone } from './primitives/Section.svelte';
export { default as Input } from './primitives/Input.svelte';
export { default as Label } from './primitives/Label.svelte';
export { default as Breadcrumb } from './primitives/Breadcrumb.svelte';
export { default as PageHeader } from './primitives/PageHeader.svelte';
export { default as EmptyState } from './primitives/EmptyState.svelte';
export { default as Skeleton } from './primitives/Skeleton.svelte';
export { default as Table } from './primitives/Table.svelte';
export type { TableColumn } from './primitives/Table.svelte';
export { default as Code } from './primitives/Code.svelte';

// Card (namespaced bundle + individual parts)
export * as Card from './card/index.js';
export {
	Card as CardRoot,
	CardHeader,
	CardTitle,
	CardDescription,
	CardContent,
	CardFooter
} from './card/index.js';

// Marketing (public-site composition components)
export { default as PageHero } from './marketing/PageHero.svelte';
export type { PageHeroTone } from './marketing/PageHero.svelte';
export { default as Hero } from './marketing/Hero.svelte';
export { default as AgentRun } from './marketing/AgentRun.svelte';
export { INTRO as AGENT_RUN_INTRO, SCENARIOS as AGENT_RUN_SCENARIOS } from './marketing/agent-run.js';
export type { Step as AgentRunStep, Scenario as AgentRunScenario } from './marketing/agent-run.js';
export { default as Bounds } from './marketing/Bounds.svelte';
export type { BoundsState, BoundsArm, BoundsOffset } from './marketing/Bounds.svelte';
export { default as MandateCard } from './marketing/MandateCard.svelte';
export type { MandateStage } from './marketing/MandateCard.svelte';
export { default as Fingerprint } from './marketing/Fingerprint.svelte';
export { default as BoundsCompare } from './marketing/BoundsCompare.svelte';
export { default as CheckList } from './marketing/CheckList.svelte';
export { default as Marker } from './marketing/Marker.svelte';
export { default as Sticker } from './marketing/Sticker.svelte';
export type { StickerTone } from './marketing/Sticker.svelte';
export { default as Photo } from './marketing/Photo.svelte';
export type { PhotoShape } from './marketing/Photo.svelte';
export { default as ApprovalCard } from './marketing/ApprovalCard.svelte';
export type { ApprovalState } from './marketing/ApprovalCard.svelte';
export { default as StepGrid } from './marketing/StepGrid.svelte';
export type { StepCell } from './marketing/StepGrid.svelte';
export { fingerprint, fnv1a } from './marketing/fingerprint.js';
export {
	ITEMS as MANDATE_ITEMS,
	FAULTS as MANDATE_FAULTS,
	MANDATE,
	MANDATE_SEED,
	evaluate,
	formatMoney
} from './marketing/mandate.js';
export type { ItemId, Fault, Outcome, CheckResult } from './marketing/mandate.js';
export { default as Icon, ICON_PATHS } from './marketing/Icon.svelte';
export type { IconName } from './marketing/Icon.svelte';
export { default as FourChecks } from './marketing/FourChecks.svelte';
export type { CheckRow } from './marketing/FourChecks.svelte';
export { default as HowItWorksStory } from './marketing/HowItWorksStory.svelte';
export type { StoryStep } from './marketing/HowItWorksStory.svelte';
export { default as StoryVisual } from './marketing/StoryVisual.svelte';
export { default as WhereItRuns } from './marketing/WhereItRuns.svelte';
export type { RunNode } from './marketing/WhereItRuns.svelte';
export { default as VerifierTerminal } from './marketing/VerifierTerminal.svelte';
export type { TerminalTab, OutLine, OutKind } from './marketing/VerifierTerminal.svelte';
export { default as EvidenceTrail } from './marketing/EvidenceTrail.svelte';
export type { TrailItem } from './marketing/EvidenceTrail.svelte';
export { default as CredibilityStrip } from './marketing/CredibilityStrip.svelte';
export type { CredItem } from './marketing/CredibilityStrip.svelte';
export { default as FactsLedger } from './marketing/FactsLedger.svelte';
export { default as Faq } from './marketing/Faq.svelte';
export type { FaqItem } from './marketing/Faq.svelte';
export { default as FeatureCard } from './marketing/FeatureCard.svelte';
export type { FeatureCardSize } from './marketing/FeatureCard.svelte';
export { default as CtaBand } from './marketing/CtaBand.svelte';
export { default as SectionHead } from './marketing/SectionHead.svelte';
export type { SectionHeadAlign } from './marketing/SectionHead.svelte';
export { default as Prose } from './marketing/Prose.svelte';

// Two groups: the marketing components above plus Button, Section, Eyebrow,
// Table, Code and the shell, theme and a11y components make up a content-site kit;
// the app primitives (the Card system, Badge, PageHeader, Input, Label,
// StatusBadge, StatusBanner/Callout/Banner, EmptyState, Skeleton, Breadcrumb,
// NavDrawer) suit application UIs.

// A11y
export { default as NavDrawer } from './a11y/NavDrawer.svelte';
export { default as SkipLink } from './a11y/SkipLink.svelte';

// Shell
export { default as SiteHeader } from './shell/SiteHeader.svelte';
export { default as SiteFooter } from './shell/SiteFooter.svelte';
export { default as BrandMark } from './shell/BrandMark.svelte';
export type { BrandMarkSize } from './shell/BrandMark.svelte';

// Theme
export { default as ThemeToggle } from './theme/ThemeToggle.svelte';
