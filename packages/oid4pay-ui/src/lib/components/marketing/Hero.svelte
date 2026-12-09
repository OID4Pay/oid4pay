<!--
	Hero: the home page's cobalt band. Left: an eyebrow pill, a two-tone display
	headline (context quiet, promise bright, one Marker word), the lead, the
	actions and a status line. Right: the visual (a photo collage with the
	approval card). The band ends in a shallow curve into the cream page.

	Load choreography (CSS only, visible by default, skipped under reduced
	motion): the headline lines rise 14px with a 90ms stagger, the lead and
	actions follow, then the collage pieces pop in on their own delays.

	The headline is a snippet; wrap each line in `<span class="op-hero__line">`
	and add `op-hero__line--quiet` to the line that sets context.
-->
<script lang="ts">
	import Eyebrow from '../primitives/Eyebrow.svelte';
	import type { Snippet } from 'svelte';

	interface Props {
		eyebrow?: string;
		title: Snippet;
		lead?: string;
		actions?: Snippet;
		status?: Snippet;
		visual?: Snippet;
		class?: string;
	}

	let { eyebrow = undefined, title, lead = undefined, actions, status, visual, class: className = '' }: Props = $props();
</script>

<section class="op-hero op-on-brand {className}" aria-labelledby="op-hero-title">
	<div class="op-hero__inner">
		<div class="op-hero__copy">
			{#if eyebrow}<Eyebrow tone="on-brand">{eyebrow}</Eyebrow>{/if}
			<h1 id="op-hero-title" class="op-hero__title">{@render title()}</h1>
			{#if lead}<p class="op-hero__lead">{lead}</p>{/if}
			{#if actions}<div class="op-hero__actions">{@render actions()}</div>{/if}
			{#if status}<p class="op-hero__status">{@render status()}</p>{/if}
		</div>
		{#if visual}<div class="op-hero__visual">{@render visual()}</div>{/if}
	</div>
	<div class="op-hero__wave" aria-hidden="true"></div>
</section>

<style>
	.op-hero {
		position: relative;
		isolation: isolate;
		overflow: hidden;
		background-color: hsl(var(--band-brand, var(--primary)));
		color: hsl(var(--mk-text-1, var(--primary-foreground)));
	}
	/* Two soft lights: one lifts the top right, one warms the bottom left. */
	.op-hero::before {
		content: '';
		position: absolute;
		inset: 0;
		z-index: -1;
		background:
			radial-gradient(60% 80% at 82% 18%, hsl(0 0% 100% / 0.16), transparent 60%),
			radial-gradient(40% 50% at 8% 100%, hsl(var(--sun-400) / 0.14), transparent 70%);
	}

	.op-hero__inner {
		display: grid;
		gap: clamp(2rem, 4vw, 3.5rem);
		max-width: var(--container-max);
		margin: 0 auto;
		padding: clamp(1.25rem, 3vw, 2.25rem) clamp(1.25rem, 4vw, 2rem) clamp(5.5rem, 9vw, 8rem);
	}
	@media (min-width: 64rem) {
		.op-hero__inner {
			grid-template-columns: minmax(0, 1.2fr) minmax(0, 1fr);
			align-items: center;
		}
	}

	.op-hero__title {
		margin: clamp(1.25rem, 2.5vw, 1.75rem) 0 0;
		font-family: var(--font-display);
		font-size: var(--text-display);
		font-weight: var(--weight-display);
		line-height: var(--leading-display);
		letter-spacing: var(--tracking-display);
		color: hsl(var(--mk-text-1));
	}
	.op-hero__title :global(.op-hero__line) {
		display: block;
		text-wrap: balance;
	}
	.op-hero__title :global(.op-hero__line--quiet) {
		color: hsl(var(--mk-text-3));
	}

	.op-hero__lead {
		margin: clamp(1.25rem, 2.5vw, 1.75rem) 0 0;
		max-width: 32rem;
		font-size: var(--text-lead);
		line-height: 1.5;
		color: hsl(var(--mk-text-2));
		text-wrap: pretty;
	}
	.op-hero__actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.9rem 1.1rem;
		margin-top: clamp(1.5rem, 3vw, 2.25rem);
	}
	.op-hero__status {
		margin: 1.4rem 0 0;
		font-family: var(--font-mono);
		font-size: 0.75rem;
		line-height: 1.5;
		color: hsl(var(--mk-text-3));
	}
	@media (max-width: 40rem) {
		.op-hero__actions {
			flex-direction: column;
			align-items: stretch;
		}
	}

	.op-hero__visual {
		position: relative;
		min-width: 0;
	}

	/* The band ends in a shallow curve into the cream page. */
	.op-hero__wave {
		position: absolute;
		left: 0;
		right: 0;
		bottom: -1px;
		height: clamp(2rem, 4vw, 3rem);
		background: hsl(var(--stage, var(--background)));
		clip-path: ellipse(60% 100% at 50% 100%);
	}

	/* Load choreography. */
	@media (prefers-reduced-motion: no-preference) {
		.op-hero__copy > :global(*),
		.op-hero__title :global(.op-hero__line) {
			animation: op-hero-rise 640ms var(--ease-out-expo) backwards;
		}
		.op-hero__title :global(.op-hero__line:nth-child(1)) {
			animation-delay: 60ms;
		}
		.op-hero__title :global(.op-hero__line:nth-child(2)) {
			animation-delay: 150ms;
		}
		.op-hero__lead {
			animation-delay: 240ms;
		}
		.op-hero__actions {
			animation-delay: 320ms;
		}
		.op-hero__status {
			animation-delay: 400ms;
		}
	}
	@keyframes op-hero-rise {
		from {
			opacity: 0;
			translate: 0 14px;
		}
	}
</style>
