<!--
	CtaBand: the closing band. A cobalt block whose top edge is a concave curve
	cut into the cream page above. The headline answers the hero in the same two
	tones (context quiet, promise bright); actions sit beneath, and an optional
	`visual` snippet (a photo in an arch with a sticker) sits to the right.
-->
<script lang="ts">
	import type { Snippet } from 'svelte';

	interface Props {
		/** The quiet line that sets context. */
		title: string;
		/** The bright line: the promise. */
		promise?: string;
		sub?: string;
		actions?: Snippet;
		visual?: Snippet;
		class?: string;
		[key: string]: unknown;
	}

	let { title, promise = undefined, sub = undefined, actions, visual, class: className = '', ...rest }: Props = $props();
</script>

<section class="op-cta op-on-brand {className}" {...rest}>
	<div class="op-cta__curve" aria-hidden="true"></div>
	<div class="op-cta__inner" class:op-cta__inner--split={!!visual}>
		<div class="op-cta__copy">
			<h2 class="op-cta__title">
				<span class:op-cta__quiet={!!promise}>{title}</span>{#if promise}{' '}<span>{promise}</span>{/if}
			</h2>
			{#if sub}<p class="op-cta__sub">{sub}</p>{/if}
			{#if actions}<div class="op-cta__actions">{@render actions()}</div>{/if}
		</div>
		{#if visual}<div class="op-cta__visual">{@render visual()}</div>{/if}
	</div>
</section>

<style>
	.op-cta {
		position: relative;
		isolation: isolate;
		overflow: hidden;
		background-color: hsl(var(--band-brand, var(--primary)));
		color: hsl(var(--mk-text-1, var(--primary-foreground)));
	}
	.op-cta::before {
		content: '';
		position: absolute;
		inset: 0;
		z-index: -1;
		background:
			radial-gradient(55% 90% at 90% 100%, hsl(0 0% 100% / 0.14), transparent 60%),
			radial-gradient(35% 60% at 4% 0%, hsl(var(--sun-400) / 0.12), transparent 70%);
	}
	.op-cta__curve {
		position: absolute;
		left: 0;
		right: 0;
		top: -1px;
		height: clamp(2rem, 4vw, 3rem);
		background: hsl(var(--stage, var(--background)));
		clip-path: ellipse(60% 100% at 50% 0%);
	}

	.op-cta__inner {
		display: grid;
		gap: 2.5rem;
		max-width: var(--container-max);
		margin: 0 auto;
		padding: clamp(6rem, 11vw, 9rem) clamp(1.25rem, 4vw, 2rem) clamp(4.5rem, 8vw, 7rem);
	}
	@media (min-width: 64rem) {
		.op-cta__inner--split {
			grid-template-columns: minmax(0, 1.25fr) minmax(0, 1fr);
			align-items: center;
			column-gap: 4rem;
		}
	}
	.op-cta__title {
		margin: 0;
		font-family: var(--font-display);
		font-size: clamp(2.5rem, 1rem + 4.2vw, 4.75rem);
		font-weight: var(--weight-display);
		line-height: var(--leading-display);
		letter-spacing: var(--tracking-display);
		color: hsl(var(--mk-text-1));
	}
	.op-cta__title span {
		display: block;
		text-wrap: balance;
	}
	.op-cta__quiet {
		color: hsl(var(--mk-text-3));
	}
	.op-cta__sub {
		margin: 1.75rem 0 0;
		max-width: 34rem;
		font-size: var(--text-lead);
		line-height: 1.5;
		color: hsl(var(--mk-text-2));
	}
	.op-cta__actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 0.9rem 1.1rem;
		margin-top: 2rem;
	}
	.op-cta__visual {
		position: relative;
		min-width: 0;
	}
	@media (max-width: 40rem) {
		.op-cta__actions {
			flex-direction: column;
			align-items: stretch;
		}
	}
</style>
