<!--
	WhereItRuns: where the verifier sits in a payment provider's flow. The agent
	reaches the checkout, the checkout hands the mandate to the verifier on the
	provider's own platform, and only then does the provider's normal
	authorisation run.

	When the figure scrolls into view a mandate travels the line once: it stops
	at the verifier, the verifier's bounds lock, and it continues to the
	authorisation marked as checked. Without JavaScript, and under reduced
	motion, the finished state shows (the verifier locked, the mandate checked).
-->
<script lang="ts" module>
	import type { IconName } from './Icon.svelte';

	export interface RunNode {
		icon: IconName;
		label: string;
		sub: string;
		highlight?: boolean;
	}
</script>

<script lang="ts">
	import { onMount } from 'svelte';
	import Icon from './Icon.svelte';
	import Bounds from './Bounds.svelte';

	interface Props {
		nodes: RunNode[];
		caption?: string;
		/** Tag on the highlighted node's bounds. */
		hlTag?: string;
		class?: string;
	}

	let { nodes, caption = undefined, hlTag = 'Checked here', class: className = '' }: Props = $props();

	// 'done' is the server and reduced-motion state; 'ready' waits off screen.
	let phase = $state<'ready' | 'go' | 'done'>('done');
	let arrived = $state(true);
	let box: HTMLElement | undefined = $state();

	onMount(() => {
		if (!box || typeof IntersectionObserver === 'undefined') return;
		if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) return;
		const rect = box.getBoundingClientRect();
		// Already on screen at load: leave the finished state, do not replay.
		if (rect.top < window.innerHeight && rect.bottom > 0) return;
		phase = 'ready';
		arrived = false;
		let timer: number | undefined;
		const observer = new IntersectionObserver(
			(entries) => {
				if (entries.some((e) => e.isIntersecting)) {
					phase = 'go';
					// The mandate reaches the verifier 45% into the 2.6s trip.
					timer = window.setTimeout(() => (arrived = true), 1170);
					observer.disconnect();
				}
			},
			{ threshold: 0.5 }
		);
		observer.observe(box);
		return () => {
			observer.disconnect();
			clearTimeout(timer);
		};
	});
</script>

<figure class="op-wir {className}" bind:this={box} data-phase={phase}>
	<ol class="op-wir__nodes">
		{#each nodes as node, i (node.label)}
			<li class="op-wir__node" class:op-wir__node--hl={node.highlight} style:--i={i}>
				{#if node.highlight}
					<Bounds state={arrived ? 'in' : 'idle'} label={hlTag} arm="sm" offset="md" lockKey={arrived}>
						<span class="op-wir__card op-wir__card--hl">
							<span class="op-wir__icon"><Icon name={node.icon} size={22} /></span>
							<span class="op-wir__label">{node.label}</span>
							<span class="op-wir__sub">{node.sub}</span>
						</span>
					</Bounds>
				{:else}
					<span class="op-wir__card">
						<span class="op-wir__icon"><Icon name={node.icon} size={22} /></span>
						<span class="op-wir__label">{node.label}</span>
						<span class="op-wir__sub">{node.sub}</span>
					</span>
				{/if}
			</li>
		{/each}
	</ol>
	<div class="op-wir__track" aria-hidden="true">
		<span class="op-wir__packet">
			<span class="op-wir__packet-dot"></span>mandate
			<span class="op-wir__packet-ok"><Icon name="check" size={12} /></span>
		</span>
	</div>
	{#if caption}
		<figcaption class="op-wir__caption">
			<Icon name="lock" size={16} />
			{caption}
		</figcaption>
	{/if}
</figure>

<style>
	.op-wir {
		position: relative;
		margin: 0;
		container-type: inline-size;
	}

	.op-wir__nodes {
		position: relative;
		display: grid;
		gap: 2.5rem;
		margin: 0;
		padding: 2.25rem 0 0;
		list-style: none;
	}
	/* The line the mandate travels. */
	.op-wir__nodes::before {
		content: '';
		position: absolute;
		left: 1.5rem;
		top: 2.25rem;
		bottom: 0;
		border-left: 1px dashed hsl(var(--mk-line-strong));
	}

	.op-wir__node {
		position: relative;
	}
	.op-wir__card {
		position: relative;
		display: grid;
		grid-template-columns: auto minmax(0, 1fr);
		grid-template-rows: auto auto;
		column-gap: 0.875rem;
		align-items: center;
		padding: 0.875rem 1rem 0.875rem 0.75rem;
		border: 1px solid hsl(var(--mk-line));
		border-radius: 0.625rem;
		background: hsl(var(--mk-surface));
		box-shadow: var(--edge-light, none);
	}
	.op-wir__card--hl {
		border-color: hsl(var(--mk-in) / 0.35);
		background:
			linear-gradient(to bottom, hsl(var(--mk-in) / 0.06), transparent 70%),
			hsl(var(--mk-surface));
	}
	.op-wir__icon {
		grid-row: 1 / span 2;
		display: grid;
		place-items: center;
		width: 2.5rem;
		height: 2.5rem;
		border-radius: 0.5rem;
		background: hsl(var(--mk-surface-2));
		color: hsl(var(--mk-text-2));
	}
	.op-wir__card--hl .op-wir__icon {
		color: hsl(var(--mk-in));
	}
	.op-wir__label {
		font-size: 0.9375rem;
		font-weight: var(--weight-semibold);
		color: hsl(var(--mk-text-1));
	}
	.op-wir__sub {
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		letter-spacing: 0.06em;
		text-transform: uppercase;
		color: hsl(var(--mk-text-3));
	}

	.op-wir__track {
		display: none;
	}

	/* Wide: the four nodes in a row, the mandate travels left to right. */
	@container (min-width: 44rem) {
		.op-wir__nodes {
			grid-template-columns: repeat(4, minmax(0, 1fr));
			gap: 1.25rem;
			padding-top: 2.5rem;
		}
		.op-wir__nodes::before {
			left: 12.5%;
			right: 12.5%;
			top: auto;
			bottom: -2.25rem;
			border-left: 0;
			border-top: 1px dashed hsl(var(--mk-line-strong));
		}
		.op-wir__card {
			grid-template-columns: 1fr;
			justify-items: center;
			row-gap: 0.375rem;
			padding: 1.25rem 0.75rem;
			text-align: center;
		}
		.op-wir__icon {
			grid-row: auto;
			margin-bottom: 0.375rem;
		}

		.op-wir__track {
			display: block;
			position: relative;
			height: 4.5rem;
			margin-top: 0;
		}
		.op-wir__packet {
			position: absolute;
			left: 0;
			top: calc(2.25rem - 0.875rem);
			display: inline-flex;
			align-items: center;
			gap: 0.375rem;
			height: 1.75rem;
			padding: 0 0.625rem;
			border: 1px solid hsl(var(--mk-line-strong));
			border-radius: 999px;
			background: hsl(var(--mk-surface-2));
			font-family: var(--font-mono);
			font-size: 0.6875rem;
			color: hsl(var(--mk-text-2));
			translate: calc(87.5cqi - 50%) 0;
			transition:
				border-color var(--duration) var(--ease-standard),
				color var(--duration) var(--ease-standard);
		}
		.op-wir__packet-dot {
			width: 0.375rem;
			height: 0.375rem;
			border-radius: 50%;
			background: hsl(var(--mk-text-3));
		}
		.op-wir__packet-ok {
			display: inline-flex;
			color: hsl(var(--mk-in));
		}

		/* Finished: at the authorisation, checked. */
		.op-wir[data-phase='done'] .op-wir__packet,
		.op-wir[data-phase='go'] .op-wir__packet {
			border-color: hsl(var(--mk-in) / 0.5);
			color: hsl(var(--mk-text-1));
		}
		.op-wir[data-phase='done'] .op-wir__packet-dot,
		.op-wir[data-phase='go'] .op-wir__packet-dot {
			background: hsl(var(--mk-in));
		}

		/* Waiting off screen: at the agent, unchecked. */
		.op-wir[data-phase='ready'] .op-wir__packet {
			translate: calc(12.5cqi - 50%) 0;
		}
		.op-wir[data-phase='ready'] .op-wir__packet-ok {
			display: none;
		}

		.op-wir[data-phase='go'] .op-wir__packet {
			animation: op-wir-travel 2600ms var(--ease-in-out, cubic-bezier(0.65, 0, 0.35, 1)) both;
		}
		.op-wir[data-phase='go'] .op-wir__packet-ok {
			animation: op-wir-ok 2600ms linear both;
		}
	}

	@keyframes op-wir-travel {
		0% {
			translate: calc(12.5cqi - 50%) 0;
		}
		45% {
			translate: calc(62.5cqi - 50%) 0;
		}
		70% {
			translate: calc(62.5cqi - 50%) 0;
		}
		100% {
			translate: calc(87.5cqi - 50%) 0;
		}
	}
	@keyframes op-wir-ok {
		0%,
		55% {
			opacity: 0;
			scale: 0.4;
		}
		62%,
		100% {
			opacity: 1;
			scale: 1;
		}
	}

	.op-wir__caption {
		display: flex;
		align-items: center;
		gap: 0.5rem;
		margin-top: 1.5rem;
		font-size: 0.8125rem;
		color: hsl(var(--mk-text-3));
	}
	@container (min-width: 44rem) {
		.op-wir__caption {
			margin-top: 0;
			justify-content: center;
		}
	}

	@media (prefers-reduced-motion: reduce) {
		.op-wir__packet,
		.op-wir__packet-ok {
			animation: none !important;
		}
	}
</style>
