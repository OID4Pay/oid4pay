<!--
	BoundsCompare: the problem in one look. On the left, a card number with no
	bounds: four open limits ("Any amount", "Any shop", "Any time", "Any agent")
	run off its edges in red. On the right, the same purchase as a signed
	mandate, locked in bounds on a cobalt panel. Each side ends in one plain
	sentence; the words carry the meaning, the frames only repeat it.
-->
<script lang="ts">
	import MandateCard from './MandateCard.svelte';

	interface Props {
		cardTitle?: string;
		cardText?: string;
		mandateTitle?: string;
		mandateText?: string;
		/** The four open-ended limits of a card, shown at its edges. */
		cardLimits?: [string, string, string, string];
		class?: string;
	}

	let {
		cardTitle = 'A card number',
		cardText = 'Hand an agent your card number and it can spend any amount, at any shop, until you cancel the card.',
		mandateTitle = 'A mandate',
		mandateText = 'Hand it a mandate and it can make one payment, inside the bounds a human approved.',
		cardLimits = ['Any amount', 'Any shop', 'Any time', 'Any agent'],
		class: className = ''
	}: Props = $props();
</script>

<div class="op-bc {className}">
	<figure class="op-bc__side op-bc__side--card">
		<div class="op-bc__stage">
			<div class="op-bc__open" aria-hidden="true">
				<span class="op-bc__ray op-bc__ray--t"></span>
				<span class="op-bc__ray op-bc__ray--r"></span>
				<span class="op-bc__ray op-bc__ray--b"></span>
				<span class="op-bc__ray op-bc__ray--l"></span>
			</div>
			<div class="op-bc__card" aria-hidden="true">
				<span class="op-bc__chip"></span>
				<span class="op-bc__pan">4242 4242 4242 4242</span>
			</div>
			<ul class="op-bc__limits" aria-label="What a card number allows">
				{#each cardLimits as limit, i (limit)}
					<li class="op-bc__limit op-bc__limit--{i}">{limit}</li>
				{/each}
			</ul>
		</div>
		<figcaption>
			<span class="op-bc__title">{cardTitle}</span>
			<span class="op-bc__text">{cardText}</span>
		</figcaption>
	</figure>

	<figure class="op-bc__side op-bc__side--mandate op-on-brand">
		<div class="op-bc__stage">
			<div class="op-bc__mandate">
				<MandateCard stage="signed" label="In bounds" />
			</div>
		</div>
		<figcaption>
			<span class="op-bc__title">{mandateTitle}</span>
			<span class="op-bc__text">{mandateText}</span>
		</figcaption>
	</figure>
</div>

<style>
	.op-bc {
		display: grid;
		gap: clamp(1rem, 2vw, 1.5rem);
	}
	@media (min-width: 56rem) {
		.op-bc {
			grid-template-columns: repeat(2, minmax(0, 1fr));
		}
	}

	.op-bc__side {
		display: grid;
		grid-template-rows: 1fr auto;
		margin: 0;
		border-radius: var(--radius-card);
		overflow: hidden;
		box-shadow: var(--shadow-card);
	}
	.op-bc__side--card {
		background: hsl(var(--mk-surface-2));
	}
	.op-bc__side--mandate {
		background: hsl(var(--band-brand));
		color: hsl(var(--mk-text-1));
	}
	.op-bc__stage {
		position: relative;
		isolation: isolate;
		display: grid;
		place-items: center;
		min-height: 25rem;
		padding: 3.5rem 1.5rem;
		overflow: hidden;
	}

	/* The card: flat, generic, unbounded. */
	.op-bc__card {
		position: relative;
		z-index: 1;
		display: grid;
		grid-template-rows: 1fr auto;
		width: min(100%, 19rem);
		aspect-ratio: 1.586;
		padding: 1.25rem;
		border-radius: 1.125rem;
		background: linear-gradient(145deg, hsl(var(--cobalt-800)), hsl(var(--cobalt-950)));
		color: hsl(0 0% 100%);
		box-shadow: var(--shadow-float);
	}
	.op-bc__chip {
		width: 2.25rem;
		height: 1.625rem;
		border-radius: 0.3rem;
		background: linear-gradient(135deg, hsl(var(--sun-400)), hsl(var(--sun-600)));
	}
	.op-bc__pan {
		align-self: end;
		font-family: var(--font-mono);
		font-size: clamp(0.9375rem, 0.85rem + 0.4vw, 1.125rem);
		letter-spacing: 0.08em;
	}

	/* Rays from the card edges to the panel edges: there is no frame. */
	.op-bc__open {
		position: absolute;
		inset: 0;
		z-index: 0;
	}
	.op-bc__ray {
		position: absolute;
		border: 0 dashed hsl(var(--mk-out) / 0.55);
	}
	.op-bc__ray--t,
	.op-bc__ray--b {
		left: 50%;
		height: calc(50% - 6.5rem);
		border-left-width: 2px;
	}
	.op-bc__ray--t {
		top: 0;
	}
	.op-bc__ray--b {
		bottom: 0;
	}
	.op-bc__ray--l,
	.op-bc__ray--r {
		top: 50%;
		width: calc(50% - 10.5rem);
		border-top-width: 2px;
	}
	.op-bc__ray--l {
		left: 0;
	}
	.op-bc__ray--r {
		right: 0;
	}

	.op-bc__limits {
		position: absolute;
		inset: 0;
		z-index: 1;
		margin: 0;
		padding: 0;
		list-style: none;
	}
	.op-bc__limit {
		position: absolute;
		padding: 0.4rem 0.65rem;
		border-radius: var(--radius-full);
		background: hsl(var(--mk-out));
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		font-weight: var(--weight-bold);
		line-height: 1;
		letter-spacing: 0.08em;
		text-transform: uppercase;
		white-space: nowrap;
		color: hsl(var(--mk-out-fg));
	}
	.op-bc__limit--0 {
		top: 1rem;
		left: 50%;
		translate: -50% 0;
	}
	.op-bc__limit--1 {
		top: 50%;
		right: 1rem;
		translate: 0 -50%;
	}
	.op-bc__limit--2 {
		bottom: 1rem;
		left: 50%;
		translate: -50% 0;
	}
	.op-bc__limit--3 {
		top: 50%;
		left: 1rem;
		translate: 0 -50%;
	}
	@media (max-width: 30rem) {
		.op-bc__limit--1,
		.op-bc__limit--3 {
			top: auto;
			bottom: 3rem;
			translate: none;
		}
		.op-bc__ray--l,
		.op-bc__ray--r {
			display: none;
		}
	}

	.op-bc__mandate {
		position: relative;
		z-index: 1;
		width: min(100%, 22rem);
		padding-top: 1.75rem;
	}

	figcaption {
		display: grid;
		gap: 0.4rem;
		padding: 1.5rem 1.75rem 1.75rem;
		background: hsl(var(--mk-surface));
	}
	.op-bc__side--mandate figcaption {
		background: hsl(var(--cobalt-800));
	}
	.op-bc__title {
		font-family: var(--font-display);
		font-size: 1.375rem;
		font-weight: var(--weight-bold);
		letter-spacing: -0.015em;
		color: hsl(var(--mk-text-1));
	}
	.op-bc__text {
		font-size: 1rem;
		line-height: 1.55;
		color: hsl(var(--mk-text-2));
		text-wrap: pretty;
	}
</style>
