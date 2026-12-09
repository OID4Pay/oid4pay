<!--
	MandateCard: the signed mandate as an object. The bounds a human approved
	(limit, shop, order, time, agent) and the fingerprint of OID4Pay's
	signature. It can be framed by Bounds to show what a check decided.

	  stage 'draft'    the fields, not yet approved
	  stage 'pending'  waiting for the human
	  stage 'signed'   approved and signed: the fingerprint is drawn
-->
<script lang="ts" module>
	export type MandateStage = 'draft' | 'pending' | 'signed';
</script>

<script lang="ts">
	import Bounds, { type BoundsState } from './Bounds.svelte';
	import Fingerprint from './Fingerprint.svelte';
	import { MANDATE, MANDATE_SEED, ITEMS, formatMoney } from './mandate.js';

	interface Props {
		stage?: MandateStage;
		/** Frame state; defaults from the stage. */
		bounds?: BoundsState;
		/** Words in the frame tag; defaults from the stage. */
		label?: string;
		lockKey?: unknown;
		/** One-line body for tight spaces. */
		compact?: boolean;
		/** Heading level text for screen readers. */
		title?: string;
		/** Show the state tag and serial above the frame. */
		tagged?: boolean;
		class?: string;
	}

	let {
		stage = 'signed',
		bounds = undefined,
		label = undefined,
		lockKey = undefined,
		compact = false,
		title = 'Mandate',
		tagged = true,
		class: className = ''
	}: Props = $props();

	const item = ITEMS.find((i) => i.id === MANDATE.approvedItem) ?? ITEMS[0];
	const limit = formatMoney(MANDATE.limitMinor);
	const seed = MANDATE_SEED;

	let frame = $derived<BoundsState>(
		bounds ?? (stage === 'signed' ? 'in' : stage === 'pending' ? 'pending' : 'idle')
	);
	let tag = $derived(
		label ?? (stage === 'signed' ? 'Signed' : stage === 'pending' ? 'Waiting for the human' : 'Draft')
	);
</script>

<Bounds
	state={frame}
	label={tagged ? tag : undefined}
	meta={tagged ? `no. ${MANDATE.number}` : undefined}
	{lockKey}
	offset="sm"
	class="op-mc-bounds {className}"
>
	<article class="op-mc op-surface-light" class:op-mc--compact={compact} aria-label={title}>
		<header class="op-mc__head">
			<span class="op-mc__kind">Mandate</span>
			<span class="op-mc__fmt">SD-JWT VC</span>
		</header>

		<div class="op-mc__amount">
			<span class="op-mc__label">Up to</span>
			<span class="op-mc__value">{limit}</span>
		</div>

		{#if compact}
			<p class="op-mc__line">
				<span class="op-mc__seg">{MANDATE.shop}</span>
				<span class="op-mc__seg">until {MANDATE.until}</span>
				<span class="op-mc__seg">agent <span class="op-mc__mono">…{MANDATE.agentKey}</span></span>
			</p>
		{:else}
			<dl class="op-mc__rows">
				<div><dt>Shop</dt><dd>{MANDATE.shop}</dd></div>
				<div><dt>Order</dt><dd>{item.name}</dd></div>
				<div><dt>Until</dt><dd>Today, {MANDATE.until}</dd></div>
				<div><dt>Agent</dt><dd class="op-mc__mono">key …{MANDATE.agentKey}</dd></div>
			</dl>
		{/if}

		<footer class="op-mc__foot">
			<Fingerprint {seed} signed={stage === 'signed'} count={compact ? 20 : 28} height={compact ? 14 : 18} />
			<p class="op-mc__sig">
				{#if stage === 'signed'}
					<span class="op-mc__who">Signed by OID4Pay</span>
					<span class="op-mc__how">after the human approved it with a second factor</span>
				{:else if stage === 'pending'}
					<span class="op-mc__who">Not signed yet</span>
					<span class="op-mc__how">waiting for the human to approve</span>
				{:else}
					<span class="op-mc__who">Not signed</span>
					<span class="op-mc__how">no approval yet</span>
				{/if}
			</p>
		</footer>
	</article>
</Bounds>

<style>
	.op-mc {
		position: relative;
		display: grid;
		gap: 1rem;
		padding: 1.25rem 1.25rem 1.125rem;
		border: 1px solid hsl(var(--mk-line));
		border-radius: 1.25rem;
		background: hsl(var(--mk-surface));
		box-shadow: var(--shadow-float);
		color: hsl(var(--mk-text-1));
		text-align: left;
	}
	.op-mc--compact {
		gap: 0.75rem;
		padding: 1rem;
	}

	.op-mc__head {
		display: flex;
		justify-content: space-between;
		align-items: baseline;
		gap: 1rem;
	}
	.op-mc__kind,
	.op-mc__fmt,
	.op-mc__label,
	.op-mc__rows dt {
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		line-height: 1.2;
		letter-spacing: 0.1em;
		text-transform: uppercase;
		color: hsl(var(--mk-text-3));
	}
	.op-mc__kind {
		color: hsl(var(--mk-text-2));
	}

	.op-mc__amount {
		display: grid;
		gap: 0.375rem;
	}
	.op-mc__value {
		font-family: var(--font-display);
		font-size: clamp(2rem, 1.6rem + 1vw, 2.5rem);
		font-weight: var(--weight-display);
		line-height: 1;
		letter-spacing: -0.03em;
		font-variant-numeric: tabular-nums;
	}
	.op-mc--compact .op-mc__value {
		font-size: 1.75rem;
	}

	.op-mc__rows {
		display: grid;
		gap: 0.5rem;
		margin: 0;
		padding-top: 0.875rem;
		border-top: 1px solid hsl(var(--mk-line));
	}
	.op-mc__rows > div {
		display: grid;
		grid-template-columns: 4.5rem minmax(0, 1fr);
		align-items: baseline;
		gap: 0.75rem;
	}
	.op-mc__rows dd {
		margin: 0;
		font-size: 0.875rem;
		line-height: 1.35;
		color: hsl(var(--mk-text-1));
		overflow-wrap: anywhere;
	}
	.op-mc__mono {
		font-family: var(--font-mono);
		font-size: 0.8125rem;
	}

	.op-mc__line {
		display: flex;
		flex-wrap: wrap;
		gap: 0.25rem 0;
		margin: 0;
		font-size: 0.8125rem;
		line-height: 1.4;
		color: hsl(var(--mk-text-2));
	}
	.op-mc__seg {
		white-space: nowrap;
	}
	.op-mc__seg + .op-mc__seg::before {
		content: '/';
		margin-inline: 0.5rem;
		color: hsl(var(--mk-line-strong));
	}

	.op-mc__foot {
		display: flex;
		align-items: flex-end;
		gap: 0.875rem;
		padding-top: 0.875rem;
		border-top: 1px solid hsl(var(--mk-line));
	}
	.op-mc__sig {
		display: grid;
		gap: 0.125rem;
		margin: 0;
		min-width: 0;
	}
	.op-mc__who {
		font-size: 0.8125rem;
		font-weight: var(--weight-medium);
		color: hsl(var(--mk-text-1));
	}
	.op-mc__how {
		font-size: 0.75rem;
		line-height: 1.35;
		color: hsl(var(--mk-text-3));
	}
	.op-mc--compact .op-mc__how {
		display: none;
	}
</style>
