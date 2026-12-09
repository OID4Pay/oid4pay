<!--
	ApprovalCard: the request a human sees in the OID4Pay wallet. An illustration
	of the product, not a working control: the buttons are decorative and the card
	is hidden from assistive technology; the page text says the same thing in
	words. Its label says it is an example.

	  state 'waiting'   Decline and Approve
	  state 'approved'  the approval line with the second factor
-->
<script lang="ts" module>
	export type ApprovalState = 'waiting' | 'approved';
</script>

<script lang="ts">
	import Icon from './Icon.svelte';
	import { MANDATE, ITEMS, formatMoney } from './mandate.js';

	interface Props {
		state?: ApprovalState;
		/** Tilt in degrees. */
		rotate?: number;
		/** Delay of the pop-in, in milliseconds. */
		delay?: number;
		class?: string;
	}

	let { state = 'waiting', rotate = 0, delay = 0, class: className = '' }: Props = $props();

	const item = ITEMS.find((i) => i.id === MANDATE.approvedItem) ?? ITEMS[0];
	const limit = formatMoney(MANDATE.limitMinor);
</script>

<div
	class="op-ac op-surface-light {className}"
	style:--rot="{rotate}deg"
	style:--delay="{delay}ms"
	aria-hidden="true"
>
	<p class="op-ac__label">Example approval request</p>
	<p class="op-ac__ask">Pay up to</p>
	<p class="op-ac__amount">{limit}</p>
	<p class="op-ac__sub">at {MANDATE.shop}, {item.name}, until {MANDATE.until}</p>
	{#if state === 'waiting'}
		<div class="op-ac__row"><span>Decline</span><span class="op-ac__go">Approve</span></div>
	{:else}
		<p class="op-ac__done"><Icon name="check" size={16} />Approved with a second factor</p>
	{/if}
</div>

<style>
	.op-ac {
		width: 100%;
		max-width: 19rem;
		padding: 1.15rem 1.25rem 1.1rem;
		border-radius: 1.375rem;
		background: hsl(var(--mk-surface));
		color: hsl(var(--mk-text-1));
		box-shadow: var(--shadow-float);
		transform: rotate(var(--rot));
		animation: op-ac-pop var(--duration-pop) var(--ease-pop) var(--delay) backwards;
	}
	.op-ac__label {
		margin: 0;
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		font-weight: var(--weight-medium);
		letter-spacing: 0.08em;
		text-transform: uppercase;
		color: hsl(var(--mk-text-3));
	}
	.op-ac__ask {
		margin: 0.75rem 0 0;
		font-size: 0.9375rem;
		color: hsl(var(--mk-text-2));
	}
	.op-ac__amount {
		margin: 0.1rem 0 0;
		font-family: var(--font-display);
		font-size: 2.3rem;
		font-weight: var(--weight-display);
		line-height: 1;
		letter-spacing: -0.03em;
		font-variant-numeric: tabular-nums;
	}
	.op-ac__sub {
		margin: 0.5rem 0 0;
		font-size: 0.875rem;
		line-height: 1.4;
		color: hsl(var(--mk-text-2));
	}
	.op-ac__row {
		display: flex;
		gap: 0.5rem;
		margin-top: 0.95rem;
	}
	.op-ac__row span {
		flex: 1;
		height: 2.5rem;
		line-height: 2.25rem;
		text-align: center;
		border: 2px solid hsl(var(--mk-line));
		border-radius: var(--radius-full);
		font-size: 0.875rem;
		font-weight: var(--weight-bold);
	}
	.op-ac__row .op-ac__go {
		border-color: hsl(var(--mk-accent));
		background: hsl(var(--mk-accent));
		color: hsl(var(--mk-accent-fg));
	}
	.op-ac__done {
		display: flex;
		align-items: center;
		gap: 0.4rem;
		margin: 0.9rem 0 0;
		font-size: 0.875rem;
		font-weight: var(--weight-semibold);
		color: hsl(var(--mk-in));
	}
	@keyframes op-ac-pop {
		from {
			opacity: 0;
			transform: translateY(22px) rotate(0deg) scale(0.94);
		}
	}
	@media (prefers-reduced-motion: reduce) {
		.op-ac {
			animation: none;
		}
	}
</style>
