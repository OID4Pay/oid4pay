<!--
	StoryVisual: what the protocol looks like at each of the four steps, drawn
	in the same interface language as the agent run.

	  0  the approval request the human sees in the wallet
	  1  the mandate OID4Pay signs, locked in its bounds
	  2  the agent presenting the mandate with proof of its key
	  3  the merchant's check and its verdict

	Decorative next to the step text (the caller hides it from assistive
	technology); everything it shows is also said in words.
-->
<script lang="ts">
	import Bounds from './Bounds.svelte';
	import MandateCard from './MandateCard.svelte';
	import CheckList from './CheckList.svelte';
	import Icon from './Icon.svelte';
	import { MANDATE, ITEMS, formatMoney, evaluate } from './mandate.js';

	interface Props {
		step: number;
		class?: string;
	}

	let { step, class: className = '' }: Props = $props();

	const item = ITEMS.find((i) => i.id === MANDATE.approvedItem) ?? ITEMS[0];
	const limit = formatMoney(MANDATE.limitMinor);
	const accepted = evaluate(item.id, 'none');
</script>

<div class="op-sv op-surface-light {className}">
	{#if step === 0}
		<Bounds state="pending" label="Waiting for the human" arm="md" offset="md">
			<div class="op-sv__panel">
				<span class="op-sv__label">Approval request in the OID4Pay wallet</span>
				<p class="op-sv__big">Pay up to <b>{limit}</b> at <b>{MANDATE.shop}</b>?</p>
				<dl class="op-sv__rows">
					<div><dt>Order</dt><dd>{item.name}, {formatMoney(item.amountMinor)}</dd></div>
					<div><dt>Until</dt><dd>Today, {MANDATE.until}</dd></div>
					<div><dt>Agent</dt><dd class="op-sv__mono">key …{MANDATE.agentKey}</dd></div>
				</dl>
				<span class="op-sv__actions"><span>Decline</span><span class="op-sv__primary">Approve</span></span>
				<span class="op-sv__note"><Icon name="lock" size={14} />Confirmed with a second factor</span>
			</div>
		</Bounds>
	{:else if step === 1}
		<MandateCard stage="signed" label="Signed" />
	{:else if step === 2}
		<Bounds state="idle" label="Presented at checkout" arm="md" offset="md">
			<div class="op-sv__panel op-sv__panel--mono">
				<span class="op-sv__tool"><Icon name="arrow" size={13} />present_mandate</span>
				<dl class="op-sv__rows">
					<div><dt>Order</dt><dd>{item.name}</dd></div>
					<div><dt>Amount</dt><dd>{formatMoney(item.amountMinor)}</dd></div>
					<div><dt>Shop</dt><dd>{MANDATE.shop}</dd></div>
					<div><dt>Proof</dt><dd>signed with key …{MANDATE.agentKey}</dd></div>
				</dl>
				<span class="op-sv__note"><Icon name="refuse" size={14} />No card number is sent</span>
			</div>
		</Bounds>
	{:else}
		<Bounds state="in" label="Accepted" meta={MANDATE.shop} arm="md" offset="md">
			<div class="op-sv__panel">
				<span class="op-sv__label">What the merchant checked</span>
				<CheckList outcome={accepted} />
			</div>
		</Bounds>
	{/if}
</div>

<style>
	.op-sv {
		padding-top: 2rem;
	}
	.op-sv__panel {
		display: grid;
		gap: 1rem;
		padding: 1.5rem;
		border: 1px solid hsl(var(--mk-line));
		border-radius: 0.75rem;
		background: hsl(var(--mk-surface));
		box-shadow: var(--shadow-float, none);
		color: hsl(var(--mk-text-1));
	}
	.op-sv__label {
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		letter-spacing: 0.1em;
		text-transform: uppercase;
		color: hsl(var(--mk-text-3));
	}
	.op-sv__big {
		margin: 0;
		font-size: 1.375rem;
		line-height: 1.3;
		letter-spacing: -0.02em;
	}
	.op-sv__big b {
		font-weight: var(--weight-semibold);
	}
	.op-sv__rows {
		display: grid;
		gap: 0.5rem;
		margin: 0;
		padding-top: 1rem;
		border-top: 1px solid hsl(var(--mk-line));
	}
	.op-sv__rows > div {
		display: grid;
		grid-template-columns: 4.5rem minmax(0, 1fr);
		gap: 0.75rem;
		align-items: baseline;
	}
	.op-sv__rows dt {
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		letter-spacing: 0.1em;
		text-transform: uppercase;
		color: hsl(var(--mk-text-3));
	}
	.op-sv__rows dd {
		margin: 0;
		font-size: 0.875rem;
	}
	.op-sv__mono,
	.op-sv__panel--mono .op-sv__rows dd {
		font-family: var(--font-mono);
		font-size: 0.8125rem;
	}
	.op-sv__actions {
		display: flex;
		justify-content: flex-end;
		gap: 0.5rem;
	}
	.op-sv__actions span {
		padding: 0.5rem 0.875rem;
		border: 1px solid hsl(var(--mk-line-strong));
		border-radius: 0.375rem;
		font-size: 0.8125rem;
		color: hsl(var(--mk-text-2));
	}
	.op-sv__actions .op-sv__primary {
		border-color: hsl(var(--mk-accent));
		background: hsl(var(--mk-accent));
		color: hsl(var(--mk-accent-fg));
		font-weight: var(--weight-semibold);
	}
	.op-sv__note {
		display: inline-flex;
		align-items: center;
		gap: 0.5rem;
		font-size: 0.8125rem;
		color: hsl(var(--mk-text-3));
	}
	.op-sv__tool {
		display: inline-flex;
		align-items: center;
		gap: 0.5rem;
		font-family: var(--font-mono);
		font-size: 0.875rem;
	}
	.op-sv__tool :global(svg) {
		color: hsl(var(--mk-text-3));
	}
</style>
