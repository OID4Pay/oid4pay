<!--
	CheckList: what the merchant's verifier checked, row by row, and its
	verdict. Each row shows the check in words, then what the SDK checked (or
	the refusal code it returned) in the machine voice. The last row is the
	merchant's own amount rule.

	`revealed` (0 to 5) and `decided` let a caller play the check row by row;
	the defaults show the finished result. Icons and words carry every state,
	never colour alone.
-->
<script lang="ts">
	import Icon from './Icon.svelte';
	import type { Outcome } from './mandate.js';

	interface Props {
		outcome: Outcome;
		revealed?: number;
		decided?: boolean;
		class?: string;
	}

	let { outcome, revealed = 5, decided = true, class: className = '' }: Props = $props();

	let rows = $derived([
		...outcome.checks.map((c) => ({ key: c.id, label: c.label, ok: c.ok, code: c.code, reason: c.reason })),
		{
			key: 'amount',
			label: outcome.amount.text,
			ok: outcome.amount.ok,
			code: outcome.amount.code,
			reason: undefined as string | undefined
		}
	]);

	let verdict = $derived.by(() => {
		if (!decided) return null;
		const at = outcome.message.indexOf(': ');
		return at < 0
			? { head: outcome.message, rest: '' }
			: { head: outcome.message.slice(0, at), rest: outcome.message.slice(at + 2) };
	});
</script>

<div class="op-cl {className}">
	<ul class="op-cl__rows">
		{#each rows as row, i (row.key)}
			{@const state = i < revealed ? (row.ok ? 'ok' : 'no') : i === revealed && !decided ? 'checking' : 'wait'}
			<li class="op-cl__row" data-state={state}>
				<span class="op-cl__icon" aria-hidden="true">
					{#if state === 'ok'}<Icon name="check" size={14} />{:else if state === 'no'}<Icon
							name="refuse"
							size={14}
						/>{:else if state === 'checking'}<span class="op-cl__spin"></span>{/if}
				</span>
				<span class="op-cl__label">
					{row.label}{#if state === 'no' && row.reason}<span class="op-cl__sr">: {row.reason}</span>{/if}
				</span>
				<code class="op-cl__code">{state === 'ok' || state === 'no' ? row.code : ''}</code>
			</li>
		{/each}
	</ul>
	<div class="op-cl__result" data-accepted={outcome.accepted}>
		{#if verdict}
			<span class="op-cl__stamp">{verdict.head}</span>
			<span class="op-cl__text">{verdict.rest}</span>
		{/if}
	</div>
</div>

<style>
	.op-cl {
		container-type: inline-size;
		display: grid;
		gap: 0.875rem;
	}
	.op-cl__sr {
		position: absolute;
		width: 1px;
		height: 1px;
		margin: -1px;
		overflow: hidden;
		clip: rect(0 0 0 0);
		white-space: nowrap;
	}
	.op-cl__rows {
		display: grid;
		margin: 0;
		padding: 0;
		list-style: none;
		border-top: 1px solid hsl(var(--mk-line));
	}
	.op-cl__row {
		display: grid;
		grid-template-columns: 1.25rem minmax(0, 1fr) auto;
		align-items: center;
		gap: 0.625rem;
		min-height: 2.125rem;
		border-bottom: 1px solid hsl(var(--mk-line));
		font-size: 0.8125rem;
		color: hsl(var(--mk-text-1));
		transition: color var(--duration) var(--ease-standard);
	}
	.op-cl__row[data-state='wait'],
	.op-cl__row[data-state='checking'] {
		color: hsl(var(--mk-text-3));
	}
	.op-cl__icon {
		display: inline-flex;
		color: hsl(var(--mk-text-3));
	}
	.op-cl__row[data-state='ok'] .op-cl__icon {
		color: hsl(var(--mk-in));
	}
	.op-cl__row[data-state='no'] .op-cl__icon,
	.op-cl__row[data-state='no'] .op-cl__code {
		color: hsl(var(--mk-out));
	}
	.op-cl__label {
		min-width: 0;
	}
	.op-cl__code {
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		color: hsl(var(--mk-text-3));
		white-space: nowrap;
	}
	@container (max-width: 26rem) {
		.op-cl__row {
			grid-template-columns: 1.25rem minmax(0, 1fr);
			row-gap: 0.125rem;
			padding-block: 0.5rem;
		}
		.op-cl__code {
			grid-column: 2;
		}
		.op-cl__code:empty {
			display: none;
		}
	}

	.op-cl__spin {
		display: inline-block;
		width: 0.75rem;
		height: 0.75rem;
		border: 1.5px solid hsl(var(--mk-text-3) / 0.35);
		border-top-color: hsl(var(--mk-text-1));
		border-radius: 50%;
		animation: op-cl-spin 0.7s linear infinite;
	}
	@keyframes op-cl-spin {
		to {
			rotate: 1turn;
		}
	}

	.op-cl__result {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: 0.5rem 0.75rem;
		min-height: 2.25rem;
	}
	.op-cl__stamp {
		padding: 0.4rem 0.7rem;
		border-radius: var(--radius-full);
		font-family: var(--font-mono);
		font-size: 0.75rem;
		font-weight: var(--weight-semibold);
		letter-spacing: 0.08em;
		text-transform: uppercase;
		color: hsl(var(--mk-in-fg));
		background: hsl(var(--mk-in));
		animation: op-cl-stamp var(--duration-pop) var(--ease-pop) backwards;
	}
	.op-cl__result[data-accepted='false'] .op-cl__stamp {
		background: hsl(var(--mk-out));
		color: hsl(var(--mk-out-fg));
	}
	@keyframes op-cl-stamp {
		from {
			scale: 1.25;
			opacity: 0;
		}
	}
	.op-cl__text {
		font-size: 0.875rem;
		color: hsl(var(--mk-text-1));
	}

	@media (prefers-reduced-motion: reduce) {
		.op-cl__spin,
		.op-cl__stamp {
			animation: none;
		}
	}
</style>
