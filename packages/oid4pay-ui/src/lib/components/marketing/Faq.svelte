<!--
	Faq: questions and answers as native <details>, so it works with no
	JavaScript, is keyboard operable by default, and screen readers announce the
	expanded state. A plus rotates to a cross; hairline rules separate items.
-->
<script lang="ts">
	export interface FaqItem {
		q: string;
		a: string;
	}

	interface Props {
		items: FaqItem[];
		class?: string;
	}

	let { items, class: className = '' }: Props = $props();
</script>

<div class={`op-faq ${className}`}>
	{#each items as item (item.q)}
		<details class="op-faq__item">
			<summary class="op-faq__q">
				<span>{item.q}</span>
				<span class="op-faq__plus" aria-hidden="true"></span>
			</summary>
			<p class="op-faq__a">{item.a}</p>
		</details>
	{/each}
</div>

<style>
	.op-faq {
		display: grid;
		gap: 0.75rem;
	}
	.op-faq__item {
		border-radius: 1.5rem;
		background: hsl(var(--mk-surface, var(--card)));
		box-shadow: var(--shadow-card);
	}
	.op-faq__q {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-4);
		min-height: 4.25rem;
		padding: var(--space-4) var(--space-6);
		border-radius: 1.5rem;
		font-family: var(--font-display);
		font-size: 1.25rem;
		font-weight: var(--weight-bold);
		letter-spacing: -0.015em;
		color: hsl(var(--mk-text-1, var(--foreground)));
		cursor: pointer;
		list-style: none;
	}
	.op-faq__q::-webkit-details-marker {
		display: none;
	}
	.op-faq__q:focus-visible {
		outline: 3px solid hsl(var(--mk-focus, var(--ring)));
		outline-offset: 2px;
	}
	.op-faq__plus {
		position: relative;
		flex: none;
		width: 2.25rem;
		height: 2.25rem;
		border-radius: 50%;
		background: hsl(var(--cobalt-50));
		color: hsl(var(--mk-accent, var(--primary)));
		transition:
			transform var(--duration) var(--ease-out-expo),
			background-color var(--duration) var(--ease-standard);
	}
	.op-faq__plus::before,
	.op-faq__plus::after {
		content: '';
		position: absolute;
		left: 50%;
		top: 50%;
		width: 0.875rem;
		height: 2px;
		border-radius: 2px;
		background: currentColor;
		translate: -50% -50%;
	}
	.op-faq__plus::after {
		rotate: 90deg;
	}
	.op-faq__item[open] .op-faq__plus {
		transform: rotate(45deg);
		background: hsl(var(--sun-400));
		color: hsl(var(--ink-1));
	}
	.op-faq__a {
		margin: 0;
		padding: 0 var(--space-8) var(--space-6) var(--space-6);
		max-width: 46rem;
		font-size: 1.0625rem;
		line-height: 1.6;
		color: hsl(var(--mk-text-2, var(--muted-foreground)));
		text-wrap: pretty;
	}
</style>
