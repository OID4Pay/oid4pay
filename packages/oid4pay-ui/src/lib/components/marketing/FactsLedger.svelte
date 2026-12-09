<!--
	FactsLedger: plain facts in three columns: what OID4Pay is, what it is not,
	and who stands behind it. Each line is paired with an icon and words, so
	meaning never rests on colour.
-->
<script lang="ts">
	import Icon from './Icon.svelte';

	interface Props {
		is: string[];
		isNot: string[];
		company: string[];
		class?: string;
	}

	let { is, isNot, company, class: className = '' }: Props = $props();
</script>

<div class="op-facts {className}">
	<section class="op-facts__col" aria-labelledby="op-facts-is">
		<p class="op-facts__label" id="op-facts-is">It is</p>
		<ul>
			{#each is as line (line)}
				<li><Icon name="check" size={16} class="op-facts__yes" /><span>{line}</span></li>
			{/each}
		</ul>
	</section>
	<section class="op-facts__col" aria-labelledby="op-facts-not">
		<p class="op-facts__label" id="op-facts-not">It is not</p>
		<ul>
			{#each isNot as line (line)}
				<li><Icon name="refuse" size={16} class="op-facts__no" /><span>{line}</span></li>
			{/each}
		</ul>
	</section>
	<section class="op-facts__col" aria-labelledby="op-facts-who">
		<p class="op-facts__label" id="op-facts-who">Who stands behind it</p>
		<ul>
			{#each company as line (line)}
				<li><span>{line}</span></li>
			{/each}
		</ul>
	</section>
</div>

<style>
	.op-facts {
		display: grid;
		gap: clamp(0.875rem, 1.6vw, 1.25rem);
	}
	@media (min-width: 52rem) {
		.op-facts {
			grid-template-columns: repeat(3, minmax(0, 1fr));
		}
	}
	.op-facts__col {
		padding: clamp(1.5rem, 3vw, 2rem);
		border-radius: var(--radius-card);
		background: hsl(var(--mk-surface));
		box-shadow: var(--shadow-card);
	}
	.op-facts__col:nth-child(3) {
		background: hsl(var(--sun-400));
		--mk-text-3: var(--ink-1);
	}
	.op-facts__label {
		margin: 0;
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		font-weight: var(--weight-medium);
		letter-spacing: 0.08em;
		text-transform: uppercase;
		color: hsl(var(--mk-text-3));
	}
	.op-facts ul {
		display: grid;
		gap: 0.875rem;
		margin: 1.25rem 0 0;
		padding: 0;
		list-style: none;
	}
	.op-facts li {
		display: flex;
		align-items: flex-start;
		gap: 0.625rem;
		font-size: 1rem;
		line-height: 1.5;
		color: hsl(var(--mk-text-1));
	}
	.op-facts li :global(svg) {
		box-sizing: content-box;
		flex: none;
		width: 0.875rem;
		height: 0.875rem;
		margin-top: 0.1rem;
		padding: 0.25rem;
		border-radius: 50%;
	}
	.op-facts li :global(.op-facts__yes) {
		background: hsl(var(--mk-in));
		color: hsl(var(--mk-in-fg));
	}
	.op-facts li :global(.op-facts__no) {
		background: hsl(var(--mk-surface-2));
		color: hsl(var(--mk-text-2));
	}
</style>
