<!--
	EvidenceTrail: the four signed records a payment leaves behind, in the order
	they happen: the merchant's signed offer, the mandate OID4Pay signed on the
	human's approval, the agent's proof that it holds the key, and the merchant's
	signed receipt. The dashed links show the order only. The four records are
	separate signed artefacts; the hash-linked audit record is a different thing
	and is not drawn here.
-->
<script lang="ts" module>
	import type { IconName } from './Icon.svelte';

	export interface TrailItem {
		icon: IconName;
		who: string;
		title: string;
		body: string;
	}
</script>

<script lang="ts">
	import Icon from './Icon.svelte';

	interface Props {
		items: TrailItem[];
		class?: string;
	}

	let { items, class: className = '' }: Props = $props();
</script>

<ol class="op-trail {className}">
	{#each items as item (item.title)}
		<li class="op-trail__item">
			<div class="op-trail__head">
				<span class="op-trail__icon"><Icon name={item.icon} size={20} /></span>
				<span class="op-trail__who">{item.who}</span>
			</div>
			<h3 class="op-trail__title">{item.title}</h3>
			<p class="op-trail__body">{item.body}</p>
		</li>
	{/each}
</ol>

<style>
	.op-trail {
		display: grid;
		gap: 1.25rem;
		margin: 0;
		padding: 0;
		list-style: none;
	}
	@media (min-width: 48rem) {
		.op-trail {
			grid-template-columns: repeat(2, minmax(0, 1fr));
		}
	}
	@media (min-width: 72rem) {
		.op-trail {
			grid-template-columns: repeat(4, minmax(0, 1fr));
		}
	}
	.op-trail__item {
		position: relative;
		display: grid;
		grid-template-rows: auto auto 1fr;
		gap: 0.75rem;
		padding: 1.5rem;
		border-radius: var(--radius-card);
		background: hsl(var(--mk-surface));
		box-shadow: var(--shadow-card);
	}
	/* The link to the next record. */
	@media (min-width: 72rem) {
		.op-trail__item:not(:last-child)::after {
			content: '';
			position: absolute;
			top: 2.5rem;
			right: calc(-1.25rem - 1px);
			width: 1.25rem;
			border-top: 2px dashed hsl(var(--cobalt-300));
		}
	}
	.op-trail__head {
		display: flex;
		align-items: center;
		gap: 0.75rem;
	}
	.op-trail__icon {
		display: grid;
		place-items: center;
		width: 2.25rem;
		height: 2.25rem;
		border-radius: 50%;
		background: hsl(var(--cobalt-50));
		color: hsl(var(--mk-accent));
	}
	.op-trail__who {
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		letter-spacing: 0.1em;
		text-transform: uppercase;
		color: hsl(var(--mk-text-3));
	}
	.op-trail__title {
		margin: 0;
		font-size: 1.125rem;
		font-weight: var(--weight-semibold);
		letter-spacing: -0.015em;
		color: hsl(var(--mk-text-1));
	}
	.op-trail__body {
		margin: 0;
		font-size: 0.9375rem;
		line-height: 1.55;
		color: hsl(var(--mk-text-2));
	}
</style>
