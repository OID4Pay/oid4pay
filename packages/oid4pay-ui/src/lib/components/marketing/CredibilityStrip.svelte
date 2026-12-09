<!--
	CredibilityStrip: what we can honestly point to instead of a wall of logos:
	open standards, MIT-licensed verifiers, an EU company, an audit record. Four
	white cards, each an icon in a cobalt tint, a title and one line.
-->
<script lang="ts" module>
	import type { IconName } from './Icon.svelte';

	export interface CredItem {
		icon: IconName;
		title: string;
		body: string;
	}
</script>

<script lang="ts">
	import Icon from './Icon.svelte';

	interface Props {
		items: CredItem[];
		class?: string;
	}

	let { items, class: className = '' }: Props = $props();
</script>

<ul class="op-cred {className}">
	{#each items as item (item.title)}
		<li class="op-cred__item">
			<span class="op-cred__icon"><Icon name={item.icon} size={22} /></span>
			<div>
				<p class="op-cred__title">{item.title}</p>
				<p class="op-cred__body">{item.body}</p>
			</div>
		</li>
	{/each}
</ul>

<style>
	.op-cred {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(14rem, 1fr));
		gap: clamp(0.75rem, 1.5vw, 1rem);
		margin: 0;
		padding: 0;
		list-style: none;
	}
	.op-cred__item {
		display: flex;
		align-items: flex-start;
		gap: 0.875rem;
		padding: 1.125rem 1.25rem;
		border-radius: 1.25rem;
		background: hsl(var(--mk-surface));
		box-shadow: var(--shadow-card);
	}
	.op-cred__icon {
		display: grid;
		flex: none;
		place-items: center;
		width: 2.75rem;
		height: 2.75rem;
		border-radius: 50%;
		background: hsl(var(--cobalt-50));
		color: hsl(var(--mk-accent));
	}
	.op-cred__title {
		margin: 0;
		font-size: 1rem;
		font-weight: var(--weight-bold);
		color: hsl(var(--mk-text-1));
	}
	.op-cred__body {
		margin: 0.125rem 0 0;
		font-size: 0.9375rem;
		line-height: 1.45;
		color: hsl(var(--mk-text-2));
	}
</style>
