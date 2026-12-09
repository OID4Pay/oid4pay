<!--
	Breadcrumb: an ordered trail of links ending in the current page. A leading
	home glyph links to "/"; chevrons separate items; the last item is plain
	text marked aria-current="page". Wrapped in <nav aria-label="Breadcrumb">.

	Colors come from the semantic tokens (--muted-foreground for links,
	--foreground for the current page) so it themes correctly in light and dark.
-->
<script lang="ts">
	interface BreadcrumbItem {
		label: string;
		href?: string;
	}

	interface Props {
		items: BreadcrumbItem[];
		size?: 'sm' | 'base';
		/** Override the home link target. */
		homeHref?: string;
	}

	let { items, size = 'sm', homeHref = '/' }: Props = $props();
</script>

<nav class={`op-crumb op-crumb--${size}`} aria-label="Breadcrumb">
	<ol class="op-crumb__list">
		<li class="op-crumb__item">
			<a href={homeHref} class="op-crumb__link" aria-label="Home">
				<svg
					class="op-crumb__icon"
					viewBox="0 0 24 24"
					fill="none"
					stroke="currentColor"
					stroke-width="2"
					stroke-linecap="round"
					stroke-linejoin="round"
					aria-hidden="true"
					focusable="false"
				>
					<path d="M3 12L12 3l9 9"></path>
					<path d="M5 10v10h14V10"></path>
				</svg>
			</a>
		</li>
		{#each items as item, i (i)}
			<li class="op-crumb__item">
				<svg
					class="op-crumb__sep"
					viewBox="0 0 24 24"
					fill="none"
					stroke="currentColor"
					stroke-width="2"
					stroke-linecap="round"
					stroke-linejoin="round"
					aria-hidden="true"
					focusable="false"
				>
					<path d="M9 18l6-6-6-6"></path>
				</svg>
				{#if i === items.length - 1}
					<span class="op-crumb__current" aria-current="page">{item.label}</span>
				{:else}
					<a href={item.href} class="op-crumb__link">{item.label}</a>
				{/if}
			</li>
		{/each}
	</ol>
</nav>

<style>
	.op-crumb {
		display: flex;
		align-items: center;
		margin-bottom: var(--space-6);
		font-size: var(--text-sm);
	}
	.op-crumb--base {
		font-size: var(--text-base);
	}

	.op-crumb__list {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		margin: 0;
		padding: 0;
		list-style: none;
	}
	.op-crumb--base .op-crumb__list {
		gap: 0.625rem;
	}

	.op-crumb__item {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.op-crumb--base .op-crumb__item {
		gap: 0.625rem;
	}

	.op-crumb__link {
		display: inline-flex;
		align-items: center;
		color: hsl(var(--muted-foreground));
		text-decoration: none;
		border-radius: var(--radius-sm);
		transition: color var(--duration-fast) var(--ease-standard);
	}
	.op-crumb__link:hover {
		color: hsl(var(--foreground));
	}
	.op-crumb__link:focus-visible {
		outline: 2px solid hsl(var(--ring));
		outline-offset: 2px;
	}

	.op-crumb__current {
		color: hsl(var(--foreground));
		font-weight: var(--weight-medium);
	}

	.op-crumb__icon {
		height: 1rem;
		width: 1rem;
	}
	.op-crumb--base .op-crumb__icon {
		height: 1.25rem;
		width: 1.25rem;
	}

	/* The chevron sits a step dimmer than the link text. */
	.op-crumb__sep {
		height: 1rem;
		width: 1rem;
		flex-shrink: 0;
		color: hsl(var(--muted-foreground) / 0.6);
	}
	.op-crumb--base .op-crumb__sep {
		height: 1.25rem;
		width: 1.25rem;
	}
</style>
