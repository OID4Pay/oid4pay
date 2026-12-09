<!--
	EmptyState: the zero-data placeholder for a list or panel. A centered glyph
	disc, a heading, supporting copy, an optional children slot, and up to two
	actions (primary + secondary). Defaults the heading to <h3> because it is
	usually nested inside a Card whose CardTitle is the <h2>; override with
	`level`.

	Colors come from tokens (--muted disc, --muted-foreground glyph + copy,
	--foreground title) so it themes in light and dark.
-->
<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import Button from './Button.svelte';
	import type { Snippet } from 'svelte';

	type HeadingLevel = 'h2' | 'h3' | 'h4';

	interface Props {
		title?: string;
		description?: string;
		icon?: string;
		actionLabel?: string;
		actionHref?: string;
		onAction?: () => void;
		secondaryLabel?: string;
		secondaryHref?: string;
		onSecondary?: () => void;
		level?: HeadingLevel;
		class?: string;
		children?: Snippet;
	}

	let {
		title = 'Nothing here yet',
		description = 'Get started by creating your first item.',
		icon = 'inbox',
		actionLabel = '',
		actionHref = '',
		onAction = undefined,
		secondaryLabel = '',
		secondaryHref = '',
		onSecondary = undefined,
		level = 'h3',
		class: className = '',
		children
	}: Props = $props();

	// Inlined glyph map keeps the bundle free of an icon dependency.
	const icons: Record<string, string> = {
		inbox: 'M22 12h-6l-2 3h-4l-2-3H2',
		'alert-triangle':
			'M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0Z M12 9v4 M12 17h.01',
		'file-question':
			'M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z',
		search: 'M11 3a8 8 0 1 0 0 16a8 8 0 1 0 0-16z M21 21l-4.35-4.35'
	};

	let iconPath = $derived(icons[icon] ?? icons.inbox);
</script>

<div class={cn('op-empty', className)}>
	<div class="op-empty__disc">
		<svg
			class="op-empty__glyph"
			viewBox="0 0 24 24"
			fill="none"
			stroke="currentColor"
			stroke-width="2"
			stroke-linecap="round"
			stroke-linejoin="round"
			aria-hidden="true"
		>
			<path d={iconPath}></path>
		</svg>
	</div>

	{#if level === 'h2'}
		<h2 class="op-empty__title">{title}</h2>
	{:else if level === 'h3'}
		<h3 class="op-empty__title">{title}</h3>
	{:else}
		<h4 class="op-empty__title">{title}</h4>
	{/if}

	<p class="op-empty__desc">{description}</p>

	{@render children?.()}

	{#if (actionLabel && (actionHref || onAction)) || (secondaryLabel && (secondaryHref || onSecondary))}
		<div class="op-empty__actions">
			{#if actionLabel && actionHref}
				<Button href={actionHref}>{actionLabel}</Button>
			{:else if actionLabel && onAction}
				<Button onclick={onAction}>{actionLabel}</Button>
			{/if}
			{#if secondaryLabel && secondaryHref}
				<Button href={secondaryHref} variant="secondary">{secondaryLabel}</Button>
			{:else if secondaryLabel && onSecondary}
				<Button onclick={onSecondary} variant="secondary">{secondaryLabel}</Button>
			{/if}
		</div>
	{/if}
</div>

<style>
	.op-empty {
		display: flex;
		flex-direction: column;
		align-items: center;
		justify-content: center;
		padding: var(--space-12) var(--space-4);
		text-align: center;
	}

	.op-empty__disc {
		margin-bottom: var(--space-4);
		padding: var(--space-4);
		border-radius: var(--radius-full);
		background-color: hsl(var(--muted));
	}

	.op-empty__glyph {
		height: 2rem;
		width: 2rem;
		color: hsl(var(--muted-foreground));
	}

	.op-empty__title {
		margin: 0 0 var(--space-2);
		font-size: var(--text-lg);
		font-weight: var(--weight-semibold);
		color: hsl(var(--foreground));
	}

	.op-empty__desc {
		margin: 0 0 var(--space-6);
		max-width: 24rem;
		font-size: var(--text-sm);
		color: hsl(var(--muted-foreground));
	}

	.op-empty__actions {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}
	@media (min-width: 640px) {
		.op-empty__actions {
			flex-direction: row;
		}
	}
</style>
