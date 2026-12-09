<!--
	StatusBanner (a.k.a. Callout / Banner): a block notice whose state is encoded
	by THREE redundant channels: a leading glyph, the text, and a luminance-
	distinct token color (never hue alone), so it is legible for colorblind
	users. `role` is `alert` for states the user must act on (errors + warnings)
	and `status` otherwise so the announcement politeness matches severity.

	Tailwind-free: token surface/border/text mapping, spacing gap-3 / p-3 / text-sm.
-->
<script lang="ts" module>
	export type StatusVariant = 'success' | 'warning' | 'info' | 'destructive' | 'neutral';

	// Inline lucide-style glyphs keep the bundle free of an icon dependency. The
	// icon is a redundant encoding of the variant so the status is legible
	// without relying on color alone (colorblind safety). Icons are always
	// aria-hidden because the surrounding text carries the meaning.
	export const STATUS_ICON_PATHS: Record<StatusVariant, string> = {
		// check-circle
		success: 'M21.801 10A10 10 0 1 1 17 3.335 M9 11l3 3L22 4',
		// alert-triangle
		warning:
			'M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0Z M12 9v4 M12 17h.01',
		// info
		info: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20Z M12 16v-4 M12 8h.01',
		// alert-circle
		destructive: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20Z M12 8v4 M12 16h.01',
		// minus / dash for a quiet neutral notice
		neutral: 'M5 12h14'
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import type { Snippet } from 'svelte';
	import type { HTMLAttributes } from 'svelte/elements';

	interface Props extends HTMLAttributes<HTMLDivElement> {
		variant?: StatusVariant;
		title?: string;
		class?: string;
		children?: Snippet;
	}

	let {
		variant = 'info',
		title = '',
		class: className = '',
		children,
		...rest
	}: Props = $props();

	let role = $derived(variant === 'destructive' || variant === 'warning' ? 'alert' : 'status');
	let iconPath = $derived(STATUS_ICON_PATHS[variant]);
</script>

<div
	{...rest}
	{role}
	data-status-variant={variant}
	class={cn('op-banner', `op-banner--${variant}`, className)}
>
	<svg
		class="op-banner__icon"
		viewBox="0 0 24 24"
		fill="none"
		stroke="currentColor"
		stroke-width="2"
		stroke-linecap="round"
		stroke-linejoin="round"
		aria-hidden="true"
		focusable="false"
	>
		<path d={iconPath}></path>
	</svg>
	<div class="op-banner__body">
		{#if title}
			<p class="op-banner__title">{title}</p>
		{/if}
		{#if children}
			<div class={title ? 'op-banner__content--spaced' : ''}>
				{@render children()}
			</div>
		{/if}
	</div>
</div>

<style>
	.op-banner {
		display: flex;
		align-items: flex-start;
		gap: var(--space-3);
		border: 1px solid transparent;
		border-radius: var(--radius);
		padding: var(--space-3);
		font-size: var(--text-sm);
	}

	.op-banner__icon {
		margin-top: 0.125rem;
		height: 1rem;
		width: 1rem;
		flex-shrink: 0;
	}

	.op-banner__body {
		min-width: 0;
		flex: 1 1 0%;
	}

	.op-banner__title {
		margin: 0;
		font-weight: var(--weight-medium);
	}

	.op-banner__content--spaced {
		margin-top: var(--space-1);
	}

	/* Each variant pairs a low-opacity tint of the semantic token (calm fill on
	   both light and dark surfaces) with the full-strength token for the text
	   and border, which is the AA-verified foreground. Opacities are
	   0.1, 0.15, 0.4 and 0.5. */
	.op-banner--success {
		border-color: hsl(var(--success) / 0.4);
		background-color: hsl(var(--success) / 0.1);
		color: hsl(var(--success));
	}
	.op-banner--warning {
		border-color: hsl(var(--warning) / 0.5);
		background-color: hsl(var(--warning) / 0.15);
		color: hsl(var(--warning));
	}
	.op-banner--info {
		border-color: hsl(var(--info) / 0.4);
		background-color: hsl(var(--info) / 0.1);
		color: hsl(var(--info));
	}
	.op-banner--destructive {
		border-color: hsl(var(--destructive) / 0.4);
		background-color: hsl(var(--destructive) / 0.1);
		color: hsl(var(--destructive));
	}
	.op-banner--neutral {
		border-color: hsl(var(--border));
		background-color: hsl(var(--muted) / 0.4);
		color: hsl(var(--muted-foreground));
	}
</style>
