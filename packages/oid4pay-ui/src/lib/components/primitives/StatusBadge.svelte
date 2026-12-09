<!--
	StatusBadge: an inline status pill (a leading glyph plus a text label), both
	carried by the semantic token color, so the state is encoded by icon + text +
	color (never color alone) for colorblind safety. The icon is aria-hidden
	because the label is the accessible name.

	Tailwind-free: shares the icon paths and variant set with StatusBanner, with
	the same token surface/border/text mapping, shaped rounded-full / px-2 /
	py-0.5 / text-xs / medium weight.
-->
<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import { STATUS_ICON_PATHS, type StatusVariant } from './StatusBanner.svelte';
	import type { Snippet } from 'svelte';
	import type { HTMLAttributes } from 'svelte/elements';

	interface Props extends HTMLAttributes<HTMLSpanElement> {
		variant?: StatusVariant;
		label?: string;
		class?: string;
		children?: Snippet;
	}

	let {
		variant = 'neutral',
		label = '',
		class: className = '',
		children,
		...rest
	}: Props = $props();

	let iconPath = $derived(STATUS_ICON_PATHS[variant]);
</script>

<span
	{...rest}
	data-status-variant={variant}
	class={cn('op-badge', `op-badge--${variant}`, className)}
>
	<svg
		class="op-badge__icon"
		viewBox="0 0 24 24"
		fill="none"
		stroke="currentColor"
		stroke-width="2.25"
		stroke-linecap="round"
		stroke-linejoin="round"
		aria-hidden="true"
		focusable="false"
	>
		<path d={iconPath}></path>
	</svg>
	{#if children}{@render children()}{:else}{label}{/if}
</span>

<style>
	.op-badge {
		display: inline-flex;
		align-items: center;
		gap: var(--space-1);
		border: 1px solid transparent;
		border-radius: var(--radius-full);
		padding: 0.125rem var(--space-2);
		font-size: var(--text-xs);
		font-weight: var(--weight-medium);
		line-height: 1.1;
	}

	.op-badge__icon {
		height: 0.75rem;
		width: 0.75rem;
		flex-shrink: 0;
	}

	/* Same token tint/border/text mapping and opacities as StatusBanner. */
	.op-badge--success {
		border-color: hsl(var(--success) / 0.4);
		background-color: hsl(var(--success) / 0.1);
		color: hsl(var(--success));
	}
	.op-badge--warning {
		border-color: hsl(var(--warning) / 0.5);
		background-color: hsl(var(--warning) / 0.15);
		color: hsl(var(--warning));
	}
	.op-badge--info {
		border-color: hsl(var(--info) / 0.4);
		background-color: hsl(var(--info) / 0.1);
		color: hsl(var(--info));
	}
	.op-badge--destructive {
		border-color: hsl(var(--destructive) / 0.4);
		background-color: hsl(var(--destructive) / 0.1);
		color: hsl(var(--destructive));
	}
	.op-badge--neutral {
		border-color: hsl(var(--border));
		background-color: hsl(var(--muted) / 0.4);
		color: hsl(var(--muted-foreground));
	}
</style>
