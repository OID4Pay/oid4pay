<!--
	Badge: a small, non-status label pill (counts, tags, category chips). For
	state/severity use StatusBadge instead (it carries the colorblind icon+token
	mapping). Variants: default (brand fill) | secondary (muted) |
	outline (bordered) | brand-soft (accent tint).
-->
<script lang="ts" module>
	export type BadgeVariant = 'default' | 'secondary' | 'outline' | 'brand-soft';
</script>

<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import type { Snippet } from 'svelte';
	import type { HTMLAttributes } from 'svelte/elements';

	interface Props extends HTMLAttributes<HTMLSpanElement> {
		variant?: BadgeVariant;
		class?: string;
		children?: Snippet;
	}

	let { variant = 'default', class: className = '', children, ...rest }: Props = $props();
</script>

<span {...rest} class={cn('op-badge-plain', `op-badge-plain--${variant}`, className)}>
	{@render children?.()}
</span>

<style>
	.op-badge-plain {
		display: inline-flex;
		align-items: center;
		gap: var(--space-1);
		border: 1px solid transparent;
		border-radius: var(--radius-full);
		padding: 0.125rem var(--space-2);
		font-size: var(--text-xs);
		font-weight: var(--weight-medium);
		line-height: 1.1;
		white-space: nowrap;
	}

	.op-badge-plain--default {
		background-color: hsl(var(--primary));
		color: hsl(var(--primary-foreground));
	}
	.op-badge-plain--secondary {
		background-color: hsl(var(--secondary));
		color: hsl(var(--secondary-foreground));
	}
	.op-badge-plain--outline {
		border-color: hsl(var(--border));
		color: hsl(var(--foreground));
	}
	.op-badge-plain--brand-soft {
		background-color: hsl(var(--accent));
		color: hsl(var(--accent-foreground));
	}
</style>
