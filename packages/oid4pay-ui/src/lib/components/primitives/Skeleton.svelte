<!--
	Skeleton: a decorative loading placeholder. The pulse only animates when
	motion is safe (users who request reduced motion get a static block), and
	the element is role="presentation" + aria-hidden so screen readers skip it.
	Variants size common shapes (text line, title, avatar, button, card,
	table-row); pass a `class` for anything bespoke. The fill is the
	--muted token.
-->
<script lang="ts">
	import { cn } from '$lib/utils/cn.js';

	type Variant = 'default' | 'text' | 'title' | 'avatar' | 'button' | 'card' | 'table-row';

	interface Props {
		class?: string;
		variant?: Variant;
	}

	let { class: className = '', variant = 'default' }: Props = $props();
</script>

<div
	class={cn('op-skeleton', `op-skeleton--${variant}`, className)}
	role="presentation"
	aria-hidden="true"
></div>

<style>
	.op-skeleton {
		background-color: hsl(var(--muted));
		border-radius: var(--radius-sm);
	}

	/* Pulse only when the user has not asked for reduced motion (the
	   motion-safe: equivalent). base.css would also zero this, but gating here
	   keeps the behavior correct even without that layer. */
	@media (prefers-reduced-motion: no-preference) {
		.op-skeleton {
			animation: op-skeleton-pulse 2s cubic-bezier(0.4, 0, 0.6, 1) infinite;
		}
	}

	@keyframes op-skeleton-pulse {
		0%,
		100% {
			opacity: 1;
		}
		50% {
			opacity: 0.5;
		}
	}

	.op-skeleton--text {
		height: 1rem;
		width: 100%;
	}
	.op-skeleton--title {
		height: 2rem;
		width: 12rem;
	}
	.op-skeleton--avatar {
		height: 2.5rem;
		width: 2.5rem;
		border-radius: var(--radius-full);
	}
	.op-skeleton--button {
		height: 2.25rem;
		width: 6rem;
		border-radius: var(--radius);
	}
	.op-skeleton--card {
		height: 8rem;
		width: 100%;
		border-radius: var(--radius-lg);
	}
	.op-skeleton--table-row {
		height: 3rem;
		width: 100%;
	}
</style>
