<!-- CardFooter: a horizontal action row at the bottom of a Card
	(flex / items-center / p-6 with no top padding). -->
<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import type { Snippet } from 'svelte';

	interface Props {
		class?: string;
		children?: Snippet;
		[key: string]: unknown;
	}

	let { class: className = undefined, children, ...rest }: Props = $props();
</script>

<div class={cn('op-card-footer', className)} {...rest}>
	{@render children?.()}
</div>

<style>
	.op-card-footer {
		display: flex;
		align-items: center;
		padding: var(--space-6);
		padding-top: 0;
	}
</style>
