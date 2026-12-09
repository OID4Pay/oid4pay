<!-- CardContent: the body region of a Card (p-6 with no top padding so it
	sits flush under the header). -->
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

<div class={cn('op-card-content', className)} {...rest}>
	{@render children?.()}
</div>

<style>
	.op-card-content {
		padding: var(--space-6);
		padding-top: 0;
	}
</style>
