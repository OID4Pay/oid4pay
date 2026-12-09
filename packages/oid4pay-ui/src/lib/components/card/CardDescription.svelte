<!-- CardDescription: muted supporting copy under a CardTitle
	(text-sm / muted-foreground). -->
<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import type { Snippet } from 'svelte';

	interface Props {
		class?: string;
		children?: Snippet;
	}

	let { class: className = undefined, children }: Props = $props();
</script>

<p class={cn('op-card-description', className)}>
	{@render children?.()}
</p>

<style>
	.op-card-description {
		margin: 0;
		font-size: var(--text-sm);
		color: hsl(var(--muted-foreground));
	}
</style>
