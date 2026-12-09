<!--
	Label: a form-control label. Associate it with a control via the `for` prop
	(matching the control's id). Styled text-sm / medium / tight leading.
-->
<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import type { Snippet } from 'svelte';

	interface Props {
		class?: string;
		for?: string;
		children?: Snippet;
	}

	let { class: className = undefined, for: htmlFor = undefined, children }: Props = $props();
</script>

<label for={htmlFor} class={cn('op-label', className)}>
	{@render children?.()}
</label>

<style>
	.op-label {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		line-height: 1;
	}
</style>
