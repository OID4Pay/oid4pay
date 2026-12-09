<!--
	Input: a single-line text field bound via `bind:value`. Tailwind-free
	(h-10 / full width / rounded-md / form-control border / page background /
	text-sm / 2px focus ring / disabled state).
-->
<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import type { HTMLInputAttributes } from 'svelte/elements';

	type Props = Omit<HTMLInputAttributes, 'value'> & {
		class?: string;
		value?: string | number | undefined;
	};

	let {
		class: className = undefined,
		value = $bindable(undefined),
		type = 'text',
		oninput: userOnInput,
		...rest
	}: Props = $props();

	// Compose the binding write with any consumer-supplied oninput. Pulling
	// oninput out of rest stops {...rest} from overriding the binding handler
	// (which would silently freeze bind:value); we then forward to the consumer.
	function handleInput(e: Event & { currentTarget: HTMLInputElement }): void {
		value = e.currentTarget.value;
		userOnInput?.(e);
	}
</script>

<input {type} {value} oninput={handleInput} class={cn('op-input', className)} {...rest} />

<style>
	.op-input {
		display: flex;
		height: 2.5rem;
		width: 100%;
		border: 1px solid hsl(var(--input));
		border-radius: var(--radius);
		background-color: hsl(var(--background));
		color: hsl(var(--foreground));
		padding: var(--space-2) var(--space-3);
		font-family: inherit;
		font-size: var(--text-sm);
		line-height: 1.4;
	}

	.op-input::placeholder {
		color: hsl(var(--muted-foreground));
	}

	.op-input:focus-visible {
		outline: 2px solid hsl(var(--ring));
		outline-offset: 2px;
	}

	.op-input:disabled {
		cursor: not-allowed;
		opacity: 0.5;
	}
</style>
