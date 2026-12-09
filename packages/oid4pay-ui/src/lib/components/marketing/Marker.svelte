<!--
	Marker: the one highlighted word in a headline, drawn like a highlighter pen
	over a contract. Sun-yellow fill, ink text, a slight tilt. Use once per page.
	The fill draws in from the left once on load (skipped under reduced motion);
	the word itself is always visible.
-->
<script lang="ts">
	import type { Snippet } from 'svelte';

	interface Props {
		class?: string;
		children?: Snippet;
	}

	let { class: className = '', children }: Props = $props();
</script>

<mark class="op-marker {className}"><span>{@render children?.()}</span></mark>

<style>
	.op-marker {
		position: relative;
		display: inline-block;
		margin-inline: -0.04em;
		padding: 0.02em 0.16em 0.08em;
		border-radius: 0.22em;
		background: transparent;
		color: hsl(var(--mk-highlight-fg, var(--ink-1)));
		transform: rotate(-1.8deg);
		isolation: isolate;
	}
	.op-marker::before {
		content: '';
		position: absolute;
		inset: 0;
		z-index: -1;
		border-radius: inherit;
		background: hsl(var(--mk-highlight, var(--sun-400)));
		transform-origin: left center;
		animation: op-marker-draw 700ms var(--ease-out-expo) 450ms backwards;
	}
	@keyframes op-marker-draw {
		from {
			transform: scaleX(0);
		}
	}
	@media (prefers-reduced-motion: reduce) {
		.op-marker::before {
			animation: none;
		}
	}
</style>
