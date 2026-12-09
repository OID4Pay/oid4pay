<!--
	SkipLink: a "skip to main content" link for keyboard users. Visually hidden
	until it receives focus, then it becomes a high-contrast button pinned to the
	top-left of the viewport. Defaults to targeting #main; give your page's main
	region id="main" and tabindex="-1". Place this as the first focusable element
	in the document (top of the layout).
-->
<script lang="ts">
	interface Props {
		/** Fragment target, default the page main region. */
		href?: string;
		children?: import('svelte').Snippet;
	}

	let { href = '#main', children }: Props = $props();
</script>

<a {href} class="op-skip">
	{#if children}{@render children()}{:else}Skip to main content{/if}
</a>

<style>
	/* Visually hidden by default (sr-only). */
	.op-skip {
		position: absolute;
		width: 1px;
		height: 1px;
		padding: 0;
		margin: -1px;
		overflow: hidden;
		clip: rect(0, 0, 0, 0);
		white-space: nowrap;
		border: 0;
	}

	/* On focus it becomes a real, anchored button. */
	.op-skip:focus,
	.op-skip:focus-visible {
		position: fixed;
		top: var(--space-3);
		left: var(--space-3);
		z-index: 50;
		width: auto;
		height: auto;
		clip: auto;
		margin: 0;
		padding: var(--space-2) var(--space-3);
		border-radius: var(--radius);
		background-color: hsl(var(--background));
		color: hsl(var(--foreground));
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		text-decoration: none;
		box-shadow: var(--shadow-lg);
		outline: 2px solid hsl(var(--ring));
		outline-offset: 2px;
	}
</style>
