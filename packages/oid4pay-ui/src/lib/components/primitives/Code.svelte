<!--
	Code: a syntax-highlighted code block. The source is passed as a plain JS
	STRING via the `src` prop, e.g.

	  <Code lang="json" src={`{ "a": 1 }`} />

	Rendering goes through {@html}: the string is run through
	highlightToHtml(src, lang) from $lib/utils/highlight.js, which either emits
	highlight.js output for a known `lang` (hljs escapes all token text) or
	HTML-escapes the source via escapeHtml for an unknown/text language or on
	error. Output safety depends entirely on highlightToHtml always escaping, so
	any future change to highlight.ts MUST preserve both the hljs escaping and
	the escapeHtml fallback, or untrusted `src` could inject markup through the
	{@html} sink. highlightToHtml is deterministic across server and client, so
	{@html} produces no hydration mismatch.

	`lang` selects the highlight grammar and is also recorded as a data
	attribute and (optionally) shown as a corner label.

	An optional copy button copies the raw source. Clipboard access is guarded
	inside the click handler, so the component is SSR- and prerender-safe (no
	top-level browser API access).
-->
<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import { highlightToHtml } from '$lib/utils/highlight.js';
	import { onDestroy } from 'svelte';

	interface Props {
		/** The code to render. Highlighted (or HTML-escaped) via highlightToHtml. */
		src: string;
		/** Informational language tag (data attribute + optional label). */
		lang?: string;
		/** Show the language label in the top-right corner. */
		showLang?: boolean;
		/** Render a copy-to-clipboard button. */
		copy?: boolean;
		/** Accessible label for the copy button. */
		copyLabel?: string;
		class?: string;
	}

	let {
		src,
		lang = 'text',
		showLang = false,
		copy = false,
		copyLabel = 'Copy code',
		class: className = ''
	}: Props = $props();

	// Highlighted HTML for {@html}. $derived (not $effect) for a pure computed
	// value; src/lang are static props so this runs once, and the server and
	// client produce the same string (no hydration mismatch).
	const html = $derived(highlightToHtml(src, lang));

	let copied = $state(false);
	let resetTimer: ReturnType<typeof setTimeout> | undefined;

	async function handleCopy(): Promise<void> {
		// Guarded here (not at module top level) so the module is SSR-safe.
		if (typeof navigator === 'undefined' || !navigator.clipboard) return;
		try {
			await navigator.clipboard.writeText(src);
			copied = true;
			clearTimeout(resetTimer);
			resetTimer = setTimeout(() => {
				copied = false;
			}, 2000);
		} catch {
			// Clipboard can reject (permissions / insecure context); fail quietly.
		}
	}

	// Clear any pending copy-reset timer if the block unmounts within the window.
	onDestroy(() => clearTimeout(resetTimer));
</script>

<div class={cn('op-code', className)} data-lang={lang}>
	{#if copy || (showLang && lang)}
		<div class="op-code__bar">
			{#if showLang && lang}
				<span class="op-code__lang">{lang}</span>
			{/if}
			{#if copy}
				<button
					type="button"
					class="op-code__copy"
					onclick={handleCopy}
					aria-label={copyLabel}
				>
					{copied ? 'Copied' : 'Copy'}
				</button>
				<span class="op-code__sr" aria-live="polite">{copied ? 'Copied to clipboard' : ''}</span>
			{/if}
		</div>
	{/if}
	<!-- A horizontally scrollable block must be reachable and scrollable by keyboard. -->
	<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
	<pre class="op-code__pre" tabindex="0"><code class="op-code__code hljs">{@html html}</code></pre>
</div>

<style>
	.op-code {
		position: relative;
		border: 1px solid hsl(var(--border));
		border-radius: var(--radius);
		background-color: hsl(var(--muted) / 0.5);
		overflow: hidden;
	}

	.op-code__bar {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		padding: var(--space-1) var(--space-2) var(--space-1) var(--space-3);
		border-bottom: 1px solid hsl(var(--border));
		background-color: hsl(var(--muted) / 0.6);
	}

	.op-code__lang {
		font-family: var(--font-mono);
		font-size: var(--text-xs);
		color: hsl(var(--muted-foreground));
		text-transform: uppercase;
		letter-spacing: 0.04em;
	}

	/* Visually hidden but kept in the a11y tree for the copy-state live region. */
	.op-code__sr {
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

	.op-code__copy {
		appearance: none;
		border: 1px solid hsl(var(--border));
		border-radius: var(--radius-sm);
		background-color: hsl(var(--background));
		color: hsl(var(--foreground));
		font-family: inherit;
		font-size: var(--text-xs);
		font-weight: var(--weight-medium);
		padding: 0.125rem var(--space-2);
		cursor: pointer;
		transition: background-color var(--duration-fast) var(--ease-standard);
	}
	.op-code__copy:hover {
		background-color: hsl(var(--accent));
		color: hsl(var(--accent-foreground));
	}
	.op-code__copy:focus-visible {
		outline: 2px solid hsl(var(--ring));
		outline-offset: 2px;
	}

	.op-code__pre {
		margin: 0;
		padding: var(--space-4);
		overflow-x: auto;
	}

	.op-code__code {
		font-family: var(--font-mono);
		/* No ligatures in code: Geist Mono's contextual alternates turn ASCII
		   runs such as arrows and ellipses into glyphs that can render as tofu; keep code
		   literal. */
		font-variant-ligatures: none;
		font-feature-settings: 'liga' 0, 'calt' 0;
		font-size: var(--text-sm);
		line-height: var(--leading-normal);
		color: hsl(var(--foreground));
		white-space: pre;
		tab-size: 2;
	}
</style>
