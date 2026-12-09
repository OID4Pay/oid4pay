<!--
	VerifierTerminal: the five-minute verifier example, as a terminal. Tabs switch
	between languages; each tab shows an install line, a run line and the real
	output of that example. "Run" prints the output line by line.

	Without JavaScript the finished output is already on the page. The output is
	data (passed in), so the lines shown here are the lines the example prints;
	a test in the docs site compares them with the examples' golden files.
-->
<script lang="ts" module>
	export type OutKind = 'ok' | 'no' | 'dim' | 'plain';
	export interface OutLine {
		kind: OutKind;
		text: string;
	}
	export interface TerminalTab {
		id: string;
		label: string;
		install: string;
		run: string;
		output: OutLine[];
	}
</script>

<script lang="ts">
	import { onMount } from 'svelte';
	import Icon from './Icon.svelte';

	interface Props {
		tabs: TerminalTab[];
		id?: string;
		class?: string;
	}

	let { tabs, id = 'term', class: className = '' }: Props = $props();

	let active = $state(0);
	let shown = $state(-1); // -1 = all lines (the server-rendered, finished state)
	let mounted = $state(false);
	let copied = $state('');
	let timer: ReturnType<typeof setInterval> | undefined;

	onMount(() => {
		mounted = true;
		return () => {
			clearInterval(timer);
		};
	});

	const tab = $derived(tabs[active] ?? tabs[0]);
	const visible = $derived(shown < 0 ? tab.output : tab.output.slice(0, shown));
	const running = $derived(shown >= 0 && shown < tab.output.length);

	function run() {
		clearInterval(timer);
		shown = 0;
		const reduced =
			typeof window.matchMedia === 'function' &&
			window.matchMedia('(prefers-reduced-motion: reduce)').matches;
		if (reduced) {
			shown = -1;
			return;
		}
		timer = setInterval(() => {
			shown += 1;
			if (shown >= tab.output.length) {
				clearInterval(timer);
				shown = -1;
			}
		}, 260);
	}

	function select(i: number) {
		clearInterval(timer);
		active = i;
		shown = -1;
	}

	function onKey(e: KeyboardEvent) {
		const last = tabs.length - 1;
		let next = active;
		if (e.key === 'ArrowRight') next = active === last ? 0 : active + 1;
		else if (e.key === 'ArrowLeft') next = active === 0 ? last : active - 1;
		else if (e.key === 'Home') next = 0;
		else if (e.key === 'End') next = last;
		else return;
		e.preventDefault();
		select(next);
		queueMicrotask(() => document.getElementById(`${id}-tab-${next}`)?.focus());
	}

	async function copy(text: string, key: string) {
		try {
			await navigator.clipboard.writeText(text);
			copied = key;
			setTimeout(() => (copied = ''), 1400);
		} catch {
			// Clipboard can be blocked; the text stays selectable.
		}
	}
</script>

<div class={`op-term ${className}`}>
	<div class="op-term__bar">
		<div class="op-term__tabs" role="tablist" aria-label="Language">
			{#each tabs as t, i (t.id)}
				<button
					type="button"
					role="tab"
					id={`${id}-tab-${i}`}
					class="op-term__tab"
					aria-selected={active === i}
					aria-controls={`${id}-panel`}
					tabindex={active === i ? 0 : -1}
					onclick={() => select(i)}
					onkeydown={onKey}
				>
					{t.label}
				</button>
			{/each}
		</div>
		{#if mounted}
			<button type="button" class="op-term__run" onclick={run} disabled={running}>
				<Icon name={shown === -1 ? 'replay' : 'play'} size={16} />
				{shown === -1 ? 'Run again' : 'Running'}
			</button>
		{/if}
	</div>

	<div class="op-term__body" role="tabpanel" id={`${id}-panel`} aria-labelledby={`${id}-tab-${active}`} tabindex="0">
		<div class="op-term__cmd">
			<span class="op-term__prompt" aria-hidden="true">$</span>
			<code>{tab.install}</code>
			{#if mounted}
				<button type="button" class="op-term__copy" onclick={() => copy(tab.install, `i${active}`)} aria-label="Copy install command">
					<Icon name={copied === `i${active}` ? 'check' : 'copy'} size={16} />
				</button>
			{/if}
		</div>
		<div class="op-term__cmd">
			<span class="op-term__prompt" aria-hidden="true">$</span>
			<code>{tab.run}</code>
			{#if mounted}
				<button type="button" class="op-term__copy" onclick={() => copy(tab.run, `r${active}`)} aria-label="Copy run command">
					<Icon name={copied === `r${active}` ? 'check' : 'copy'} size={16} />
				</button>
			{/if}
		</div>
		<pre class="op-term__out" aria-label="Output">{#each visible as line, i (i)}<span class={`op-term__line op-term__line--${line.kind}`}>{line.text}
</span>{/each}</pre>
	</div>
</div>

<style>
	/* A terminal is dark on every ground: the colours are fixed, not read from the
	   band tokens. */
	.op-term {
		--t-bg: var(--navy-1000);
		--t-bar: var(--cobalt-950);
		--t-line: var(--cobalt-800);
		--t-text: 0 0% 100%;
		--t-dim: var(--cobalt-200);
		--t-ok: var(--green-400);
		--t-no: var(--red-400);
		border: 1.5px solid hsl(var(--t-line));
		border-radius: var(--radius-card);
		background: hsl(var(--t-bg));
		color: hsl(var(--t-text));
		overflow: hidden;
		box-shadow: var(--shadow-float);
	}
	.op-term__bar {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		padding: 0 var(--space-3) 0 var(--space-2);
		border-bottom: 1.5px solid hsl(var(--t-line));
		background: hsl(var(--t-bar));
	}
	.op-term__tabs {
		display: flex;
	}
	.op-term__tab {
		position: relative;
		min-height: 3rem;
		padding: 0 var(--space-4);
		border: 0;
		background: none;
		color: hsl(var(--t-dim));
		font: inherit;
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		cursor: pointer;
	}
	.op-term__tab:hover {
		color: hsl(var(--t-text));
	}
	.op-term__tab[aria-selected='true'] {
		color: hsl(var(--t-text));
	}
	.op-term__tab[aria-selected='true']::after {
		content: '';
		position: absolute;
		left: var(--space-4);
		right: var(--space-4);
		bottom: -1.5px;
		height: 3px;
		border-radius: 3px;
		background: hsl(var(--sun-400));
	}
	.op-term__tab:focus-visible,
	.op-term__run:focus-visible,
	.op-term__copy:focus-visible,
	.op-term__body:focus-visible {
		outline: 3px solid hsl(var(--sun-400));
		outline-offset: -3px;
	}
	.op-term__run {
		display: inline-flex;
		flex: none;
		align-items: center;
		white-space: nowrap;
		gap: var(--space-2);
		min-height: 2.25rem;
		padding: 0 var(--space-4);
		border: 1.5px solid hsl(var(--t-line));
		border-radius: var(--radius-full);
		background: transparent;
		color: hsl(var(--t-text));
		font: inherit;
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		cursor: pointer;
	}
	.op-term__run:hover:not(:disabled) {
		border-color: hsl(var(--sun-400));
		color: hsl(var(--sun-400));
	}
	.op-term__run:disabled {
		opacity: 0.6;
		cursor: default;
	}

	.op-term__body {
		padding: var(--space-5) var(--space-5) var(--space-6);
		font-family: var(--font-mono);
		font-size: 0.8125rem;
		line-height: 1.7;
		overflow-x: auto;
	}
	.op-term__cmd {
		display: flex;
		align-items: flex-start;
		gap: var(--space-3);
	}
	.op-term__prompt {
		color: hsl(var(--sun-400));
	}
	.op-term__cmd code {
		min-width: 0;
		font-family: inherit;
		color: hsl(var(--t-text));
		white-space: pre-wrap;
		overflow-wrap: anywhere;
	}
	.op-term__copy {
		display: grid;
		place-items: center;
		width: 2rem;
		height: 2rem;
		flex: none;
		margin-left: auto;
		border: 0;
		border-radius: var(--radius-full);
		background: none;
		color: hsl(var(--t-dim));
		cursor: pointer;
	}
	.op-term__copy:hover {
		color: hsl(var(--t-text));
	}
	.op-term__out {
		min-height: 7.5em;
		margin: var(--space-4) 0 0;
		padding-top: var(--space-4);
		border-top: 1px dashed hsl(var(--t-line));
		font: inherit;
		white-space: pre;
	}
	.op-term__line--ok {
		color: hsl(var(--t-ok));
	}
	.op-term__line--no {
		color: hsl(var(--t-no));
	}
	.op-term__line--dim {
		color: hsl(var(--t-dim));
	}
	.op-term__line--plain {
		color: hsl(var(--t-text) / 0.85);
	}
</style>
