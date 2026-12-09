<!--
	Bounds: the brand's one motif. Four corner brackets frame the thing a
	human signed for, the way a vision model frames what it has found. The
	state says whether what sits inside is in bounds:

	  idle     ink    nothing decided yet
	  pending  amber  waiting for the human
	  in       teal   checked and accepted
	  out      red    refused

	The optional tag names the state in words, so colour never carries the
	meaning alone. Changing `lockKey` replays the lock: the corners start a few
	pixels out and spring onto the content (transform only, skipped under
	reduced motion).
-->
<script lang="ts" module>
	export type BoundsState = 'idle' | 'pending' | 'in' | 'out';
	export type BoundsArm = 'sm' | 'md' | 'lg';
	export type BoundsOffset = 'none' | 'sm' | 'md' | 'lg';
</script>

<script lang="ts">
	import type { Snippet } from 'svelte';

	interface Props {
		state?: BoundsState;
		/** Words for the state, shown in a tag on the top-left corner. */
		label?: string;
		/** A quiet mono note on the top-right corner (a serial, a time). */
		meta?: string;
		arm?: BoundsArm;
		/** How far the brackets sit outside the content box. */
		offset?: BoundsOffset;
		/** Change to replay the lock animation. */
		lockKey?: unknown;
		/** Tag placement: above the frame (default) or inside the top edge. */
		tagPlacement?: 'outside' | 'inside';
		class?: string;
		children?: Snippet;
	}

	let {
		state = 'idle',
		label = undefined,
		meta = undefined,
		arm = 'md',
		offset = 'sm',
		lockKey = undefined,
		tagPlacement = 'outside',
		class: className = '',
		children
	}: Props = $props();
</script>

<div
	class="op-bounds op-bounds--{state} op-bounds--arm-{arm} op-bounds--off-{offset} op-bounds--tag-{tagPlacement} {className}"
	data-state={state}
>
	{@render children?.()}
	{#key lockKey}
		<span class="op-bounds__frame" class:op-bounds__frame--shake={state === 'out' && lockKey !== undefined} aria-hidden="true">
			<i class="op-bounds__c op-bounds__c--tl"></i>
			<i class="op-bounds__c op-bounds__c--tr"></i>
			<i class="op-bounds__c op-bounds__c--bl"></i>
			<i class="op-bounds__c op-bounds__c--br"></i>
		</span>
	{/key}
	{#if label}
		<span class="op-bounds__tag">{label}</span>
	{/if}
	{#if meta}
		<span class="op-bounds__meta">{meta}</span>
	{/if}
</div>

<style>
	.op-bounds {
		--bounds-color: hsl(var(--mk-idle));
		/* The tag fill: the state colour, except where that colour is a dark text
		   shade (pending on a light ground), which then uses its yellow fill. */
		--bounds-fill: var(--bounds-color);
		--bounds-fg: var(--mk-surface-2);
		--bounds-arm: 1.125rem;
		--bounds-weight: 2px;
		--bounds-off: 0.5rem;
		position: relative;
	}
	.op-bounds--pending {
		--bounds-color: hsl(var(--mk-pending));
		--bounds-fill: hsl(var(--mk-pending-fill, var(--mk-pending)));
		--bounds-fg: var(--mk-pending-fg, var(--ink-1));
	}
	.op-bounds--in {
		--bounds-color: hsl(var(--mk-in));
		--bounds-fg: var(--mk-in-fg);
	}
	.op-bounds--out {
		--bounds-color: hsl(var(--mk-out));
		--bounds-fg: var(--mk-out-fg);
	}

	.op-bounds--arm-sm {
		--bounds-arm: 0.625rem;
	}
	.op-bounds--arm-lg {
		--bounds-arm: 1.75rem;
		--bounds-weight: 3px;
	}

	.op-bounds--off-none {
		--bounds-off: 0px;
	}
	.op-bounds--off-sm {
		--bounds-off: 0.375rem;
	}
	.op-bounds--off-md {
		--bounds-off: 0.75rem;
	}
	.op-bounds--off-lg {
		--bounds-off: 1.25rem;
	}

	.op-bounds__frame {
		position: absolute;
		inset: calc(var(--bounds-off) * -1);
		pointer-events: none;
	}

	.op-bounds__c {
		--dx: 0;
		--dy: 0;
		position: absolute;
		width: var(--bounds-arm);
		height: var(--bounds-arm);
		border: 0 solid var(--bounds-color);
		transition: border-color var(--duration) var(--ease-standard);
		animation: op-bounds-lock var(--duration-pop) var(--ease-pop) backwards;
	}
	.op-bounds__c--tl {
		--dx: -1;
		--dy: -1;
		top: 0;
		left: 0;
		border-top-width: var(--bounds-weight);
		border-left-width: var(--bounds-weight);
		border-top-left-radius: 6px;
	}
	.op-bounds__c--tr {
		--dx: 1;
		--dy: -1;
		top: 0;
		right: 0;
		border-top-width: var(--bounds-weight);
		border-right-width: var(--bounds-weight);
		border-top-right-radius: 6px;
	}
	.op-bounds__c--bl {
		--dx: -1;
		--dy: 1;
		bottom: 0;
		left: 0;
		border-bottom-width: var(--bounds-weight);
		border-left-width: var(--bounds-weight);
		border-bottom-left-radius: 6px;
	}
	.op-bounds__c--br {
		--dx: 1;
		--dy: 1;
		bottom: 0;
		right: 0;
		border-bottom-width: var(--bounds-weight);
		border-right-width: var(--bounds-weight);
		border-bottom-right-radius: 6px;
	}

	@keyframes op-bounds-lock {
		from {
			translate: calc(var(--dx) * 0.75rem) calc(var(--dy) * 0.75rem);
			opacity: 0;
		}
	}

	/* A refusal: the frame jolts once, sideways, like a rejected key. */
	.op-bounds__frame--shake {
		animation: op-bounds-shake 360ms var(--ease-out-quart, ease-out) 1;
	}
	@keyframes op-bounds-shake {
		20% {
			translate: -4px 0;
		}
		45% {
			translate: 3px 0;
		}
		70% {
			translate: -2px 0;
		}
	}

	.op-bounds__tag,
	.op-bounds__meta {
		position: absolute;
		z-index: 1;
		font-family: var(--font-mono);
		font-size: 0.6875rem;
		line-height: 1;
		letter-spacing: 0.08em;
		text-transform: uppercase;
		white-space: nowrap;
	}
	.op-bounds__tag {
		left: calc(var(--bounds-off) * -1);
		bottom: calc(100% + var(--bounds-off) + 0.375rem);
		padding: 0.375rem 0.55rem;
		border-radius: var(--radius-full);
		background: var(--bounds-fill);
		color: hsl(var(--bounds-fg));
		font-weight: var(--weight-bold);
		transition: background-color var(--duration) var(--ease-standard);
	}
	.op-bounds--idle .op-bounds__tag {
		background: transparent;
		color: hsl(var(--mk-text-2));
		box-shadow: inset 0 0 0 1px hsl(var(--mk-line-strong));
	}
	.op-bounds--tag-inside .op-bounds__tag {
		bottom: auto;
		top: 0.75rem;
		left: 0.75rem;
	}
	.op-bounds__meta {
		right: calc(var(--bounds-off) * -1);
		bottom: calc(100% + var(--bounds-off) + 0.375rem);
		padding-block: 0.375rem;
		color: hsl(var(--mk-text-3));
	}
	.op-bounds--tag-inside .op-bounds__meta {
		bottom: auto;
		top: 0.75rem;
		right: 0.75rem;
	}

	@media (prefers-reduced-motion: reduce) {
		.op-bounds__c,
		.op-bounds__frame--shake {
			animation: none;
		}
	}
</style>
