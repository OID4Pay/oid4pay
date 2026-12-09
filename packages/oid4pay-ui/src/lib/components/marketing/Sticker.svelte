<!--
	Sticker: a rotated pill that stamps a state onto an image or a card
	("Accepted", "Checked here"). It pops in once on a spring (transform only,
	skipped under reduced motion). The word carries the meaning; the colour only
	repeats it. Use at most two per viewport.

	  sun    the highlighter yellow, ink text
	  in     pass: green, white text (light grounds) or ink on green (on a band)
	  out    refused: red
	  ink    the deep navy, white text
	  white  white pill, ink text
-->
<script lang="ts" module>
	export type StickerTone = 'sun' | 'in' | 'out' | 'ink' | 'white';
</script>

<script lang="ts">
	import Icon, { type IconName } from './Icon.svelte';
	import type { Snippet } from 'svelte';

	interface Props {
		tone?: StickerTone;
		/** Tilt in degrees. */
		rotate?: number;
		icon?: IconName;
		/** Delay of the pop, in milliseconds. */
		delay?: number;
		class?: string;
		children?: Snippet;
	}

	let { tone = 'sun', rotate = 3, icon = undefined, delay = 0, class: className = '', children }: Props = $props();
</script>

<span
	class="op-sticker op-sticker--{tone} {className}"
	style:--rot="{rotate}deg"
	style:--delay="{delay}ms"
>
	{#if icon}<Icon name={icon} size={18} />{/if}
	{@render children?.()}
</span>

<style>
	.op-sticker {
		display: inline-flex;
		align-items: center;
		gap: 0.5rem;
		padding: 0.7rem 1.05rem;
		border-radius: var(--radius-full);
		font-family: var(--font-display);
		font-size: 1rem;
		font-weight: var(--weight-display);
		letter-spacing: -0.01em;
		line-height: 1;
		white-space: nowrap;
		transform: rotate(var(--rot));
		box-shadow: 0 18px 36px -16px hsl(var(--cobalt-950) / 0.55);
		animation: op-sticker-pop var(--duration-pop) var(--ease-pop) var(--delay) backwards;
	}
	.op-sticker--sun {
		background: hsl(var(--sun-400));
		color: hsl(var(--ink-1));
	}
	.op-sticker--in {
		background: hsl(var(--green-700));
		color: hsl(0 0% 100%);
	}
	.op-sticker--out {
		background: hsl(var(--red-600));
		color: hsl(0 0% 100%);
	}
	.op-sticker--ink {
		background: hsl(var(--cobalt-950));
		color: hsl(0 0% 100%);
	}
	.op-sticker--white {
		background: hsl(0 0% 100%);
		color: hsl(var(--ink-1));
	}
	@keyframes op-sticker-pop {
		from {
			opacity: 0;
			transform: translateY(18px) rotate(0deg) scale(0.9);
		}
	}
	@media (prefers-reduced-motion: reduce) {
		.op-sticker {
			animation: none;
		}
	}
</style>
