<!--
	Fingerprint: the visual form of a signature. Bars drawn from a hash of the
	signed content (see fingerprint.ts). When `signed` turns true the bars grow
	in from the baseline, left to right, like a signature being written; under
	reduced motion they are simply there. Decorative: the words next to it say
	who signed.
-->
<script lang="ts">
	import { fingerprint } from './fingerprint.js';

	interface Props {
		seed: string;
		count?: number;
		/** Draw the bars (false shows an empty baseline). */
		signed?: boolean;
		height?: number;
		class?: string;
	}

	let { seed, count = 28, signed = true, height = 18, class: className = '' }: Props = $props();

	let bars = $derived(fingerprint(seed, count));
	const STEP = 4;
	let width = $derived(count * STEP - 2);
</script>

<svg
	class="op-fp {className}"
	class:op-fp--signed={signed}
	viewBox="0 0 {width} {height}"
	width={width}
	height={height}
	aria-hidden="true"
	focusable="false"
>
	<line class="op-fp__base" x1="0" y1={height - 0.5} x2={width} y2={height - 0.5} />
	{#each bars as bar, i (i)}
		<rect
			class="op-fp__bar"
			x={i * STEP}
			y={height - bar * height}
			width="2"
			height={bar * height}
			rx="1"
			style:--i={i}
		/>
	{/each}
</svg>

<style>
	.op-fp {
		display: block;
		flex: none;
		overflow: visible;
	}
	.op-fp__base {
		stroke: hsl(var(--mk-line-strong));
		stroke-width: 1;
	}
	.op-fp__bar {
		fill: hsl(var(--mk-accent));
		transform-box: fill-box;
		transform-origin: 50% 100%;
		transform: scaleY(0);
		opacity: 0;
		transition:
			transform 360ms var(--ease-out-expo),
			opacity 120ms linear;
		transition-delay: calc(var(--i) * 14ms);
	}
	.op-fp--signed .op-fp__bar {
		transform: scaleY(1);
		opacity: 1;
	}

	@media (prefers-reduced-motion: reduce) {
		.op-fp__bar {
			transition: none;
		}
	}
</style>
