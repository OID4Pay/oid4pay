<!--
	Photo: a responsive photograph in one of the brand's shapes.

	  rounded  a card: 28px corners
	  arch     a doorway: a semicircular top, rounded bottom corners
	  circle   a round crop
	  rect     square corners (full-bleed bands)

	The photo set is one WebP per width under `${base}/${id}-${width}.webp`. Pass
	`widths` from your photo manifest so the srcset names real files. `width` and
	`height` are the original's size; the box takes its aspect from them unless
	`aspect` is set, so nothing shifts while the image loads. `eager` marks the one above-the-fold photo (high priority).
-->
<script lang="ts" module>
	export type PhotoShape = 'rounded' | 'arch' | 'circle' | 'rect';
</script>

<script lang="ts">
	interface Props {
		id: string;
		alt: string;
		widths: number[];
		width: number;
		height: number;
		/** Where the crop stays centred, as a CSS object-position. */
		focal?: string;
		shape?: PhotoShape;
		/** CSS aspect-ratio of the box, e.g. "4 / 5". Defaults to the original's. */
		aspect?: string;
		sizes?: string;
		eager?: boolean;
		base?: string;
		/** A white ring around the shape (for photos that overlap another one). */
		ring?: boolean;
		class?: string;
	}

	let {
		id,
		alt,
		widths,
		width,
		height,
		focal = '50% 50%',
		shape = 'rounded',
		aspect = undefined,
		sizes = '100vw',
		eager = false,
		base = '/photos',
		ring = false,
		class: className = ''
	}: Props = $props();

	let ordered = $derived([...widths].sort((a, b) => a - b));
	let srcset = $derived(ordered.map((w) => `${base}/${id}-${w}.webp ${w}w`).join(', '));
	let fallback = $derived(`${base}/${id}-${ordered.find((w) => w >= 800) ?? ordered[ordered.length - 1]}.webp`);
</script>

<div
	class="op-photo op-photo--{shape} {ring ? 'op-photo--ring' : ''} {className}"
	style:aspect-ratio={aspect ?? `${width} / ${height}`}
>
	<img
		src={fallback}
		{srcset}
		{sizes}
		{alt}
		{width}
		{height}
		loading={eager ? 'eager' : 'lazy'}
		fetchpriority={eager ? 'high' : 'auto'}
		decoding="async"
		style:object-position={focal}
	/>
</div>

<style>
	.op-photo {
		position: relative;
		overflow: hidden;
		background: hsl(var(--cream-200));
	}
	.op-photo img {
		display: block;
		width: 100%;
		height: 100%;
		object-fit: cover;
	}
	.op-photo--rounded {
		border-radius: var(--radius-card);
	}
	.op-photo--arch {
		border-radius: 999px 999px var(--radius-card) var(--radius-card);
	}
	.op-photo--circle {
		aspect-ratio: 1;
		border-radius: 50%;
	}
	.op-photo--rect {
		border-radius: 0;
	}
	.op-photo--ring {
		box-shadow: 0 0 0 6px hsl(var(--band-brand, var(--cream-100)));
	}
</style>
