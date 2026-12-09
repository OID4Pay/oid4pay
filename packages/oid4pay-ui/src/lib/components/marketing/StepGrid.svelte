<!--
	StepGrid: the four steps as a bento of four different cells: two photographs
	(the human, the merchant) and two colour cards (the mandate, the presentation).
	Each cell has a big display numeral, a title and one sentence; colour cells
	carry a small product visual passed in through the `visual` snippet, which
	receives the cell's index.

	Photo cells put their text on a navy scrim at the foot of the photo (white text,
	checked for 4.5:1 where it sits). The decorative `badge` snippet (a Sticker)
	sits at the top right. Under 48rem the cells stack.
-->
<script lang="ts" module>
	export interface StepCell {
		title: string;
		body: string;
		tone: 'photo' | 'sun' | 'brand' | 'white';
		photo?: {
			id: string;
			alt: string;
			widths: number[];
			width: number;
			height: number;
			focal?: string;
		};
	}
</script>

<script lang="ts">
	import Photo from './Photo.svelte';
	import type { Snippet } from 'svelte';

	interface Props {
		cells: StepCell[];
		/** A small product visual for a colour cell; receives the cell's index. */
		visual?: Snippet<[number]>;
		/** A decorative badge for a photo cell (a Sticker); receives the cell's index. */
		badge?: Snippet<[number]>;
		class?: string;
	}

	let { cells, visual, badge, class: className = '' }: Props = $props();
</script>

<ol class="op-steps {className}">
	{#each cells as cell, i (cell.title)}
		<li
			class="op-steps__cell op-steps__cell--{cell.tone} op-steps__cell--{i + 1} {cell.tone === 'brand' || cell.tone === 'photo' ? 'op-on-brand' : ''}"
		>
			{#if cell.tone === 'photo' && cell.photo}
				<Photo
					{...cell.photo}
					shape="rect"
					aspect="auto"
					sizes="(min-width: 64rem) 44rem, 100vw"
					class="op-steps__photo"
				/>
				<span class="op-steps__scrim" aria-hidden="true"></span>
				{#if badge}<span class="op-steps__badge">{@render badge(i)}</span>{/if}
			{:else if visual}
				<div class="op-steps__visual" aria-hidden="true">{@render visual(i)}</div>
			{/if}
			<div class="op-steps__text">
				<span class="op-steps__n" aria-hidden="true">{i + 1}</span>
				<h3 class="op-steps__title">{cell.title}</h3>
				<p class="op-steps__body">{cell.body}</p>
			</div>
		</li>
	{/each}
</ol>

<style>
	.op-steps {
		display: grid;
		gap: clamp(1rem, 2vw, 1.5rem);
		margin: 0;
		padding: 0;
		list-style: none;
	}
	@media (min-width: 64rem) {
		.op-steps {
			grid-template-columns: repeat(12, minmax(0, 1fr));
		}
		.op-steps__cell--1 {
			grid-column: span 7;
		}
		.op-steps__cell--2 {
			grid-column: span 5;
		}
		.op-steps__cell--3 {
			grid-column: span 5;
		}
		.op-steps__cell--4 {
			grid-column: span 7;
		}
	}

	.op-steps__cell {
		position: relative;
		isolation: isolate;
		display: grid;
		align-content: space-between;
		gap: 1.5rem;
		min-height: 26rem;
		padding: clamp(1.5rem, 3vw, 2rem);
		border-radius: var(--radius-card);
		overflow: hidden;
		color: hsl(var(--mk-text-1));
		box-shadow: var(--shadow-card);
	}
	.op-steps__cell--white {
		background: hsl(var(--mk-surface));
	}
	.op-steps__cell--sun {
		background: hsl(var(--sun-400));
		color: hsl(var(--ink-1));
		--mk-text-2: var(--ink-1);
	}
	.op-steps__cell--brand {
		background: hsl(var(--band-brand));
	}
	/* A solid navy sits behind the photo: if the photograph has not loaded (or
	   fails), the white text still has full contrast. */
	.op-steps__cell--photo {
		background: hsl(var(--cobalt-950));
		color: hsl(0 0% 100%);
		align-content: end;
	}

	.op-steps__cell :global(.op-steps__photo) {
		position: absolute;
		inset: 0;
		z-index: -2;
		height: 100%;
		border-radius: 0;
	}
	.op-steps__scrim {
		position: absolute;
		inset: 0;
		z-index: -1;
		background: linear-gradient(to top, hsl(var(--cobalt-950) / 0.92) 0%, hsl(var(--cobalt-950) / 0.72) 34%, transparent 66%);
	}
	.op-steps__badge {
		position: absolute;
		top: 1.25rem;
		right: 1.25rem;
	}

	.op-steps__visual {
		display: grid;
		place-items: center;
		align-self: center;
	}

	.op-steps__n {
		display: block;
		font-family: var(--font-display);
		font-size: clamp(3.5rem, 2.5rem + 3vw, 5rem);
		font-weight: var(--weight-display);
		line-height: 0.9;
		letter-spacing: -0.04em;
		color: hsl(var(--primary));
	}
	.op-steps__cell--sun .op-steps__n {
		color: hsl(var(--ink-1));
	}
	.op-steps__cell--brand .op-steps__n {
		color: hsl(var(--sun-400));
	}
	.op-steps__cell--photo .op-steps__n {
		color: hsl(var(--sun-400));
	}
	.op-steps__title {
		margin: 0.75rem 0 0;
		font-family: var(--font-display);
		font-size: clamp(1.5rem, 1.2rem + 1vw, 2rem);
		font-weight: var(--weight-bold);
		line-height: 1.08;
		letter-spacing: -0.02em;
	}
	.op-steps__body {
		margin: 0.6rem 0 0;
		max-width: 30rem;
		font-size: 1.0625rem;
		line-height: 1.5;
		color: hsl(var(--mk-text-2));
		text-wrap: pretty;
	}
	.op-steps__cell--photo .op-steps__body {
		color: hsl(0 0% 100% / 0.92);
	}

	@media (max-width: 47.99rem) {
		.op-steps__cell {
			min-height: 22rem;
		}
	}
</style>
