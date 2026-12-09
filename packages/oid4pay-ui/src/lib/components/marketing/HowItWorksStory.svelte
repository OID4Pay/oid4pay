<!--
	HowItWorksStory: four steps told against one pinned visual.

	Wide screens: the visual is pinned on the left and changes to the step that
	scrolls into the middle of the viewport (IntersectionObserver; native
	scroll, nothing hijacked). Narrow screens: each step carries its own visual,
	so there is no pinned element to fight the viewport. Without JavaScript the
	pinned visual shows the last step and every step is readable text.
-->
<script lang="ts">
	import { onMount } from 'svelte';
	import StoryVisual from './StoryVisual.svelte';

	export interface StoryStep {
		title: string;
		body: string;
	}

	interface Props {
		steps: StoryStep[];
		class?: string;
	}

	let { steps, class: className = '' }: Props = $props();

	let active = $state(0);
	let ready = $state(false);
	let root: HTMLElement | undefined = $state();

	onMount(() => {
		if (!root || typeof IntersectionObserver === 'undefined') return;
		ready = true;
		const nodes = Array.from(root.querySelectorAll<HTMLElement>('[data-step]'));
		const observer = new IntersectionObserver(
			(entries) => {
				for (const entry of entries) {
					if (entry.isIntersecting) active = Number((entry.target as HTMLElement).dataset.step);
				}
			},
			{ rootMargin: '-42% 0px -42% 0px', threshold: 0 }
		);
		nodes.forEach((n) => observer.observe(n));
		return () => observer.disconnect();
	});
</script>

<div class={`op-story ${ready ? 'op-story--ready' : ''} ${className}`} bind:this={root}>
	<div class="op-story__pin" aria-hidden="true">
		<div class="op-story__sticky">
			{#key ready ? active : 3}
				<div class="op-story__swap">
					<StoryVisual step={ready ? active : 3} />
				</div>
			{/key}
		</div>
	</div>
	<ol class="op-story__steps">
		{#each steps as step, i (step.title)}
			<li class="op-story__step" data-step={i} data-active={active === i}>
				<p class="op-story__serial">Step {i + 1} of {steps.length}</p>
				<h3 class="op-story__title">{step.title}</h3>
				<p class="op-story__body">{step.body}</p>
				<div class="op-story__inline" aria-hidden="true">
					<StoryVisual step={i} />
				</div>
			</li>
		{/each}
	</ol>
</div>

<style>
	.op-story {
		display: grid;
		grid-template-columns: minmax(0, 1.15fr) minmax(0, 1fr);
		gap: clamp(2rem, 5vw, 5rem);
		align-items: start;
	}
	.op-story__pin {
		position: relative;
		height: 100%;
	}
	.op-story__sticky {
		position: sticky;
		top: max(6rem, calc(50vh - 13rem));
		padding-block: var(--space-6);
	}
	.op-story__swap {
		animation: op-story-in 420ms var(--ease-out-expo) backwards;
	}
	@keyframes op-story-in {
		from {
			opacity: 0;
			translate: 0 10px;
		}
	}
	@media (prefers-reduced-motion: reduce) {
		.op-story__swap {
			animation: none;
		}
	}
	.op-story__serial {
		margin: 0;
		font-family: var(--font-mono);
		font-size: 0.75rem;
		letter-spacing: 0.1em;
		text-transform: uppercase;
		color: hsl(var(--mk-text-3));
	}
	.op-story__steps {
		list-style: none;
		margin: 0;
		padding: 0;
	}
	.op-story__step {
		display: flex;
		flex-direction: column;
		justify-content: center;
		min-height: 62vh;
		padding-block: var(--space-8);
	}
	/* Inactive steps step back by colour, not opacity: the quieter colours still
	   clear AA (4.5:1). Dimming needs the observer, so without it every step
	   stays fully readable. */
	.op-story__title,
	.op-story__body {
		transition: color var(--duration-slow) var(--ease-standard);
	}
	.op-story--ready .op-story__step:not([data-active='true']) .op-story__title {
		color: hsl(var(--mk-text-3));
	}
	.op-story--ready .op-story__step:not([data-active='true']) .op-story__body {
		color: hsl(var(--mk-text-3));
	}
	.op-story__title {
		margin: var(--space-3) 0 0;
		font-size: var(--text-h2);
		font-weight: var(--weight-semibold);
		letter-spacing: var(--tracking-heading);
		line-height: var(--leading-heading);
		text-wrap: balance;
	}
	.op-story__body {
		margin: var(--space-4) 0 0;
		max-width: 30rem;
		font-size: var(--text-lg);
		line-height: 1.55;
		color: hsl(var(--muted-foreground));
	}
	.op-story__step[data-active='true'] .op-story__body {
		color: hsl(var(--mk-text-2));
	}
	.op-story__inline {
		display: none;
	}

	@media (max-width: 960px) {
		.op-story {
			grid-template-columns: 1fr;
		}
		.op-story__pin {
			display: none;
		}
		.op-story__step {
			min-height: 0;
			padding-block: var(--space-10);
			border-top: 1px solid hsl(var(--mk-line));
		}
		.op-story--ready .op-story__step:not([data-active='true']) .op-story__title {
			color: inherit;
		}
		.op-story__step .op-story__body,
		.op-story--ready .op-story__step:not([data-active='true']) .op-story__body {
			color: hsl(var(--mk-text-2));
		}
		.op-story__inline {
			display: block;
			margin-top: var(--space-8);
		}
	}

</style>
