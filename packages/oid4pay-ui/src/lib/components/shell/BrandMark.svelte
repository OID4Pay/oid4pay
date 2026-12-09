<!--
	BrandMark: the OID4Pay logo (bounds: four brackets around one dot) plus the
	wordmark. The single lockup used by every header and footer on the marketing
	and docs layouts. The geometry comes from @oid4pay/tokens/brand/mark.js, the
	one source the favicon and the Open Graph images also draw from.
	Renders an <a> (labelled) when href is set, else the bare lockup. The brackets
	follow --brand-frame (default: the text colour) and the dot follows --brand-dot
	(default: the primary colour). The brand bar sets white and sun-yellow.
-->
<script lang="ts" module>
	export type BrandMarkSize = 'sm' | 'default';
</script>

<script lang="ts">
	import { cn } from '$lib/utils/cn.js';
	import { BRACKETS_PATH, DOT, GRID } from '@oid4pay/tokens/brand/mark.js';

	interface Props {
		href?: string;
		size?: BrandMarkSize;
		class?: string;
		[key: string]: unknown;
	}

	let { href = undefined, size = 'default', class: className = '', ...rest }: Props = $props();

	let height = $derived(size === 'sm' ? 20 : 24);
</script>

{#snippet mark()}
	<span class={cn('op-brand', `op-brand--${size}`)}>
		<svg
			class="op-brand__logo"
			viewBox={`0 0 ${GRID.w} ${GRID.h}`}
			width={height}
			{height}
			fill="none"
			aria-hidden="true"
			focusable="false"
		>
			<path
				d={BRACKETS_PATH}
				class="op-brand__frame"
				stroke-width="2"
				stroke-linecap="round"
				stroke-linejoin="round"
			/>
			<circle cx={DOT.cx} cy={DOT.cy} r={DOT.r} class="op-brand__dot" />
		</svg>
		<span class="op-brand__wordmark">OID4Pay</span>
	</span>
{/snippet}

{#if href}
	<a {href} class={cn('op-brand__link', className)} aria-label="OID4Pay home" {...rest}>
		{@render mark()}
	</a>
{:else}
	<span class={cn('op-brand__link', className)} {...rest}>{@render mark()}</span>
{/if}

<style>
	.op-brand__link {
		display: inline-flex;
		text-decoration: none;
		border-radius: var(--radius-sm);
	}
	.op-brand {
		display: inline-flex;
		align-items: center;
		gap: 0.625rem;
		color: hsl(var(--brand-frame, var(--foreground)));
	}
	.op-brand__logo {
		flex: none;
	}
	.op-brand__frame {
		stroke: hsl(var(--brand-frame, var(--foreground)));
	}
	.op-brand__dot {
		fill: hsl(var(--brand-dot, var(--primary)));
	}
	.op-brand__wordmark {
		font-family: var(--font-display);
		font-weight: var(--weight-display);
		font-size: 1.375rem;
		letter-spacing: -0.03em;
		line-height: 1;
		color: hsl(var(--brand-frame, var(--foreground)));
	}
	.op-brand--sm .op-brand__wordmark {
		font-size: var(--text-lg);
	}
</style>
