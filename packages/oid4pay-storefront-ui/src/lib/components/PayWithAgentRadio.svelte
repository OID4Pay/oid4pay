<!--
	`<PayWithAgentRadio>`: radio button in the storefront cart UI.

	Renders only when the `enabled` prop is true (for example when the
	merchant has switched agent payments on). Hidden otherwise.

	The component is controlled: the parent passes `selected` and
	`oncheck` so the cart owns the `paymentMethod` state. The icon is
	inlined as SVG; no asset dependency.
-->
<script lang="ts">
	import { resolveLabels, type StorefrontLabelsInput } from '$lib/labels.js';
	import { cn } from '$lib/utils/cn.js';

	interface Props {
		enabled: boolean;
		selected: boolean;
		oncheck: () => void;
		name?: string;
		class?: string;
		disabled?: boolean;
		/** Partial text overrides; see `StorefrontLabels`. */
		labels?: StorefrontLabelsInput;
		'data-testid'?: string;
	}

	let {
		enabled,
		selected,
		oncheck,
		name = 'payment_method',
		class: className = undefined,
		disabled = false,
		labels,
		'data-testid': testId = 'pay-with-agent-radio'
	}: Props = $props();

	let text = $derived(resolveLabels(labels));

	function handleChange(): void {
		if (disabled || !enabled) return;
		oncheck();
	}
</script>

{#if enabled}
	<label
		class={cn(
			'flex items-start gap-3 rounded-md border bg-card p-4 text-card-foreground shadow-sm transition-colors cursor-pointer',
			selected ? 'border-primary ring-2 ring-primary/30' : 'border-input hover:bg-accent/40',
			disabled && 'cursor-not-allowed opacity-50',
			className
		)}
		data-testid={testId}
		data-selected={selected ? 'true' : 'false'}
	>
		<input
			type="radio"
			{name}
			value="oid4ac"
			checked={selected}
			{disabled}
			onchange={handleChange}
			class="mt-1 h-4 w-4 accent-primary"
			data-testid="pay-with-agent-radio-input"
		/>
		<div class="flex flex-1 flex-col gap-1">
			<div class="flex items-center gap-2">
				<svg
					viewBox="0 0 32 32"
					class="h-6 w-6 text-primary"
					aria-hidden="true"
					fill="none"
					stroke="currentColor"
					stroke-width="2"
					stroke-linecap="round"
					stroke-linejoin="round"
				>
					<rect x="4" y="6" width="24" height="20" rx="3" />
					<path d="M10 14h12" />
					<path d="M10 19h7" />
					<circle cx="22" cy="20" r="2" />
				</svg>
				<span class="text-base font-semibold">{text.radioLabel}</span>
			</div>
			<p class="text-xs text-muted-foreground">{text.radioDescription}</p>
			{#if text.poweredBy !== ''}
				<p class="text-[10px] uppercase tracking-wide text-muted-foreground">
					{text.poweredBy}
				</p>
			{/if}
		</div>
	</label>
{/if}
