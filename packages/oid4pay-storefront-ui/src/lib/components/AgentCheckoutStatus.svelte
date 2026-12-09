<!--
	`<AgentCheckoutStatus>`: animated status indicator for the
	PayWithAgent checkout flow.

	Renders a coloured dot, a label, and a one-line subtext for each
	state transition. Animation uses Tailwind `animate-pulse` so the
	component does not import a motion library.

	The component is purely presentational; the parent passes the
	`status` prop from `useAgentCheckout`.
-->
<script lang="ts">
	import type { AgentCheckoutStatus } from '$lib/types.js';
	import { resolveLabels, type StorefrontLabelsInput } from '$lib/labels.js';
	import { cn } from '$lib/utils/cn.js';

	interface Props {
		status: AgentCheckoutStatus;
		mandateId?: string | null;
		transactionId?: string | null;
		errorDescription?: string | null;
		/** The store's `errorCode`; looked up in `labels.errors` first. */
		errorCode?: string | null;
		/** Partial text overrides; see `StorefrontLabels`. */
		labels?: StorefrontLabelsInput;
		class?: string;
		'data-testid'?: string;
	}

	let {
		status,
		mandateId = null,
		transactionId = null,
		errorDescription = null,
		errorCode = null,
		labels,
		class: className = undefined,
		'data-testid': testId = 'agent-checkout-status'
	}: Props = $props();

	type Variant = 'neutral' | 'info' | 'progress' | 'success' | 'error';

	const variants: Record<AgentCheckoutStatus, { variant: Variant; pulse: boolean }> = {
		idle: { variant: 'neutral', pulse: false },
		waiting: { variant: 'info', pulse: true },
		presented: { variant: 'progress', pulse: true },
		verifying: { variant: 'progress', pulse: true },
		succeeded: { variant: 'success', pulse: false },
		failed: { variant: 'error', pulse: false }
	};

	let text = $derived(resolveLabels(labels));

	const dotStyles: Record<Variant, string> = {
		neutral: 'bg-gray-400 dark:bg-gray-500',
		info: 'bg-blue-500',
		progress: 'bg-amber-500',
		success: 'bg-emerald-500',
		error: 'bg-red-500'
	};

	const labelStyles: Record<Variant, string> = {
		neutral: 'text-gray-700 dark:text-gray-300',
		info: 'text-blue-700 dark:text-blue-300',
		progress: 'text-amber-700 dark:text-amber-300',
		success: 'text-emerald-700 dark:text-emerald-300',
		error: 'text-red-700 dark:text-red-300'
	};

	let known = $derived<AgentCheckoutStatus>(status in variants ? status : 'idle');
	let current = $derived({ ...variants[known], ...text.status[known] });
	let resolvedSubtext = $derived(
		known === 'failed'
			? ((errorCode ? text.errors[errorCode] : undefined) ?? (errorDescription || current.subtext))
			: current.subtext
	);
</script>

<div
	class={cn('flex flex-col gap-1', className)}
	data-testid={testId}
	data-status={status}
	role="status"
	aria-live="polite"
>
	<div class="flex items-center gap-2">
		<span
			class={cn(
				'inline-block h-2.5 w-2.5 rounded-full',
				dotStyles[current.variant],
				current.pulse && 'animate-pulse'
			)}
			aria-hidden="true"
		></span>
		<span class={cn('text-sm font-medium', labelStyles[current.variant])}>
			{current.label}
		</span>
	</div>
	<p class="text-xs text-muted-foreground">{resolvedSubtext}</p>
	{#if mandateId}
		<p class="text-[10px] font-mono text-muted-foreground" data-testid="agent-checkout-mandate-id">
			{text.mandateLabel}: {mandateId}
		</p>
	{/if}
	{#if transactionId}
		<p class="text-[10px] font-mono text-muted-foreground" data-testid="agent-checkout-transaction-id">
			{text.transactionLabel}: {transactionId}
		</p>
	{/if}
</div>
