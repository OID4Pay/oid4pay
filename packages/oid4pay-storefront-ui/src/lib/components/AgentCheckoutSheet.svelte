<!--
	`<AgentCheckoutSheet>`: bottom-sheet / modal that opens when the
	user picks PayWithAgent in the cart.

	Responsibilities:

	1. Render the QR code carrying the `oid4ac://pay?...` URI so an
	   AI-agent client can scan it. The QR
	   payload is the canonical URI; see `buildOid4acPayUri`.

	2. Display the current `AgentCheckoutStatus` (waiting / presented
	   / verifying / succeeded / failed) by composing
	   `<AgentCheckoutStatus>`.

	3. Offer a "Open wallet" fallback button that deep-links into the
	   `oid4ac://pay?...` URI directly, for users on the same device
	   as their wallet client.

	4. Surface a clear "Close" affordance and emit an `onclose`
	   callback so the parent can put the cart back to its default
	   payment method.

	The component is purely controlled: the parent passes the
	`useAgentCheckout` store, the polling logic lives there.
-->
<script lang="ts">
	import type { Snippet } from 'svelte';
	import type { AgentCheckoutStore } from '$lib/types.js';
	import AgentCheckoutStatus from './AgentCheckoutStatus.svelte';
	import { resolveLabels, type StorefrontLabelsInput } from '$lib/labels.js';
	import { qrToDataUrl } from '$lib/utils/qr.js';
	import { cn } from '$lib/utils/cn.js';

	interface Props {
		open: boolean;
		store: AgentCheckoutStore;
		onclose: () => void;
		title?: string;
		instructions?: string;
		fallbackButtonLabel?: string;
		/**
		 * Partial text overrides for the sheet, the status block and the
		 * error messages; see `StorefrontLabels`. The `title`, `instructions`
		 * and `fallbackButtonLabel` props above win over the same keys here.
		 */
		labels?: StorefrontLabelsInput;
		children?: Snippet;
		class?: string;
		'data-testid'?: string;
	}

	let {
		open,
		store,
		onclose,
		title = undefined,
		instructions = undefined,
		fallbackButtonLabel = undefined,
		labels,
		children,
		class: className = undefined,
		'data-testid': testId = 'agent-checkout-sheet'
	}: Props = $props();

	// Unique per instance, stable across server render and hydration.
	const uid = $props.id();
	const titleId = `${uid}-title`;

	let text = $derived(resolveLabels(labels));

	let qrDataUrl = $state<string | null>(null);
	let qrError = $state<string | null>(null);
	let panel = $state<HTMLElement | null>(null);

	$effect(() => {
		if (!open) {
			qrDataUrl = null;
			qrError = null;
			return;
		}
		// Capture the URI synchronously; render asynchronously and
		// write back to $state without re-triggering this effect.
		const uri = store.oid4acUri;
		let cancelled = false;
		qrDataUrl = null;
		qrError = null;
		qrToDataUrl(uri, { errorCorrectionLevel: 'M', margin: 2, scale: 6 })
			.then((dataUrl) => {
				if (cancelled) return;
				qrDataUrl = dataUrl;
			})
			.catch((err: unknown) => {
				if (cancelled) return;
				qrError = `${text.qrErrorPrefix}: ${(err as Error).message}`;
			});
		return () => {
			cancelled = true;
		};
	});

	// Focus management for the modal dialog. On open: remember whatever had
	// focus (usually the radio that triggered the sheet), move focus to the
	// first focusable element in the panel, or to the panel itself when it
	// holds none.
	// While open: trap Tab within the panel; Shift+Tab wraps backward. On
	// close (cleanup): restore focus to the previously-focused element.
	$effect(() => {
		if (!open) return;
		const node = panel;
		if (!node) return;

		const previouslyFocused =
			typeof document !== 'undefined'
				? (document.activeElement as HTMLElement | null)
				: null;

		const focusables = () =>
			Array.from(
				node.querySelectorAll<HTMLElement>(
					'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
				)
			);

		(focusables()[0] ?? node).focus();

		function onKeydown(event: KeyboardEvent): void {
			if (!node || event.key !== 'Tab') return;
			const items = focusables();
			if (items.length === 0) {
				// Nothing to tab to: keep focus on the panel.
				event.preventDefault();
				node.focus();
				return;
			}
			const firstEl = items[0];
			const lastEl = items[items.length - 1];
			const active = document.activeElement as HTMLElement | null;
			if (event.shiftKey) {
				if (active === firstEl || !node.contains(active)) {
					event.preventDefault();
					lastEl.focus();
				}
			} else {
				if (active === lastEl || !node.contains(active)) {
					event.preventDefault();
					firstEl.focus();
				}
			}
		}

		document.addEventListener('keydown', onKeydown, true);

		return () => {
			document.removeEventListener('keydown', onKeydown, true);
			previouslyFocused?.focus();
		};
	});

	function handleBackdropClick(event: MouseEvent): void {
		if (event.currentTarget === event.target) {
			onclose();
		}
	}

	function handleKeydown(event: KeyboardEvent): void {
		if (event.key === 'Escape') {
			onclose();
		}
	}

	let oidUri = $derived(store.oid4acUri);
</script>

{#if open}
	<div
		class={cn(
			'fixed inset-0 z-50 flex items-end justify-center bg-black/50 backdrop-blur-sm sm:items-center',
			className
		)}
		role="dialog"
		aria-modal="true"
		aria-labelledby={titleId}
		data-testid={testId}
		onclick={handleBackdropClick}
		onkeydown={handleKeydown}
		tabindex="-1"
	>
		<section
			bind:this={panel}
			tabindex="-1"
			class="w-full max-w-md rounded-t-2xl bg-card p-6 text-card-foreground shadow-2xl focus:outline-none sm:rounded-2xl"
			data-testid="agent-checkout-sheet-panel"
		>
			<header class="mb-4 flex items-start justify-between gap-4">
				<div>
					<h2 id={titleId} class="text-lg font-semibold">
						{title ?? text.title}
					</h2>
					<p class="mt-1 text-xs text-muted-foreground">{instructions ?? text.instructions}</p>
				</div>
				<button
					type="button"
					class="rounded-md p-1 text-muted-foreground hover:bg-accent hover:text-accent-foreground"
					aria-label={text.closeLabel}
					data-testid="agent-checkout-sheet-close"
					onclick={onclose}
				>
					<svg
						viewBox="0 0 24 24"
						class="h-5 w-5"
						aria-hidden="true"
						fill="none"
						stroke="currentColor"
						stroke-width="2"
						stroke-linecap="round"
						stroke-linejoin="round"
					>
						<title>{text.closeLabel}</title>
						<path d="M18 6 6 18" />
						<path d="m6 6 12 12" />
					</svg>
				</button>
			</header>

			<div
				class="flex flex-col items-center gap-4 rounded-lg border bg-background p-4"
				data-testid="agent-checkout-sheet-qr-wrapper"
			>
				{#if qrError}
					<p class="text-sm text-red-600" data-testid="agent-checkout-sheet-qr-error">
						{qrError}
					</p>
				{:else if qrDataUrl}
					<img
						src={qrDataUrl}
						alt={text.qrAlt}
						class="h-56 w-56 rounded bg-white p-2"
						data-testid="agent-checkout-sheet-qr-image"
						data-oid4ac-uri={oidUri}
					/>
				{:else}
					<div
						class="h-56 w-56 animate-pulse rounded bg-gray-100 dark:bg-gray-800"
						data-testid="agent-checkout-sheet-qr-skeleton"
					></div>
				{/if}
				<p class="break-all text-center text-[10px] font-mono text-muted-foreground" data-testid="agent-checkout-sheet-qr-uri">
					{oidUri}
				</p>
			</div>

			<div class="mt-4">
				<AgentCheckoutStatus
					status={store.status}
					mandateId={store.mandateId}
					transactionId={store.transactionId}
					errorDescription={store.errorDescription}
					errorCode={store.errorCode}
					{labels}
				/>
			</div>

			<div class="mt-6 flex flex-col gap-2">
				<a
					href={oidUri}
					class="inline-flex w-full items-center justify-center rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90"
					data-testid="agent-checkout-sheet-fallback-link"
				>
					{fallbackButtonLabel ?? text.fallbackButtonLabel}
				</a>
				<button
					type="button"
					class="inline-flex w-full items-center justify-center rounded-md border border-input bg-background px-4 py-2 text-sm font-medium hover:bg-accent hover:text-accent-foreground"
					onclick={onclose}
				>
					{text.cancelLabel}
				</button>
			</div>

			{#if children}
				<div class="mt-4 border-t pt-4">
					{@render children()}
				</div>
			{/if}
		</section>
	</div>
{/if}
