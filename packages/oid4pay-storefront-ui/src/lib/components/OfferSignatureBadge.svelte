<!--
	`<OfferSignatureBadge>`: small badge that renders the merchant
	offer's signed-offer (RFC 9421) verification result.

	Two modes:

	- Pre-verified: the parent passes a `result: OfferSignatureResult`
	  directly. Common in production: `+page.server.ts` calls the
	  merchant SDK, the verification happens server-side, and the
	  result is passed down to the page as `data.signatureResult`.

	- Self-verifying: the parent passes `verify: () => Promise<...>`
	  and the component runs it `onMount`. Useful for static-page
	  storefronts or when the page is hydrated without server data.

	Either way, the badge is the user-visible affordance: the green
	tick says "the price you are about to pay is bound by a signed
	offer the merchant published; nobody MITMed it on the way to your
	agent". A red warning explains why verification failed.
-->
<script lang="ts">
	import type { OfferSignatureResult } from '$lib/types.js';
	import { resolveLabels, type StorefrontLabelsInput } from '$lib/labels.js';
	import { cn } from '$lib/utils/cn.js';

	interface Props {
		result?: OfferSignatureResult;
		verify?: () => Promise<OfferSignatureResult>;
		/** Partial text overrides; see `StorefrontLabels`. */
		labels?: StorefrontLabelsInput;
		class?: string;
		'data-testid'?: string;
	}

	let {
		result,
		verify,
		labels,
		class: className = undefined,
		'data-testid': testId = 'offer-signature-badge'
	}: Props = $props();

	let text = $derived(resolveLabels(labels));
	let resolved = $state<OfferSignatureResult | null>(null);
	let pending = $state<boolean>(false);

	// Re-fires whenever the parent passes a fresh `result` or `verify`
	// reference. Prop reads happen synchronously before any `await`,
	// per Svelte 5 reactivity rules (async reads inside $effect are
	// not tracked).
	$effect(() => {
		const directResult = result;
		const fn = verify;
		if (directResult !== undefined) {
			resolved = directResult;
			pending = false;
			return;
		}
		if (fn === undefined) {
			resolved = null;
			pending = false;
			return;
		}
		let cancelled = false;
		pending = true;
		fn()
			.then((res) => {
				if (cancelled) return;
				resolved = res;
				pending = false;
			})
			.catch((err: unknown) => {
				if (cancelled) return;
				resolved = {
					valid: false,
					error: (err as Error).message ?? String(err)
				};
				pending = false;
			});
		return () => {
			cancelled = true;
		};
	});

	let stateName = $derived(
		pending
			? 'pending'
			: resolved === null
				? 'unknown'
				: resolved.valid
					? 'valid'
					: 'invalid'
	);
</script>

<span
	class={cn(
		'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium',
		stateName === 'pending' && 'border-gray-300 bg-gray-50 text-gray-700 dark:bg-gray-800 dark:text-gray-300',
		stateName === 'valid' && 'border-emerald-300 bg-emerald-50 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300',
		stateName === 'invalid' && 'border-red-300 bg-red-50 text-red-700 dark:bg-red-950 dark:text-red-300',
		stateName === 'unknown' && 'border-gray-300 bg-gray-50 text-gray-700 dark:bg-gray-800 dark:text-gray-300',
		className
	)}
	data-testid={testId}
	data-state={stateName}
	title={stateName === 'invalid' ? (resolved?.error ?? text.badgeInvalidDetail) : undefined}
>
	{#if stateName === 'pending'}
		<svg viewBox="0 0 16 16" class="h-3 w-3 animate-spin" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.5">
			<title>{text.badgePending}</title>
			<circle cx="8" cy="8" r="6" stroke-opacity="0.25" />
			<path d="M14 8a6 6 0 0 0-6-6" />
		</svg>
		<span>{text.badgePending}</span>
	{:else if stateName === 'valid'}
		<!-- The OID4Pay mark (bounds: four brackets around one dot): the one place
		     the brand appears in a merchant's checkout. It follows the badge's own
		     colour, so the merchant palette is untouched. -->
		<svg viewBox="0 0 24 24" class="h-3 w-3" aria-hidden="true" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" data-testid="oid4pay-mark">
			<title>{text.badgeValid}</title>
			<path d="M2 8.5V4.25A2.25 2.25 0 0 1 4.25 2H8.5M15.5 2H19.75A2.25 2.25 0 0 1 22 4.25V8.5M22 15.5V19.75A2.25 2.25 0 0 1 19.75 22H15.5M8.5 22H4.25A2.25 2.25 0 0 1 2 19.75V15.5" stroke-width="2.75" />
			<circle cx="12" cy="12" r="3.75" fill="currentColor" stroke="none" />
		</svg>
		<span>{text.badgeValid}</span>
	{:else if stateName === 'invalid'}
		<svg viewBox="0 0 16 16" class="h-3 w-3" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
			<title>{text.badgeInvalid}</title>
			<path d="M8 1.5l7 12.5H1z" />
			<path d="M8 6v4" />
			<path d="M8 12.5h.01" />
		</svg>
		<span>{text.badgeInvalid}</span>
	{:else}
		<span>{text.badgeUnknown}</span>
	{/if}
</span>
