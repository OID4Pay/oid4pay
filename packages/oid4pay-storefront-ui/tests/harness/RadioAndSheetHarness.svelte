<!--
	Test harness: composes <PayWithAgentRadio> + <AgentCheckoutSheet>
	with `useAgentCheckout` to verify the radio-to-sheet handoff.

	Mirrors the production wiring a storefront would write in its own
	+page.svelte; isolates it here so the test file does not duplicate
	boilerplate.
-->
<script lang="ts">
	import PayWithAgentRadio from '../../src/lib/components/PayWithAgentRadio.svelte';
	import AgentCheckoutSheet from '../../src/lib/components/AgentCheckoutSheet.svelte';
	import { useAgentCheckout } from '../../src/lib/hooks/use_agent_checkout.svelte.js';

	interface Props {
		enabled: boolean;
		merchantOfferUrl: string;
		merchantId: string;
		amountMinor: number;
		currency: string;
		mandateStatusUrl: string;
	}

	const props: Props = $props();

	let selected = $state(false);
	let sheetOpen = $state(false);

	// Snapshot the initial prop values into a plain object so the
	// Svelte runtime does not flag the reads as captured-once. Test
	// harness props are construction-only by design.
	const snapshot = $derived({
		enabled: props.enabled,
		merchantOfferUrl: props.merchantOfferUrl,
		merchantId: props.merchantId,
		amountMinor: props.amountMinor,
		currency: props.currency,
		mandateStatusUrl: props.mandateStatusUrl
	});

	// Always-`pending` fetch so the polling timer doesn't drive the
	// state machine to terminal during the test.
	const fetchImpl: typeof fetch = async () =>
		new Response(JSON.stringify({ status: 'pending' }), {
			status: 200,
			headers: { 'content-type': 'application/json' }
		});

	let store: ReturnType<typeof useAgentCheckout> | null = $state(null);
	$effect(() => {
		const s = useAgentCheckout({
			merchantOfferUrl: snapshot.merchantOfferUrl,
			merchantId: snapshot.merchantId,
			amountMinor: snapshot.amountMinor,
			currency: snapshot.currency,
			mandateStatusUrl: snapshot.mandateStatusUrl,
			fetchImpl,
			pollIntervalMs: 60_000,
			timeoutMs: 60_000
		});
		store = s;
		return () => {
			s.cancel();
		};
	});

	function onRadioCheck(): void {
		selected = true;
		sheetOpen = true;
		store?.open();
	}

	function onSheetClose(): void {
		sheetOpen = false;
		store?.cancel();
	}
</script>

<PayWithAgentRadio enabled={snapshot.enabled} {selected} oncheck={onRadioCheck} />

{#if store}
	<AgentCheckoutSheet open={sheetOpen} {store} onclose={onSheetClose} />
{/if}
