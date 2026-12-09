<!--
	Demo cart page. Composes:
	- the standard "Card (default)" payment option
	- the <PayWithAgentRadio> from @oid4pay/storefront-ui
	- the <AgentCheckoutSheet> bottom sheet
	- the <OfferSignatureBadge> for the per-line signed-offer pill
-->
<script lang="ts">
	import {
		PayWithAgentRadio,
		AgentCheckoutSheet,
		OfferSignatureBadge,
		useAgentCheckout
	} from '@oid4pay/storefront-ui';
	import { cart } from '$lib/cart_store.svelte.js';

	const OID4AC_ENABLED = true;
	const MERCHANT_ID = 'merch_oid4pay_demo';
	const MERCHANT_OFFER_URL = '/api/storefront/demo/oid4ac/offer';
	const MANDATE_STATUS_URL = '/api/storefront/demo/oid4ac/mandate-status';

	let sheetOpen = $state(false);

	// The store is constructed once. The amount and currency are getters, so
	// the QR code and the deep link always carry the current cart total even
	// when the cart changes while the sheet is open. The offer URL is
	// relative here: it is resolved against the page origin in the browser
	// (outside a browser, pass an absolute https URL).
	const store = useAgentCheckout({
		merchantOfferUrl: MERCHANT_OFFER_URL,
		merchantId: MERCHANT_ID,
		get amountMinor() {
			return cart.amountMinor || 100;
		},
		get currency() {
			return cart.currency;
		},
		mandateStatusUrl: MANDATE_STATUS_URL,
		pollIntervalMs: 1000,
		timeoutMs: 60_000
	});

	function onRadioCheck(): void {
		cart.setPaymentMethod('oid4ac');
		sheetOpen = true;
		store.open();
	}

	function onSheetClose(): void {
		sheetOpen = false;
		store.cancel();
	}

	function priceLabel(minor: number, currency: string): string {
		return new Intl.NumberFormat('en-DE', {
			style: 'currency',
			currency
		}).format(minor / 100);
	}

	let mockSignatureResult = $state({
		valid: true,
		keyid: 'demo-merchant-key-2026-05',
		alg: 'ml-dsa-65',
		expiresAt: Math.floor(Date.now() / 1000) + 600
	});
</script>

<section class="flex flex-col gap-6" data-testid="demo-cart">
	<h1 class="text-lg font-semibold">Cart</h1>

	{#if cart.isEmpty}
		<p class="rounded-md border bg-muted/30 p-4 text-sm" data-testid="demo-cart-empty">
			Your cart is empty. <a href="/" class="underline">Browse products</a>.
		</p>
	{:else}
		<ul class="flex flex-col gap-3">
			{#each cart.lines as line (line.product.sku)}
				<li
					class="flex items-center justify-between gap-3 rounded-md border p-3"
					data-testid="demo-cart-line"
					data-sku={line.product.sku}
				>
					<div>
						<p class="font-medium">{line.product.name}</p>
						<p class="text-xs text-muted-foreground">qty {line.qty}</p>
						<div class="mt-1">
							<OfferSignatureBadge result={mockSignatureResult} />
						</div>
					</div>
					<div class="flex flex-col items-end gap-1">
						<span class="font-mono text-sm">
							{priceLabel(line.product.priceMinor * line.qty, line.product.currency)}
						</span>
						<button
							type="button"
							class="text-xs text-muted-foreground underline"
							onclick={() => cart.remove(line.product.sku)}
						>
							Remove
						</button>
					</div>
				</li>
			{/each}
		</ul>

		<div class="flex items-center justify-between border-t pt-3 font-medium">
			<span>Total</span>
			<span class="font-mono" data-testid="demo-cart-total">
				{priceLabel(cart.amountMinor, cart.currency)}
			</span>
		</div>

		<fieldset class="flex flex-col gap-3" aria-label="Payment method">
			<legend class="text-sm font-semibold">Pay with</legend>

			<label
				class="flex items-start gap-3 rounded-md border p-4 cursor-pointer"
				data-testid="demo-card-radio"
			>
				<input
					type="radio"
					name="payment_method"
					value="card"
					checked={cart.paymentMethod === 'card'}
					onchange={() => cart.setPaymentMethod('card')}
					class="mt-1 h-4 w-4 accent-primary"
				/>
				<div>
					<p class="font-medium">Card</p>
					<p class="text-xs text-muted-foreground">
						Pay by card (default).
					</p>
				</div>
			</label>

			<PayWithAgentRadio
				enabled={OID4AC_ENABLED}
				selected={cart.paymentMethod === 'oid4ac'}
				oncheck={onRadioCheck}
			/>
		</fieldset>
	{/if}
</section>

<AgentCheckoutSheet open={sheetOpen} {store} onclose={onSheetClose} />
