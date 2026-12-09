<!--
	Test harness that fully simulates the SvelteKit demo's product
	list -> cart -> PayWithAgent flow inside a single component tree.
	Mirrors `examples/sveltekit-storefront-demo/src/routes/+page.svelte`
	and `routes/cart/+page.svelte` but without SvelteKit's router so
	vitest can drive the flow synchronously.
-->
<script lang="ts">
	import {
		PayWithAgentRadio,
		AgentCheckoutSheet,
		useAgentCheckout
	} from '../../src/lib/index.js';
	import { createCart } from './demo_cart.svelte.js';
	import { DEMO_PRODUCTS } from './demo_products.js';

	interface Props {
		fetchImpl: typeof fetch;
		pollIntervalMs: number;
	}

	const props: Props = $props();

	const cart = createCart();
	let view = $state<'products' | 'cart'>('products');
	let sheetOpen = $state(false);

	// Mirror the RadioAndSheetHarness pattern: build the store once
	// in an $effect so prop reads happen inside a tracked context.
	const config = $derived({
		fetchImpl: props.fetchImpl,
		pollIntervalMs: props.pollIntervalMs
	});

	let store: ReturnType<typeof useAgentCheckout> | null = $state(null);
	$effect(() => {
		const s = useAgentCheckout({
			merchantOfferUrl: 'https://shop.example/api/offer?sku=demo-socks-merino',
			merchantId: 'merch_demo',
			amountMinor: 1999,
			currency: 'EUR',
			mandateStatusUrl: 'https://shop.example/api/status',
			fetchImpl: config.fetchImpl,
			pollIntervalMs: config.pollIntervalMs,
			timeoutMs: 30_000
		});
		store = s;
		return () => {
			s.cancel();
		};
	});

	function onRadioCheck(): void {
		cart.setPaymentMethod('oid4ac');
		sheetOpen = true;
		store?.open();
	}

	function onSheetClose(): void {
		sheetOpen = false;
		store?.cancel();
	}
</script>

{#if view === 'products'}
	<section data-testid="demo-products">
		<ul>
			{#each DEMO_PRODUCTS as product (product.sku)}
				<li data-testid="demo-product" data-sku={product.sku}>
					<span>{product.name}</span>
					<button
						type="button"
						data-testid="demo-product-add"
						data-sku={product.sku}
						onclick={() => cart.add(product, 1)}
					>
						Add to cart
					</button>
				</li>
			{/each}
		</ul>
		<button
			type="button"
			data-testid="demo-go-to-cart"
			onclick={() => (view = 'cart')}
		>
			View cart
		</button>
	</section>
{:else}
	<section data-testid="demo-cart">
		{#if cart.isEmpty}
			<p data-testid="demo-cart-empty">Empty</p>
		{:else}
			<ul>
				{#each cart.lines as line (line.product.sku)}
					<li data-testid="demo-cart-line" data-sku={line.product.sku}>
						{line.product.name} x{line.qty}
					</li>
				{/each}
			</ul>
			<fieldset>
				<PayWithAgentRadio
					enabled={true}
					selected={cart.paymentMethod === 'oid4ac'}
					oncheck={onRadioCheck}
				/>
			</fieldset>
		{/if}
	</section>
{/if}

{#if store}
	<AgentCheckoutSheet open={sheetOpen} {store} onclose={onSheetClose} />
{/if}
