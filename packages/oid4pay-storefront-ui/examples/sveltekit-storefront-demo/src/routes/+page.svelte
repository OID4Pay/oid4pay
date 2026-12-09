<!--
	Product list. The user clicks "Add to cart" on a product, then
	"View cart" to proceed to the checkout page.
-->
<script lang="ts">
	import { DEMO_PRODUCTS } from '$lib/products.js';
	import { cart } from '$lib/cart_store.svelte.js';

	function priceLabel(minor: number, currency: string): string {
		return new Intl.NumberFormat('en-DE', {
			style: 'currency',
			currency
		}).format(minor / 100);
	}
</script>

<section class="flex flex-col gap-4" data-testid="demo-products">
	<h1 class="text-lg font-semibold">Products</h1>
	<ul class="flex flex-col gap-3">
		{#each DEMO_PRODUCTS as product (product.sku)}
			<li
				class="flex items-center justify-between gap-3 rounded-md border p-4"
				data-testid="demo-product"
				data-sku={product.sku}
			>
				<div>
					<p class="font-medium">
						<span aria-hidden="true">{product.imageEmoji}</span>
						{product.name}
					</p>
					<p class="text-xs text-muted-foreground">{product.description}</p>
				</div>
				<div class="flex flex-col items-end gap-1">
					<span class="font-mono text-sm">
						{priceLabel(product.priceMinor, product.currency)}
					</span>
					<button
						type="button"
						class="rounded-md bg-primary px-3 py-1 text-xs font-medium text-primary-foreground hover:bg-primary/90"
						onclick={() => cart.add(product, 1)}
						data-testid="demo-product-add"
						data-sku={product.sku}
					>
						Add to cart
					</button>
				</div>
			</li>
		{/each}
	</ul>

	<a
		href="/cart"
		class="mt-4 inline-flex items-center justify-center rounded-md border border-input px-4 py-2 text-sm font-medium hover:bg-accent hover:text-accent-foreground"
		data-testid="demo-go-to-cart"
	>
		View cart ({cart.lines.length})
	</a>
</section>
