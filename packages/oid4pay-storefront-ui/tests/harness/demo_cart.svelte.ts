/**
 * Cart factory for the test harness. Mirrors the demo app's
 * `cart.svelte.ts` (Sv1 closure-scoped getter pattern).
 */

import type { DemoProduct } from './demo_products.js';

export type PaymentMethod = 'card' | 'oid4ac';

interface CartLine {
	product: DemoProduct;
	qty: number;
}

interface InternalCart {
	lines: CartLine[];
	paymentMethod: PaymentMethod;
}

export function createCart() {
	const state = $state<InternalCart>({ lines: [], paymentMethod: 'card' });
	return {
		get lines() {
			return state.lines;
		},
		get paymentMethod() {
			return state.paymentMethod;
		},
		get isEmpty() {
			return state.lines.length === 0;
		},
		add(product: DemoProduct, qty = 1): void {
			const existing = state.lines.find((l) => l.product.sku === product.sku);
			if (existing) {
				existing.qty += qty;
			} else {
				state.lines.push({ product, qty });
			}
		},
		setPaymentMethod(method: PaymentMethod): void {
			state.paymentMethod = method;
		}
	};
}
