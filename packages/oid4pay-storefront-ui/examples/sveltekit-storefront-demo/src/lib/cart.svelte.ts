/**
 * Closure-scoped cart factory for the example merchant storefront.
 * Holds the line items and the `paymentMethod` selector so
 * PayWithAgentRadio binds to a single source of truth.
 */

import type { DemoProduct } from './products.js';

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
	const state = $state<InternalCart>({
		lines: [],
		paymentMethod: 'card'
	});

	function add(product: DemoProduct, qty = 1): void {
		const existing = state.lines.find((l) => l.product.sku === product.sku);
		if (existing) {
			existing.qty += qty;
		} else {
			state.lines.push({ product, qty });
		}
	}

	function remove(sku: string): void {
		state.lines = state.lines.filter((l) => l.product.sku !== sku);
	}

	function clear(): void {
		state.lines = [];
		state.paymentMethod = 'card';
	}

	return {
		get lines() {
			return state.lines;
		},
		get paymentMethod() {
			return state.paymentMethod;
		},
		get currency() {
			return state.lines[0]?.product.currency ?? 'EUR';
		},
		get amountMinor() {
			return state.lines.reduce(
				(total, line) => total + line.product.priceMinor * line.qty,
				0
			);
		},
		get isEmpty() {
			return state.lines.length === 0;
		},
		add,
		remove,
		clear,
		setPaymentMethod(method: PaymentMethod) {
			state.paymentMethod = method;
		}
	};
}

export type Cart = ReturnType<typeof createCart>;
