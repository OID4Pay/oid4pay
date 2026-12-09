/**
 * Demo product fixture for the test harness. Duplicated here (rather
 * than imported from `examples/`) so the package's tests do not
 * depend on the example app's TypeScript compilation.
 */

export interface DemoProduct {
	sku: string;
	name: string;
	priceMinor: number;
	currency: string;
}

export const DEMO_PRODUCTS: DemoProduct[] = [
	{ sku: 'demo-socks-merino', name: 'Merino Socks', priceMinor: 1999, currency: 'EUR' },
	{ sku: 'demo-shaving-brush', name: 'Shaving Brush', priceMinor: 4999, currency: 'EUR' },
	{ sku: 'oid4pay-test-coffee', name: 'Test Coffee', priceMinor: 1499, currency: 'EUR' }
];
