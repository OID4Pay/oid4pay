/**
 * Demo product fixture. In production these would come from the
 * storefront's database; for the demo they are inlined so the example app boots
 * with zero side effects.
 */

export interface DemoProduct {
	sku: string;
	name: string;
	description: string;
	priceMinor: number;
	currency: string;
	imageEmoji: string;
}

export const DEMO_PRODUCTS: DemoProduct[] = [
	{
		sku: 'demo-socks-merino',
		name: 'Merino Hiking Socks',
		description: 'Heavy-cushion merino blend. Made in Peru.',
		priceMinor: 1999,
		currency: 'EUR',
		imageEmoji: '\u{1F9E6}'
	},
	{
		sku: 'demo-shaving-brush',
		name: 'Olive-wood Shaving Brush',
		description: 'Hand-turned olive-wood handle, synthetic fibre.',
		priceMinor: 4999,
		currency: 'EUR',
		imageEmoji: '\u{1FAA0}'
	},
	{
		sku: 'oid4pay-test-coffee',
		name: 'OID4Pay Test Coffee 250g',
		description: 'Single-origin Ethiopian Sidamo, medium roast.',
		priceMinor: 1499,
		currency: 'EUR',
		imageEmoji: '\u{2615}'
	}
];

export function getProduct(sku: string): DemoProduct | undefined {
	return DEMO_PRODUCTS.find((p) => p.sku === sku);
}
