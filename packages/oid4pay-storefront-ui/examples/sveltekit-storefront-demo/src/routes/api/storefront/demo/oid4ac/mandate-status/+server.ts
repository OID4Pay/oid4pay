/**
 * Mock `/oid4ac/mandate-status` endpoint for the demo.
 *
 * The endpoint walks a deterministic state ladder for the demo
 * driver: the first call returns `pending`, the second `presented`,
 * the third `verifying`, the fourth `succeeded`. The driver is a
 * module-level counter so the Playwright smoke test sees a
 * predictable success path without timing.
 *
 * For a real implementation, the endpoint queries the authorization
 * server's mandate record by `mandate_id` and proxies through.
 */

import { json } from '@sveltejs/kit';
import type { RequestHandler } from '@sveltejs/kit';

const ladder: Array<{
	status: 'pending' | 'presented' | 'verifying' | 'succeeded';
	mandate_id?: string;
	transaction_id?: string;
	receipt_url?: string;
}> = [
	{ status: 'pending' },
	{ status: 'presented', mandate_id: 'mandate-demo-001' },
	{ status: 'verifying', mandate_id: 'mandate-demo-001' },
	{
		status: 'succeeded',
		mandate_id: 'mandate-demo-001',
		transaction_id: 'txn-demo-001',
		receipt_url: '/receipt/txn-demo-001'
	}
];

let cursor = 0;

export const GET: RequestHandler = () => {
	const body = ladder[Math.min(cursor, ladder.length - 1)]!;
	cursor += 1;
	return json(body);
};

/** Test-only reset hook so the harness can pin the cursor at zero. */
export const DELETE: RequestHandler = () => {
	cursor = 0;
	return new Response(null, { status: 204 });
};
