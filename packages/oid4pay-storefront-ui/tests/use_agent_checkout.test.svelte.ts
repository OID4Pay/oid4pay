/**
 * Tests for the useAgentCheckout hook (runes-based store factory).
 *
 * - test_status_transitions_idle_to_waiting_on_open
 * - test_status_succeeded_on_mock_mandate_present
 * - test_use_agent_checkout_returns_runes_store
 * - test_late_poll_after_cancel_does_not_resurrect_state
 * - test_late_poll_after_reopen_does_not_leak_into_new_epoch
 * - test_cancel_during_body_read_does_not_resurrect_state
 */

import { describe, it, expect, beforeEach } from 'vitest';
import { tick } from 'svelte';
import { useAgentCheckout } from '../src/lib/hooks/use_agent_checkout.svelte.js';
import { flushSync } from 'svelte';
import type { AgentCheckoutStore } from '../src/lib/types.js';

beforeEach(() => undefined);

interface StubFetchOptions {
	sequence: Array<{
		status: 'pending' | 'presented' | 'verifying' | 'succeeded' | 'failed';
		mandate_id?: string;
		transaction_id?: string;
		receipt_url?: string;
		error_code?: string;
		error_description?: string;
	}>;
}

function stubFetch(opts: StubFetchOptions): typeof fetch {
	let i = 0;
	return async () => {
		const body = opts.sequence[Math.min(i, opts.sequence.length - 1)]!;
		i += 1;
		return new Response(JSON.stringify(body), {
			status: 200,
			headers: { 'content-type': 'application/json' }
		});
	};
}

async function flushMicrotasks(): Promise<void> {
	for (let n = 0; n < 5; n += 1) {
		await Promise.resolve();
		await tick();
	}
}

interface DeferredFetch {
	fetchImpl: typeof fetch;
	/** Resolves once the hook has actually called fetch (a poll is in flight). */
	called: Promise<void>;
	/** Releases the held response with the given body. */
	release: (body: MandateStatusResponseLike) => void;
}

interface MandateStatusResponseLike {
	status: 'pending' | 'presented' | 'verifying' | 'succeeded' | 'failed';
	mandate_id?: string;
	transaction_id?: string;
	receipt_url?: string;
	error_code?: string;
	error_description?: string;
}

// A fetch stub that holds ONLY its first response open until release() is
// called; every later call returns a promise that never resolves. This pins
// exactly one poll "in flight" so a test can interleave cancel()/open()
// between that fetch resolving and applyResponse running, without a follow-up
// poll from a new epoch independently reaching a terminal state.
function deferredFetch(): DeferredFetch {
	let signalCalled!: () => void;
	const called = new Promise<void>((resolve) => {
		signalCalled = resolve;
	});
	let resolveResponse!: (res: Response) => void;
	const responsePromise = new Promise<Response>((resolve) => {
		resolveResponse = resolve;
	});
	let calls = 0;
	const fetchImpl = (() => {
		calls += 1;
		if (calls === 1) {
			signalCalled();
			return responsePromise;
		}
		// Subsequent epochs' polls stay pending forever; the test only drives
		// the single held first response.
		return new Promise<Response>(() => undefined);
	}) as unknown as typeof fetch;
	return {
		fetchImpl,
		called,
		release: (body) => {
			resolveResponse(
				new Response(JSON.stringify(body), {
					status: 200,
					headers: { 'content-type': 'application/json' }
				})
			);
		}
	};
}

interface BodyDeferredFetch {
	fetchImpl: typeof fetch;
	/** Resolves once fetch has been called. */
	called: Promise<void>;
	/**
	 * Resolves the fetch promise to an ok Response whose json() is itself held
	 * open. Resolves when the hook has reached (and is awaiting) res.json().
	 */
	releaseHeaders: () => Promise<void>;
	/** Resolves the held json() body. */
	releaseBody: (body: MandateStatusResponseLike) => void;
}

// A two-stage fetch stub: the fetch promise resolves to an ok Response, but
// that Response's json() stays pending until releaseBody() is called. This
// lets a test land cancel()/open() AFTER the fetch resolves (past the first
// post-await checkpoint) but DURING json(), which exercises the second
// post-await checkpoint and the applyResponse generation guard.
function bodyDeferredFetch(): BodyDeferredFetch {
	let signalCalled!: () => void;
	const called = new Promise<void>((resolve) => {
		signalCalled = resolve;
	});
	let resolveResponse!: (res: Response) => void;
	const responsePromise = new Promise<Response>((resolve) => {
		resolveResponse = resolve;
	});
	let signalJsonEntered!: () => void;
	const jsonEntered = new Promise<void>((resolve) => {
		signalJsonEntered = resolve;
	});
	let resolveBody!: (body: MandateStatusResponseLike) => void;
	const bodyPromise = new Promise<MandateStatusResponseLike>((resolve) => {
		resolveBody = resolve;
	});
	let calls = 0;
	const fetchImpl = (() => {
		calls += 1;
		if (calls === 1) {
			signalCalled();
			return responsePromise;
		}
		return new Promise<Response>(() => undefined);
	}) as unknown as typeof fetch;
	const heldResponse = {
		ok: true,
		status: 200,
		json: () => {
			signalJsonEntered();
			return bodyPromise;
		}
	} as unknown as Response;
	return {
		fetchImpl,
		called,
		releaseHeaders: () => {
			resolveResponse(heldResponse);
			return jsonEntered;
		},
		releaseBody: (body) => resolveBody(body)
	};
}

describe('test_use_agent_checkout_returns_runes_store', () => {
	it('exposes the documented getter surface and the oid4ac:// URI', () => {
		const cleanup = $effect.root(() => {
			const store = useAgentCheckout({
				merchantOfferUrl: 'https://shop.example/api/offer?sku=abc',
				merchantId: 'merch_demo',
				amountMinor: 1999,
				currency: 'EUR',
				mandateStatusUrl: 'https://shop.example/api/status',
				fetchImpl: stubFetch({ sequence: [{ status: 'pending' }] }),
				pollIntervalMs: 60_000,
				timeoutMs: 60_000
			});

			expect(typeof store).toBe('object');
			expect(store.status).toBe('idle');
			expect(store.mandateId).toBeNull();
			expect(store.transactionId).toBeNull();
			expect(store.receipt).toBeNull();
			expect(store.errorCode).toBeNull();
			expect(store.errorDescription).toBeNull();
			expect(typeof store.open).toBe('function');
			expect(typeof store.cancel).toBe('function');

			expect(store.oid4acUri).toContain('oid4ac://pay');
			expect(store.oid4acUri).toContain('amount=1999');
			expect(store.oid4acUri).toContain('currency=EUR');
			expect(store.oid4acUri).toContain('merchant=merch_demo');
			expect(store.oid4acUri).toContain(
				`offer_url=${encodeURIComponent('https://shop.example/api/offer?sku=abc')}`
			);

			// Attempting to assign a getter throws in strict mode; ensure
			// the property is non-writable.
			const descriptor = Object.getOwnPropertyDescriptor(store, 'status');
			expect(descriptor?.get).toBeTypeOf('function');
			expect(descriptor?.set).toBeUndefined();
		});
		cleanup();
	});
});

describe('test_status_transitions_idle_to_waiting_on_open', () => {
	it('moves to "waiting" synchronously when open() is called', async () => {
		const cleanup = $effect.root(() => {
			const store = useAgentCheckout({
				merchantOfferUrl: 'https://shop.example/api/offer',
				merchantId: 'merch_example',
				amountMinor: 100,
				currency: 'USD',
				mandateStatusUrl: 'https://shop.example/api/status',
				fetchImpl: stubFetch({ sequence: [{ status: 'pending' }] }),
				pollIntervalMs: 60_000,
				timeoutMs: 60_000
			});
			expect(store.status).toBe('idle');
			store.open();
			flushSync();
			expect(store.status).toBe('waiting');
			store.cancel();
		});
		cleanup();
		await flushMicrotasks();
	});
});

describe('test_status_succeeded_on_mock_mandate_present', () => {
	it('progresses to "succeeded" when the stubbed status endpoint returns success', async () => {
		await new Promise<void>((resolve, reject) => {
			const cleanup = $effect.root(() => {
				const store = useAgentCheckout({
					merchantOfferUrl: 'https://shop.example/api/offer',
					merchantId: 'merch_example',
					amountMinor: 100,
					currency: 'USD',
					mandateStatusUrl: 'https://shop.example/api/status',
					fetchImpl: stubFetch({
						sequence: [
							{
								status: 'succeeded',
								mandate_id: 'mandate-xyz',
								transaction_id: 'txn-abc',
								receipt_url: 'https://shop.example/receipt/txn-abc'
							}
						]
					}),
					pollIntervalMs: 60_000,
					timeoutMs: 60_000
				});
				store.open();
				flushSync();

				// Drain microtasks until the success state lands.
				let attempts = 0;
				const tickUntilDone = async (): Promise<void> => {
					while (attempts < 50 && store.status !== 'succeeded') {
						attempts += 1;
						await tick();
						await Promise.resolve();
					}
					try {
						expect(store.status).toBe('succeeded');
						expect(store.mandateId).toBe('mandate-xyz');
						expect(store.transactionId).toBe('txn-abc');
						expect(store.receipt).toEqual({
							transactionId: 'txn-abc',
							receiptUrl: 'https://shop.example/receipt/txn-abc'
						});
						store.cancel();
						resolve();
					} catch (err) {
						reject(err as Error);
					}
				};
				void tickUntilDone();
			});
			void Promise.resolve().then(() => cleanup());
		});
	});
});

describe('test_late_poll_after_cancel_does_not_resurrect_state', () => {
	it('drops a poll response that resolves after cancel(), leaving the store idle', async () => {
		const deferred = deferredFetch();
		let store!: AgentCheckoutStore;
		const cleanup = $effect.root(() => {
			store = useAgentCheckout({
				merchantOfferUrl: 'https://shop.example/api/offer',
				merchantId: 'merch_example',
				amountMinor: 100,
				currency: 'USD',
				mandateStatusUrl: 'https://shop.example/api/status',
				fetchImpl: deferred.fetchImpl,
				pollIntervalMs: 60_000,
				timeoutMs: 60_000
			});
			store.open();
			flushSync();
		});

		// open() kicked the first poll; wait until its fetch is actually in
		// flight, then cancel while the response is still held.
		await deferred.called;
		expect(store.status).toBe('waiting');
		store.cancel();
		expect(store.status).toBe('idle');

		// Now release a terminal "succeeded" body. The in-flight tick resolves
		// after cancel(): the post-await guard must drop it so the cancelled
		// (idle) store is not resurrected to a server status.
		deferred.release({
			status: 'succeeded',
			mandate_id: 'mandate-late',
			transaction_id: 'txn-late',
			receipt_url: 'https://shop.example/receipt/txn-late'
		});
		await flushMicrotasks();

		expect(store.status).toBe('idle');
		expect(store.mandateId).toBeNull();
		expect(store.transactionId).toBeNull();
		expect(store.receipt).toBeNull();

		cleanup();
		await flushMicrotasks();
	});
});

describe('test_late_poll_after_reopen_does_not_leak_into_new_epoch', () => {
	it('drops a stale tick from a prior cycle even after a fresh open() flips cancelled back off', async () => {
		const deferred = deferredFetch();
		let store!: AgentCheckoutStore;
		const cleanup = $effect.root(() => {
			store = useAgentCheckout({
				merchantOfferUrl: 'https://shop.example/api/offer',
				merchantId: 'merch_example',
				amountMinor: 100,
				currency: 'USD',
				mandateStatusUrl: 'https://shop.example/api/status',
				fetchImpl: deferred.fetchImpl,
				pollIntervalMs: 60_000,
				timeoutMs: 60_000
			});
			store.open();
			flushSync();
		});

		// First poll is in flight. cancel() then a fresh open(): cancelled is
		// now false again, so only the generation counter can distinguish the
		// stale tick from the new epoch.
		await deferred.called;
		store.cancel();
		store.open();
		flushSync();
		expect(store.status).toBe('waiting');

		// Release the response belonging to the superseded (first) cycle. The
		// generation mismatch must keep it from writing into the new epoch.
		deferred.release({
			status: 'succeeded',
			mandate_id: 'mandate-stale',
			transaction_id: 'txn-stale',
			receipt_url: 'https://shop.example/receipt/txn-stale'
		});
		await flushMicrotasks();

		expect(store.status).toBe('waiting');
		expect(store.mandateId).toBeNull();
		expect(store.transactionId).toBeNull();
		expect(store.receipt).toBeNull();

		store.cancel();
		cleanup();
		await flushMicrotasks();
	});
});

describe('test_cancel_during_body_read_does_not_resurrect_state', () => {
	it('drops a response when cancel() lands after fetch resolves but during json()', async () => {
		const deferred = bodyDeferredFetch();
		let store!: AgentCheckoutStore;
		const cleanup = $effect.root(() => {
			store = useAgentCheckout({
				merchantOfferUrl: 'https://shop.example/api/offer',
				merchantId: 'merch_example',
				amountMinor: 100,
				currency: 'USD',
				mandateStatusUrl: 'https://shop.example/api/status',
				fetchImpl: deferred.fetchImpl,
				pollIntervalMs: 60_000,
				timeoutMs: 60_000
			});
			store.open();
			flushSync();
		});

		// Let the fetch resolve (clears the first post-await checkpoint while
		// still uncancelled), then wait until the hook is parked inside json().
		await deferred.called;
		await deferred.releaseHeaders();
		expect(store.status).toBe('waiting');

		// Cancel now: the body read is mid-flight. When it resolves, the second
		// post-await checkpoint (and the applyResponse guard) must drop it.
		store.cancel();
		expect(store.status).toBe('idle');
		deferred.releaseBody({
			status: 'succeeded',
			mandate_id: 'mandate-body',
			transaction_id: 'txn-body',
			receipt_url: 'https://shop.example/receipt/txn-body'
		});
		await flushMicrotasks();

		expect(store.status).toBe('idle');
		expect(store.mandateId).toBeNull();
		expect(store.transactionId).toBeNull();
		expect(store.receipt).toBeNull();

		cleanup();
		await flushMicrotasks();
	});
});

describe('test_oid4ac_uri_follows_the_current_amount', () => {
	function amountOf(uri: string): string | null {
		return new URLSearchParams(uri.split('?')[1]).get('amount');
	}

	it('derives the URI from the amount at read time, not at construction', () => {
		let cartTotal = $state(1999);
		const store = useAgentCheckout({
			merchantOfferUrl: 'https://shop.example/api/offer',
			merchantId: 'merch_demo',
			get amountMinor() {
				return cartTotal;
			},
			currency: 'EUR',
			mandateStatusUrl: 'https://shop.example/api/status'
		});

		expect(amountOf(store.oid4acUri)).toBe('1999');
		cartTotal = 2500;
		expect(amountOf(store.oid4acUri)).toBe('2500');
		cartTotal = 0;
		expect(amountOf(store.oid4acUri)).toBe('0');
	});

	it('defers URI building, so constructing the store never throws on its own', () => {
		expect(() =>
			useAgentCheckout({
				merchantOfferUrl: '/api/offer',
				merchantId: 'merch_demo',
				amountMinor: 100,
				currency: 'EUR',
				mandateStatusUrl: '/api/status'
			})
		).not.toThrow();
	});
});
