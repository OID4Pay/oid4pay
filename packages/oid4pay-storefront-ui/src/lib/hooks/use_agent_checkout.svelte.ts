/**
 * `useAgentCheckout` hook: closure-scoped Svelte 5 runes store for the
 * PayWithAgent checkout flow.
 *
 * The storefront polls the merchant's mandate-status endpoint every 2s
 * (configurable). The polling loop is plain timers started by `open()`
 * and stopped by `cancel()`; status is never derived in an effect.
 *
 * The store exposes a tiny surface (status, ids, receipt, errors, the
 * encoded oid4ac:// URI) plus two control methods (`open`, `cancel`).
 * Consumers cannot reassign fields directly because everything is
 * exposed through getters.
 *
 * Wire shape of the mandate-status response:
 *   { status: 'pending' | 'presented' | 'verifying' | 'succeeded' | 'failed',
 *     mandate_id?: string,
 *     transaction_id?: string,
 *     receipt_url?: string,
 *     error_code?: string,
 *     error_description?: string }
 */

import type {
	AgentCheckoutInit,
	AgentCheckoutReceipt,
	AgentCheckoutStatus,
	AgentCheckoutStore,
	MandateStatusResponse
} from '../types.js';
import { buildOid4acPayUri } from '../utils/oid4ac_uri.js';

interface InternalState {
	status: AgentCheckoutStatus;
	mandateId: string | null;
	transactionId: string | null;
	receipt: AgentCheckoutReceipt | null;
	errorCode: string | null;
	errorDescription: string | null;
	openedAt: number | null;
}

const TERMINAL: ReadonlySet<AgentCheckoutStatus> = new Set([
	'succeeded',
	'failed'
]);

function emptyState(): InternalState {
	return {
		status: 'idle',
		mandateId: null,
		transactionId: null,
		receipt: null,
		errorCode: null,
		errorDescription: null,
		openedAt: null
	};
}

export function useAgentCheckout(init: AgentCheckoutInit): AgentCheckoutStore {
	// Wrap the bare global so it keeps its `this` binding (calling the
	// unbound global directly throws "Illegal invocation" in some engines
	// and would bypass SvelteKit's request-scoped fetch under SSR).
	const fetchFn = init.fetchImpl ?? ((...a: Parameters<typeof fetch>) => fetch(...a));
	const pollIntervalMs = init.pollIntervalMs ?? 2000;
	const timeoutMs = init.timeoutMs ?? 5 * 60_000;

	const state = $state<InternalState>(emptyState());

	let pollTimer: ReturnType<typeof setTimeout> | null = null;
	let timeoutTimer: ReturnType<typeof setTimeout> | null = null;
	let cancelled = false;
	let inFlight = false;
	// Monotonic epoch bumped by every cancel() and open(). A poll captures
	// the epoch when it starts; applyResponse refuses to write state if the
	// epoch has since moved on, so an in-flight tick from a cancelled (or
	// superseded) run cannot resurrect a terminal store to a server status.
	let generation = 0;

	function clearTimers(): void {
		if (pollTimer !== null) {
			clearTimeout(pollTimer);
			pollTimer = null;
		}
		if (timeoutTimer !== null) {
			clearTimeout(timeoutTimer);
			timeoutTimer = null;
		}
	}

	function applyResponse(body: MandateStatusResponse, gen: number): void {
		// Drop the write if this run was cancelled or superseded while its
		// fetch was in flight: a stale tick must never overwrite fresh state.
		if (cancelled || gen !== generation) return;
		// Read status synchronously, write to $state, and let the
		// derived UI bindings update on their own.
		if (typeof body.mandate_id === 'string' && body.mandate_id.length > 0) {
			state.mandateId = body.mandate_id;
		}
		if (typeof body.transaction_id === 'string' && body.transaction_id.length > 0) {
			state.transactionId = body.transaction_id;
		}
		if (body.status === 'succeeded' && typeof body.transaction_id === 'string') {
			state.receipt = {
				transactionId: body.transaction_id,
				receiptUrl: body.receipt_url
			};
		}
		if (body.status === 'failed') {
			state.errorCode = body.error_code ?? 'mandate_failed';
			// Only the merchant backend's own text is kept; a missing description
			// falls back to the localised labels, never to English set here.
			state.errorDescription = body.error_description ?? null;
		}
		// Wire `pending` (server-side polling vocabulary) to `waiting`
		// (UI vocabulary). All other transitions map 1-to-1 onto the
		// AgentCheckoutStatus state machine.
		if (body.status === 'pending') {
			state.status = 'waiting';
		} else {
			state.status = body.status as AgentCheckoutStatus;
		}
	}

	async function pollOnce(): Promise<void> {
		if (cancelled || inFlight) return;
		// Snapshot the epoch for this run; every post-await checkpoint compares
		// against it so a cancel()/open() during the fetch invalidates the tick.
		const gen = generation;
		inFlight = true;
		try {
			const res = await fetchFn(init.mandateStatusUrl, {
				method: 'GET',
				headers: { accept: 'application/json' },
				cache: 'no-store'
			});
			if (cancelled || gen !== generation) return;
			if (!res.ok) {
				// Transient errors keep us in `waiting` until timeoutMs
				// elapses; permanent failures (>=500 sustained) are caught
				// by the timeout watchdog.
				return;
			}
			let body: MandateStatusResponse;
			try {
				body = (await res.json()) as MandateStatusResponse;
			} catch {
				return;
			}
			// Re-check after the json() await resolves: cancel() (or the
			// watchdog) may have fired while the body was being read.
			if (cancelled || gen !== generation) return;
			applyResponse(body, gen);
		} catch {
			// Network blip; the next poll tick retries. Logged on the
			// merchant side by the observability layer.
		} finally {
			inFlight = false;
		}
	}

	function scheduleNextPoll(): void {
		if (cancelled) return;
		if (TERMINAL.has(state.status)) {
			clearTimers();
			return;
		}
		pollTimer = setTimeout(async () => {
			await pollOnce();
			scheduleNextPoll();
		}, pollIntervalMs);
	}

	function open(): void {
		clearTimers();
		// Start a fresh epoch so any poll still in flight from a previous
		// open()/cancel() cycle cannot write into this one.
		generation += 1;
		cancelled = false;
		inFlight = false;
		state.status = 'waiting';
		state.mandateId = null;
		state.transactionId = null;
		state.receipt = null;
		state.errorCode = null;
		state.errorDescription = null;
		state.openedAt = Date.now();

		timeoutTimer = setTimeout(() => {
			if (TERMINAL.has(state.status)) return;
			// Move the epoch on so a poll still in flight when the watchdog
			// fires cannot overwrite this terminal `failed` state.
			generation += 1;
			state.status = 'failed';
			state.errorCode = 'agent_checkout_timeout';
			// Text comes from labels.errors.agent_checkout_timeout (localisable).
			state.errorDescription = null;
			clearTimers();
		}, timeoutMs);

		// Kick off the first poll immediately so the UI reflects
		// pre-existing state (in case the agent presented before the
		// sheet was opened, e.g. a deep link).
		void pollOnce().then(scheduleNextPoll);
	}

	function cancel(): void {
		cancelled = true;
		// Invalidate any in-flight poll: even if its fetch already resolved
		// and it slipped past the cancelled check, the epoch mismatch in
		// applyResponse keeps it from resurrecting this just-reset state.
		generation += 1;
		clearTimers();
		Object.assign(state, emptyState());
	}

	return {
		get status() {
			return state.status;
		},
		get mandateId() {
			return state.mandateId;
		},
		get transactionId() {
			return state.transactionId;
		},
		get receipt() {
			return state.receipt;
		},
		get errorCode() {
			return state.errorCode;
		},
		get errorDescription() {
			return state.errorDescription;
		},
		get oid4acUri() {
			// Built on every read from the current `init` values, so a getter on
			// `init.amountMinor` (for example one that reads the live cart total)
			// keeps the QR and the deep link in step with the cart. A relative
			// offer URL resolves in the browser only; reading this during server
			// rendering with a relative URL throws.
			return buildOid4acPayUri({
				offerUrl: init.merchantOfferUrl,
				merchantId: init.merchantId,
				amountMinor: init.amountMinor,
				currency: init.currency
			});
		},
		open,
		cancel
	};
}
