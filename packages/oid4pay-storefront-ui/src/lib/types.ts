/**
 * Shared TypeScript types for the OID4Pay storefront UI surface.
 *
 * The wire shapes these types model (mandate id, transaction id,
 * receipt url) follow what the merchant's mandate-status endpoint returns.
 */

/**
 * Lifecycle state machine for an agent-initiated checkout from the
 * storefront UI's point of view.
 *
 * - idle: no PayWithAgent sheet has been opened yet
 * - waiting: the QR is rendered; we are polling for a mandate
 * - presented: the merchant has received the agent's mandate and is
 *   about to check it
 * - verifying: the merchant is checking the mandate and taking the
 *   payment
 * - succeeded: the receipt is available and the order is paid
 * - failed: any terminal failure (timeout, mandate rejected, payment
 *   declined)
 */
export type AgentCheckoutStatus =
	| 'idle'
	| 'waiting'
	| 'presented'
	| 'verifying'
	| 'succeeded'
	| 'failed';

export interface AgentCheckoutLineItem {
	sku: string;
	name: string;
	quantity: number;
	unitPriceMinor: number;
}

export interface AgentCheckoutInit {
	/**
	 * Merchant offer URL the agent fetches. Use an absolute `https://` URL
	 * (`http://` is accepted only for localhost). A relative URL such as
	 * `/api/offer` is resolved against `location.origin` in a browser and
	 * is rejected elsewhere (see `buildOid4acPayUri`).
	 */
	merchantOfferUrl: string;
	/** Authoritative merchant id; embedded in the `oid4ac://` URI. */
	merchantId: string;
	/**
	 * Total in minor units (cents, eurocents, etc.).
	 *
	 * Contract: this value is for display and the `oid4ac://` URI only; it
	 * is NOT cryptographically verified by this UI. The authoritative total
	 * is the one inside the signed offer the agent fetches from
	 * `merchantOfferUrl`, and that is what the agent and the Authorization
	 * Server enforce. The integrator MUST derive `amountMinor` from that
	 * same signed offer so the figure the shopper sees matches the amount
	 * actually authorised; passing a divergent value (e.g. a separately
	 * recomputed cart subtotal) shows the shopper a number this layer
	 * cannot detect is wrong.
	 *
	 * The store reads this value each time `oid4acUri` is read. To follow a
	 * changing cart, pass a getter in the init object (for example
	 * `get amountMinor() { return cart.amountMinor; }`) rather than a
	 * number captured once.
	 */
	amountMinor: number;
	/** ISO-4217 currency code, uppercase. */
	currency: string;
	/** Optional human-readable line items; passed through for UI. */
	lineItems?: AgentCheckoutLineItem[];
	/**
	 * Storefront-side mandate-status polling URL. Resolved by the
	 * useAgentCheckout hook every `pollIntervalMs` until the status is
	 * terminal. The endpoint is expected to return
	 * `{ status: 'pending' | 'presented' | 'verifying' | 'succeeded' | 'failed', ... }`.
	 *
	 * Point it at a same-origin endpoint on your own server that proxies the
	 * mandate status; tests inject a mock URL.
	 */
	mandateStatusUrl: string;
	/** Polling cadence; default 2000 ms. */
	pollIntervalMs?: number;
	/** Hard timeout in milliseconds before we move to `failed`. */
	timeoutMs?: number;
	/**
	 * Optional fetch override. Defaults to the global `fetch`. Tests
	 * inject a stub here.
	 */
	fetchImpl?: typeof fetch;
}

export interface MandateStatusResponse {
	status: 'pending' | 'presented' | 'verifying' | 'succeeded' | 'failed';
	mandate_id?: string;
	transaction_id?: string;
	receipt_url?: string;
	error_code?: string;
	error_description?: string;
}

export interface AgentCheckoutReceipt {
	transactionId: string;
	receiptUrl?: string;
}

/**
 * Result snapshot returned by `useAgentCheckout`. Closure-scoped
 * `$state` is wrapped behind getters so consumers cannot reassign
 * fields directly.
 */
export interface AgentCheckoutStore {
	readonly status: AgentCheckoutStatus;
	readonly mandateId: string | null;
	readonly transactionId: string | null;
	readonly receipt: AgentCheckoutReceipt | null;
	readonly errorCode: string | null;
	readonly errorDescription: string | null;
	/** The `oid4ac://pay` URI for the current init values (built on each read). */
	readonly oid4acUri: string;
	/** Resets the store and starts a new polling cycle. */
	open(): void;
	/** Cancels polling, resets the store to idle. */
	cancel(): void;
}

/**
 * Output of the offer signature verification helper: the fields the
 * badge needs from a verified offer. On a refusal, `code` carries the
 * verifier's stable error code (`offer_alg_rejected`,
 * `offer_signature_invalid`, ...), the same code the OID4AC merchant
 * verifiers raise.
 */
export interface OfferSignatureResult {
	valid: boolean;
	keyid?: string;
	alg?: string;
	expiresAt?: number;
	code?: string;
	error?: string;
}
