/**
 * The example mandate behind the mandate card, and the pure function that
 * decides whether a payment attempt is accepted or refused.
 *
 * The four checks mirror what the merchant SDK's `verifyMandate` really does
 * (issuer signature, audience and offer, time window, key binding). The amount
 * rule is the merchant's own: the SDK returns the approved amount and the
 * merchant compares it with the charge.
 */

export type ItemId = 'starter' | 'refill' | 'deluxe';
export type Fault = 'none' | 'shop' | 'time' | 'agent';
export type CheckId = 'issuer' | 'order' | 'valid' | 'agent';

export interface Item {
	id: ItemId;
	name: string;
	short: string;
	amountMinor: number;
}

export const CURRENCY = 'EUR';

export const MANDATE = {
	number: '7f3a',
	shop: 'shop.example',
	until: '18:00',
	limitMinor: 5000,
	approvedItem: 'starter' as ItemId,
	agentKey: '9f3a'
} as const;

/** The signed content the fingerprint is drawn from (see fingerprint.ts). */
export const MANDATE_SEED = `${MANDATE.number}|${MANDATE.shop}|${MANDATE.limitMinor}|${MANDATE.approvedItem}|${MANDATE.until}|${MANDATE.agentKey}`;

export const ITEMS: readonly Item[] = [
	{ id: 'starter', name: 'Standard Starter Set', short: 'Starter', amountMinor: 4500 },
	{ id: 'refill', name: 'Refill Pack', short: 'Refill', amountMinor: 4900 },
	{ id: 'deluxe', name: 'Deluxe 10-Piece Set', short: 'Deluxe', amountMinor: 14900 }
];

export const FAULTS: readonly { id: Fault; label: string }[] = [
	{ id: 'none', label: 'None' },
	{ id: 'shop', label: 'Wrong shop' },
	{ id: 'time', label: 'Expired' },
	{ id: 'agent', label: 'Wrong agent' }
];

export function formatMoney(minor: number, currency: string = CURRENCY): string {
	return `${currency} ${(minor / 100).toFixed(2)}`;
}

export interface CheckResult {
	id: CheckId;
	label: string;
	ok: boolean;
	reason?: string;
	/** What the verifier checked when it passes; the SDK's refusal code when it fails. */
	code: string;
}

export interface Outcome {
	accepted: boolean;
	checks: CheckResult[];
	/** The merchant's own amount rule, shown under the checks. */
	amount: { ok: boolean; text: string; code: string };
	/** Every reason for refusal, most important first. Empty when accepted. */
	reasons: string[];
	/** One line for the result region: "Accepted: ..." or "Refused: ...". */
	message: string;
	/** What the agent presents at checkout, shown on the stub. */
	presented: { item: string; amount: string; shop: string; time: string; key: string };
}

export function evaluate(itemId: ItemId, fault: Fault): Outcome {
	const item = ITEMS.find((i) => i.id === itemId) ?? ITEMS[0];
	const limit = formatMoney(MANDATE.limitMinor);

	const orderIsApproved = item.id === MANDATE.approvedItem;
	const wrongShop = fault === 'shop';
	const expired = fault === 'time';
	const wrongAgent = fault === 'agent';
	const withinLimit = item.amountMinor <= MANDATE.limitMinor;

	// Codes are the merchant SDK's: what it checks when a check passes, the
	// refusal code it returns when one fails.
	const checks: CheckResult[] = [
		{ id: 'issuer', label: 'Issued on human approval', ok: true, code: 'issuer signature' },
		{
			id: 'order',
			label: 'This order, this shop',
			ok: orderIsApproved && !wrongShop,
			reason: wrongShop
				? 'issued for a different shop'
				: !orderIsApproved
					? 'not the order the human approved'
					: undefined,
			code: wrongShop ? 'audience_mismatch' : !orderIsApproved ? 'offer_digest_mismatch' : 'offer digest, audience'
		},
		{
			id: 'valid',
			label: 'Still valid',
			ok: !expired,
			reason: expired ? `expired at ${MANDATE.until}` : undefined,
			code: expired ? 'invalid_mandate_claims' : 'time window'
		},
		{
			id: 'agent',
			label: 'From the right agent',
			ok: !wrongAgent,
			reason: wrongAgent ? 'presented by a different agent' : undefined,
			code: wrongAgent ? 'kb_jwt_jkt_mismatch' : 'key binding'
		}
	];

	// Reasons in the order a person would read them: the limit first, then the
	// shop, the clock, the agent, and finally "not the order I approved".
	const reasons: string[] = [];
	if (!withinLimit) reasons.push(`over the ${limit} limit`);
	if (wrongShop) reasons.push('issued for a different shop');
	if (expired) reasons.push(`expired at ${MANDATE.until}`);
	if (wrongAgent) reasons.push('presented by a different agent');
	if (!orderIsApproved) reasons.push('not the order the human approved');

	const accepted = reasons.length === 0;
	const amountText = withinLimit
		? `${formatMoney(item.amountMinor)} within the ${limit} limit`
		: `${formatMoney(item.amountMinor)} is over the ${limit} limit`;

	return {
		accepted,
		checks,
		amount: { ok: withinLimit, text: amountText, code: withinLimit ? 'merchant rule' : 'over_limit' },
		reasons,
		message: accepted ? 'Accepted: the order the human approved' : `Refused: ${reasons[0]}`,
		presented: {
			item: item.name,
			amount: formatMoney(item.amountMinor),
			shop: wrongShop ? 'other-shop.example' : MANDATE.shop,
			time: expired ? '18:42' : '17:52',
			key: `..${wrongAgent ? 'c81d' : MANDATE.agentKey}`
		}
	};
}
