/**
 * User-visible strings for the storefront components.
 *
 * Every component takes an optional `labels` prop: a partial object that is
 * merged over the English defaults below. One object can be passed to all
 * four components (`PayWithAgentRadio`, `AgentCheckoutSheet`,
 * `AgentCheckoutStatus`, `OfferSignatureBadge`); each reads only its own keys.
 * The older `title`, `instructions` and `fallbackButtonLabel` props on
 * `AgentCheckoutSheet` still work and take precedence over `labels`.
 */

import type { AgentCheckoutStatus } from './types.js';

export interface StatusLabel {
	label: string;
	subtext: string;
}

export interface StorefrontLabels {
	/** Sheet heading. */
	title: string;
	/** Sheet helper text under the heading. */
	instructions: string;
	/** Sheet button that opens the `oid4ac://` link on the same device. */
	fallbackButtonLabel: string;
	/** Accessible name of the sheet's close icon button (and its tooltip). */
	closeLabel: string;
	/** Sheet cancel button. */
	cancelLabel: string;
	/** Alt text of the QR image. */
	qrAlt: string;
	/** Prefix of the message shown when the QR cannot be drawn. */
	qrErrorPrefix: string;

	/** Heading and subtext for each checkout status. */
	status: Record<AgentCheckoutStatus, StatusLabel>;
	/** Prefix before the mandate id in the status block. */
	mandateLabel: string;
	/** Prefix before the transaction id in the status block. */
	transactionLabel: string;
	/**
	 * Text shown for a failed checkout, keyed by the store's `errorCode`
	 * (`agent_checkout_timeout`, `mandate_failed`, or a code your
	 * mandate-status endpoint returns). Takes precedence over the
	 * description the store carries.
	 */
	errors: Record<string, string>;

	/** Radio heading. */
	radioLabel: string;
	/** Radio description. */
	radioDescription: string;
	/** Radio attribution line. An empty string hides it. */
	poweredBy: string;

	/** Offer badge while verification runs. */
	badgePending: string;
	/** Offer badge when the signature checks out. */
	badgeValid: string;
	/** Offer badge when the signature is refused. */
	badgeInvalid: string;
	/** Offer badge before any verification result exists. */
	badgeUnknown: string;
	/** Tooltip on an invalid badge when the verifier gave no detail. */
	badgeInvalidDetail: string;
}

export type StorefrontLabelsInput = Partial<Omit<StorefrontLabels, 'status' | 'errors'>> & {
	status?: { [K in AgentCheckoutStatus]?: Partial<StatusLabel> };
	errors?: Record<string, string>;
};

export const defaultLabels: StorefrontLabels = {
	title: 'Pay With Agent',
	instructions: 'Scan with your AI agent or any OID4AC-compatible wallet.',
	fallbackButtonLabel: 'Open in wallet',
	closeLabel: 'Close',
	cancelLabel: 'Cancel',
	qrAlt: 'OID4AC payment QR code',
	qrErrorPrefix: 'QR rendering failed',

	status: {
		idle: { label: 'Idle', subtext: 'Open the checkout sheet to begin.' },
		waiting: { label: 'Waiting for agent', subtext: 'Scan the QR code with your AI agent.' },
		presented: { label: 'Agent presented', subtext: 'The merchant is verifying the mandate.' },
		verifying: { label: 'Verifying', subtext: 'Charging the bound payment method.' },
		succeeded: { label: 'Paid', subtext: 'The order has been placed.' },
		failed: { label: 'Failed', subtext: 'Agent payment did not complete.' }
	},
	mandateLabel: 'mandate',
	transactionLabel: 'txn',
	errors: {
		agent_checkout_timeout: 'Your agent did not respond in time.'
	},

	radioLabel: 'Pay With Agent',
	radioDescription: 'Scan a QR code with your AI agent to complete this checkout.',
	poweredBy: 'powered by OID4Pay',

	badgePending: 'Verifying offer',
	badgeValid: 'Signed offer verified',
	badgeInvalid: 'Offer signature invalid',
	badgeUnknown: 'Offer not verified',
	badgeInvalidDetail: 'invalid signature'
};

/** Merges a partial `labels` prop over the defaults. */
export function resolveLabels(input?: StorefrontLabelsInput): StorefrontLabels {
	if (!input) return defaultLabels;
	const { status, errors, ...flat } = input;
	const merged: StorefrontLabels = { ...defaultLabels };
	for (const [key, value] of Object.entries(flat)) {
		if (typeof value === 'string') (merged as unknown as Record<string, unknown>)[key] = value;
	}
	merged.status = { ...defaultLabels.status };
	if (status) {
		for (const key of Object.keys(defaultLabels.status) as AgentCheckoutStatus[]) {
			const override = status[key];
			if (override) {
				merged.status[key] = {
					label: override.label ?? defaultLabels.status[key].label,
					subtext: override.subtext ?? defaultLabels.status[key].subtext
				};
			}
		}
	}
	merged.errors = { ...defaultLabels.errors, ...errors };
	return merged;
}
