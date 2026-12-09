// Turn a verified per-order offer into the arguments of OID4PayClient.pay().
//
// The agent never trusts the amount, currency or merchant a caller gives
// it for an order-bound payment: it fetches the offer, verifies the
// merchant's signature, and takes every figure from the signed body. The
// mandate it asks for names the offer's digest, so the
// merchant can match the mandate to exactly this order.

import type { DiscoveryClientConfig } from "./discovery.js";
import { NetworkPolicyError, requireHttps } from "./netGuard.js";
import type { PayArgs } from "./oid4ac.js";
import {
  fetchVerifiedOrderOffer,
  OrderOfferError,
  type FetchedOrderOffer,
  type PayUri,
} from "./orderOffer.js";

export interface PrepareOrderPaymentArgs {
  offerUrl: string;
  redirectUri: string;
  scope: string;
  /** Hints from a pay URI; the signed offer must agree with them. */
  expect?: PayUri | undefined;
  /**
   * A payment API base for this merchant. It may not move the payment to
   * another origin: it must have the origin of the merchant's directory
   * `payment_api_base` (or, when the directory publishes none, of the
   * merchant itself).
   */
  paymentApiBase?: string | undefined;
  fetchImpl?: typeof fetch | undefined;
  discovery?: DiscoveryClientConfig | undefined;
  now?: number | undefined;
}

export interface PreparedOrderPayment {
  fetched: FetchedOrderOffer;
  payArgs: PayArgs;
}

export async function prepareOrderPayment(
  args: PrepareOrderPaymentArgs,
): Promise<PreparedOrderPayment> {
  const fetched = await fetchVerifiedOrderOffer({
    offerUrl: args.offerUrl,
    ...(args.fetchImpl !== undefined ? { fetchImpl: args.fetchImpl } : {}),
    ...(args.discovery !== undefined ? { discovery: args.discovery } : {}),
    ...(args.now !== undefined ? { now: args.now } : {}),
    ...(args.expect !== undefined
      ? {
          expect: {
            offerId: args.expect.offerId,
            amountMinor: args.expect.amountMinor,
            currency: args.expect.currency,
            merchant: args.expect.merchant,
          },
        }
      : {}),
  });
  const { offer } = fetched;
  const registered = fetched.registration.payment_api_base;
  const hasRegistered = registered !== undefined && registered.length > 0;
  const paymentApiBase = args.paymentApiBase ?? registered;
  if (paymentApiBase === undefined || paymentApiBase.length === 0) {
    throw new OrderOfferError(
      "payment_api_unknown",
      `${offer.merchant} publishes no payment_api_base in the directory; pass payment_api_base`,
    );
  }
  let paymentOrigin: string;
  try {
    paymentOrigin = requireHttps(paymentApiBase, "payment_api_base").origin;
  } catch (err) {
    if (err instanceof NetworkPolicyError) {
      throw new OrderOfferError("payment_api_unknown", err.message);
    }
    throw err;
  }
  if (args.paymentApiBase !== undefined) {
    // An explicit base never leaves the origin the directory (or, with no
    // directory entry, the merchant) already vouches for.
    const trustedOrigin = new URL(hasRegistered ? registered : offer.merchant)
      .origin;
    if (paymentOrigin !== trustedOrigin) {
      throw new OrderOfferError(
        "payment_api_origin_mismatch",
        `payment_api_base ${paymentOrigin} is not the origin ${trustedOrigin} of ${offer.merchant}'s ${hasRegistered ? "directory registration" : "audience"}`,
      );
    }
  }
  // The PAR line items keep the AS shape (sku, qty, unit price, currency).
  const lineItems = offer.line_items.map((l) => ({
    sku: l.sku,
    qty: l.quantity,
    unit_price_minor: l.unit_minor,
    currency: offer.currency,
  }));
  const payArgs: PayArgs = {
    redirectUri: args.redirectUri,
    merchantResource: offer.merchant,
    paymentApiBase,
    merchantDomain: new URL(offer.merchant).host,
    amountMinor: offer.total_minor,
    currency: offer.currency,
    authorizationDetails: [
      {
        type: "oid4ac_mandate_v1",
        amount_minor: offer.total_minor,
        currency: offer.currency,
        merchant: offer.merchant,
        offer_digest: fetched.offerDigest,
        line_items: lineItems,
      },
    ],
    scope: args.scope,
    lineItems,
    offerId: offer.offer_id,
    offerDigest: fetched.offerDigest,
  };
  return { fetched, payArgs };
}
