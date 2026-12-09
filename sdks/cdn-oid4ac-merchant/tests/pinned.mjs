// Test helpers: the verifiers with the required options filled in the way a
// caller that meant to read this offer or catalog would fill them. A test
// may override any option.

import { verifyOffer as verifyOfferStrict } from "../src/offer.js";
import { verifyCatalog as verifyCatalogStrict } from "../src/catalog.js";

export function verifyOffer(body, headers, jwks, options = {}) {
  return verifyOfferStrict(body, headers, jwks, {
    expectedTargetUri: headers.targetUri,
    ...options,
  });
}

export function verifyCatalog(response, jwksOrUrl, options = {}) {
  return verifyCatalogStrict(response, jwksOrUrl, {
    expectedMerchant: response.merchant,
    ...options,
  });
}
