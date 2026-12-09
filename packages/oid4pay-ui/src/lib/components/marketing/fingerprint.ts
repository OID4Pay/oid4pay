/**
 * The signature fingerprint (bars drawn from a hash of the signed content).
 * The function lives with the brand geometry in @oid4pay/tokens so a page and
 * the Open Graph images draw identical bars.
 */
export { fnv1a, fingerprint } from '@oid4pay/tokens/brand/fingerprint.js';
