/**
 * OID4Pay merchant SDK (Node / TypeScript).
 *
 * Verifies SD-JWT VC mandates issued by the OID4Pay Authorization
 * Server (and, when configured, SD-JWT VC credentials from explicitly
 * trusted third-party issuers) and RFC 9421
 * HTTP Message Signatures over schema.org Offer JSON-LD bodies. OID4Pay
 * signatures are ML-DSA-65 only (RFC 9964); the key helpers below make
 * and load the AKP keys a merchant signs catalogs and offers with.
 */

export {
  MandateVerifyError,
  NetworkError,
  OfferVerifyError,
} from "./errors.js";
export type { NetworkErrorOptions } from "./errors.js";
export {
  DEFAULT_FETCH_TIMEOUT_SECONDS,
  DEFAULT_JWKS_TTL_SECONDS,
  DEFAULT_MAX_RETRIES,
  DEFAULT_RETRY_BASE_MS,
  DEFAULT_RETRY_MAX_MS,
  MAX_JWKS_BYTES,
  JWKSCache,
  fetchJwks,
} from "./jwks.js";
export type { FetchJwksOptions, JWKSCacheOptions } from "./jwks.js";
export {
  NoopObserver,
  OpenTelemetryObserver,
} from "./observability.js";
export type {
  Observer,
  OTelSpanLike,
  OTelTracerLike,
} from "./observability.js";
export {
  ATTR_AGENT_CLIENT_ID,
  ATTR_ALG,
  ATTR_ATTEMPT,
  ATTR_DPOP_JTI,
  ATTR_ENDPOINT,
  ATTR_ERROR_CODE,
  ATTR_JWKS_URL,
  ATTR_MANDATE_ID,
  ATTR_OUTCOME,
  ATTR_STATUS_CODE,
  ENDPOINT_INTROSPECT,
  ENDPOINT_JWKS,
  ENDPOINT_PAR,
  ENDPOINT_REVOKE,
  ENDPOINT_STATUS_LIST,
  ENDPOINT_TOKEN,
  ENDPOINT_VERIFY_CATALOG,
  ENDPOINT_VERIFY_MANDATE,
  ENDPOINT_VERIFY_OFFER,
  METRIC_DPOP_PROOF_TOTAL,
  METRIC_REQUEST_DURATION,
  METRIC_STATUS_LIST_TOTAL,
  OTelAdapter,
  OUTCOME_ERROR,
  OUTCOME_OK,
  OUTCOME_RETRY,
  SPAN_PREFIX,
  endpointFromPath,
} from "./otel.js";
export type { OTelAdapterOptions } from "./otel.js";
export type { JsonWebKey, JWKSet } from "./jwk.js";
export {
  ALG as ML_DSA_65_ALG,
  HTTP_SIG_ALG as ML_DSA_65_HTTP_SIG_ALG,
  MlDsaKeyError,
  generateKeyPair,
  jwkThumbprint,
  keyPairFromPrivateJwk,
  privateJwk,
  publicJwk,
} from "./mldsa.js";
export type { AkpPrivateJwk, AkpPublicJwk, MlDsaKeyPair } from "./mldsa.js";
export {
  DEFAULT_IAT_TOLERANCE_SECONDS,
  DEFAULT_OID4AC_VERSION,
  DEFAULT_VCT,
} from "./claims.js";
export type { VerifyMandateOptions } from "./claims.js";
export { verifyMandate } from "./mandate.js";
export type { MandateProfile, VerifiedMandate } from "./mandate.js";
export { TRUSTED_ISSUER_ALGORITHMS } from "./trustedIssuers.js";
export type {
  TrustedIssuer,
  TrustedIssuerAlgorithm,
  VerifiedTrustedCredential,
  VerifyMandateWithTrustedIssuersOptions,
} from "./trustedIssuers.js";
export {
  DEFAULT_OFFER_CREATED_SKEW_SECONDS,
  MAX_CATALOG_SIGNATURE_LIFETIME_SECONDS,
  MAX_OFFER_SIGNATURE_LIFETIME_SECONDS,
  OFFER_SIGNATURE_ALG_ALLOWLIST,
  REQUIRED_SIG_INPUT_COMPONENTS,
  canonicalOfferDigest,
  verifyOffer,
} from "./offer.js";
export type {
  OfferSignatureHeaders,
  VerifiedOffer,
  VerifyOfferOptions,
} from "./offer.js";
export {
  CATALOG_CONTEXT_IRI,
  CATALOG_TYPE,
  CATALOG_VERSION,
  DEFAULT_CATALOG_PAGE_SIZE,
  DEFAULT_CATALOG_PATH,
  DEFAULT_CATALOG_TTL_SECONDS,
  pickCheapestMatching,
  pickInStock,
  serveCatalog,
  verifyCatalog,
} from "./catalog.js";
export type {
  CatalogItem,
  CatalogPage,
  ServeCatalogOptions,
  VerifiedCatalog,
  VerifyCatalogOptions,
} from "./catalog.js";
