// Public surface for `oid4pay-mcp` library users.
//
// Two consumer modes:
//   1. As a binary: `oid4pay-mcp register` / `oid4pay-mcp serve` from
//      the CLI in `src/cli/main.ts`.
//   2. As a library: `import { OID4PayClient } from "@oid4pay/oid4pay-mcp/lib/oid4ac"`
//      drops the raw client into any Node program that wants to drive
//      the AS without going through the MCP layer.

export {
  OID4PayClient,
  HttpStatusError,
  isAuthorizePending,
  buildBudgetGrantRequest,
  BUDGET_GRANT_TYPE,
} from "./lib/oid4ac.js";
export type {
  ClientConfig,
  PARArgs,
  PARResponse,
  TokenResponse,
  AuthorizeResult,
  AuthorizePending,
  RegisterArgs,
  RegisterResponse,
  VerifyMandateRequestArgs,
  VerifyMandateResponse,
  PayArgs,
  PayResult,
  ResumeResult,
  ApprovalPendingResult,
  PaidResult,
  ProcessingResult,
  ActionRequiredResult,
  FailedResult,
  VerifiedResult,
  BudgetGrantArgs,
  BudgetGrantResult,
  GrantedResult,
} from "./lib/oid4ac.js";

export {
  buildDPoPProof,
  normaliseHtu,
  base64UrlRandom,
  base64UrlSha256,
} from "./lib/dpop.js";

export {
  buildClientAssertion,
  CLIENT_ASSERTION_TYPE,
} from "./lib/clientAssertion.js";

export { generatePkcePair, challengeFromVerifier } from "./lib/pkce.js";

// Agent keys: ML-DSA-65 only (AKP JWKs; the 32-byte seed in `priv` is
// the private key). An Ed25519 or P-256 key raises ClassicalKeyError.
export type { StoredKey } from "./lib/jwk.js";
export {
  generateMlDsaKey,
  storedKeyFromPrivateJwk,
  storedKeyFromSeed,
  publicJwkOnly,
  writeStoredKey,
  readStoredKey,
  loadOrCreateStoredKey,
  jktThumbprint,
  ClassicalKeyError,
} from "./lib/jwk.js";
export { MlDsaKeyError } from "./lib/mldsa.js";
export type { AkpPublicJwk, AkpPrivateJwk } from "./lib/mldsa.js";

export {
  buildKbJwt,
  buildSdJwtPresentation,
  splitSdJwtPresentation,
  verifyKbJwtRoundTrip,
  decodeMandateClaims,
} from "./lib/kbJwt.js";

export { fetchCatalog, pickCheapest, catalogUrl } from "./lib/catalog.js";
export type { Catalog, CatalogItem } from "./lib/catalog.js";

export {
  listMerchants,
  browseMerchant,
  UnverifiedCatalogError,
} from "./lib/discovery.js";
export type {
  DiscoveryClientConfig,
  DiscoveryMerchant,
  ListMerchantsArgs,
  ListMerchantsResponse,
  SignedCatalog,
} from "./lib/discovery.js";

export { buildServer, runStdio } from "./server/index.js";

// The framework-agnostic agent-payments SDK. This is the default
// integration surface for AI-agent frameworks; it composes the raw
// OID4PayClient + on-disk agent-as-holder state into one opinionated
// API and adds no wire shapes. See docs/AGENT_SDK.md for the minimal
// public spec.
export {
  AgentPaymentsClient,
  AgentNotRegisteredError,
  loadOrCreateKeys,
  registerAgentForUser,
} from "./agent-sdk.js";
export type {
  AgentPaymentsClientConfig,
  AgentPayArgs,
  AgentOrderPayArgs,
  AgentPaymentOutcome,
  AgentBudgetArgs,
  RegisterAgentForUserArgs,
  RegisteredAgent,
  BuyCheapestArgs,
  BuyCheapestOutcome,
  PayLineItem,
} from "./agent-sdk.js";
