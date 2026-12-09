// OID4Pay Agent-Payments SDK: the default integration surface for
// AI-agent frameworks.
//
// `oid4pay-mcp` already ships the agent-as-holder: it holds the mandate
// SD-JWT VC plus the DPoP / private_key_jwt keys on disk and mints a
// KB-JWT per merchant. The raw `OID4PayClient` exposes every OID4AC
// wire primitive (PAR, authorize, token, the merchant payment API); the MCP
// server exposes them as MCP tools. Both require the integrator to
// understand OID4AC.
//
// This module is the THIN, OPINIONATED, framework-agnostic facade an
// AI-agent framework (LangChain / LlamaIndex / a bespoke tool loop /
// the MCP server itself) drives WITHOUT learning the OID4AC wire
// shapes. It adds no wire shapes and bypasses nothing: every call delegates to
// the existing `OID4PayClient` and the existing discovery / catalog
// helpers. Token issuance stays with the Authorization Server
// (token-issuance logic must never live in the SDK).
//
// Surface (the minimal public spec lives in docs/AGENT_SDK.md):
//   - registerAgentForUser(): register one agent client for one end user
//     from the setup token that end user minted in the Wallet Portal,
//     with keys and registration in that end user's store directory.
//   - AgentPaymentsClient.fromAgentState(): bootstrap from the on-disk
//     agent keys + registration (the agent-as-holder state the MCP
//     `register` CLI or registerAgentForUser wrote). Throws a typed
//     AgentNotRegisteredError if the agent has not been paired with a
//     Wallet Portal setup token.
//   - discoverMerchants(): proxy the OID4Pay merchant directory.
//   - browseCatalog(): fetch a single merchant's catalog.
//   - pickCheapest(): local selection helper over a fetched catalog.
//   - pay(): the mandate-bound payment act (PAR -> authorize -> token
//     -> KB-JWT presentation -> the merchant leg), surfacing a single
//     discriminated `AgentPaymentOutcome`.
//   - resume(): one step of a request that waits for a human approval.
//   - requestBudget(): ask the human once for a budget (a standing,
//     bounded spend authority of this agent).
//   - buyCheapest(): browse + pick + pay in one call, the canonical
//     "agent buys the cheapest matching SKU" act.
//
// Every method returns a discriminated result (never throws for an
// expected protocol outcome such as a pending approval); only
// programming / bootstrap faults throw. This is the shape an agent
// loop wants: a tool call yields a structured outcome it can branch
// on, not an exception it must classify. No call waits for a human:
// an approval answers `approval_pending` with a resume token at once.

import {
  OID4PayClient,
  type BudgetGrantResult,
  type FailedResult,
  type PayArgs,
  type PayResult,
  type ResumeResult,
} from "./lib/oid4ac.js";
import {
  browseVerifiedMerchant,
  type VerifiedCatalogPage,
} from "./lib/catalogVerify.js";
import {
  listMerchants,
  type DiscoveryClientConfig,
  type DiscoveryMerchant,
  type ListMerchantsArgs,
  type SignedCatalog,
} from "./lib/discovery.js";
import {
  fetchCatalog,
  offerUrlFor,
  pickCheapest as pickCheapestItem,
  type Catalog,
  type CatalogItem,
} from "./lib/catalog.js";
import { ClassicalKeyError, publicJwkOnly } from "./lib/jwk.js";
import { OrderOfferError } from "./lib/orderOffer.js";
import { prepareOrderPayment } from "./lib/orderPayment.js";
import {
  DEFAULT_REDIRECT_URI,
  loadOrCreateKeys,
  readKeysStrict,
  readRegistration,
  writeRegistration,
  type KeySet,
} from "./server/state.js";

export class AgentNotRegisteredError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AgentNotRegisteredError";
  }
}

export interface AgentPaymentsClientConfig {
  /**
   * Authorization Server base URL. Defaults to the production AS
   * (`https://as.oid4pay.com`); a registered agent's persisted
   * `as_url` overrides this when present.
   */
  asUrl?: string;
  /**
   * The agent's client_id. When omitted, `fromAgentState` reads it
   * from the on-disk registration record.
   */
  clientId?: string;
  /**
   * The agent-as-holder key pair (DPoP + private_key_jwt). The DPoP
   * key (RFC 9449) and the private_key_jwt key (RFC 7523) MUST be
   * DISTINCT.
   */
  keys: KeySet;
  /**
   * Discovery service base URL override (defaults to
   * `https://discover.oid4pay.com`).
   */
  discoveryBaseUrl?: string;
  /**
   * The redirect URI the agent is registered with. Used as the PAR
   * `redirect_uri`. Defaults to the MCP local callback.
   */
  redirectUri?: string;
  /**
   * Inject a `fetch` implementation (tests / non-Node runtimes).
   */
  fetchImpl?: typeof fetch;
}

const DEFAULT_AS_URL = "https://as.oid4pay.com";

export interface PayLineItem {
  sku: string;
  qty: number;
  unitPriceMinor?: number;
  currency?: string;
}

/**
 * Order-bound payment (preferred): the agent fetches the merchant's
 * signed per-order offer, verifies it against the merchant's directory
 * JWKS and takes the merchant, amount, currency and lines from it.
 */
export interface AgentOrderPayArgs {
  /** The https URL of the merchant's signed per-order offer. */
  offerUrl: string;
  /**
   * The merchant's payment API base. Defaults to the
   * `payment_api_base` of the merchant's directory registration.
   */
  paymentApiBase?: string;
  /**
   * Extra OID4AC scope beyond the implicit `openid oid4ac:payment`.
   */
  extraScope?: string;
  /**
   * Request a specific consent mode from the AS. "scan" asks for a
   * human approval in the Wallet Portal: pay() then answers
   * `approval_pending` and the agent calls resume() later. Omitted =
   * "scan": an agent has no browser, so a payment outside an approved
   * budget always asks the human in the Wallet Portal. A payment inside
   * an approved budget needs no human either way.
   */
  consentModeHint?: "auto" | "scan";
}

export type AgentPayArgs = AgentOrderPayArgs;

/**
 * The single discriminated outcome of a payment act: exactly one of
 * `approval_pending`, `paid`, `processing`, `action_required`,
 * `failed`. An agent loop branches on `status` and never
 * has to catch an exception for an expected protocol result.
 *
 * - `approval_pending`: a human must approve; show `approve_url`, then
 *   call `resume(resume_token)`.
 * - `paid`: the merchant reports the settlement succeeded.
 * - `processing`: the settlement is not final yet.
 * - `action_required`: the card needs its holder.
 * - `failed`: refused or failed; `error` and, when the refusing party
 *   named one, `failure_code`.
 */
export type AgentPaymentOutcome = PayResult;

export interface BuyCheapestArgs {
  /** The merchant store URL (its catalog is at the well-known path). */
  storeUrl: string;
  /** Optional category filter applied to the catalog. */
  category?: string;
  /**
   * Hard spend ceiling in minor units. Applies to the catalog price
   * and to the total of the signed per-order offer.
   */
  maxAmountMinor: number;
  /** ISO 4217 currency the agent will pay in. */
  currency: string;
  /**
   * The merchant's payment API base. Defaults to the
   * `payment_api_base` of the merchant's directory registration.
   */
  paymentApiBase?: string;
  /** See {@link AgentOrderPayArgs.consentModeHint}. */
  consentModeHint?: "auto" | "scan";
}

/**
 * A budget the agent asks the human for once. Payments inside it then
 * get a single-payment mandate without a human step; anything outside
 * it steps up to the human.
 */
export interface AgentBudgetArgs {
  /** ISO 4217 code of the budget (e.g. "EUR"). */
  currency: string;
  /** Lifetime cap in minor units. */
  maxTotalMinor: number;
  /** Cap per payment in minor units; at most maxTotalMinor. */
  maxPerPaymentMinor: number;
  /** Unix time (seconds) the budget ends; at most 30 days ahead. */
  validUntil?: number;
  /** Budget lifetime in whole days (1 to 30); instead of validUntil. */
  validDays?: number;
  /** Merchant audiences (https origins) the budget may pay; absent = any. */
  payees?: string[];
  /** Cap on the number of payments. */
  maxPayments?: number;
  /** Shown to the human on the approval page; at most 80 characters. */
  label?: string;
  /** How the human approves. Defaults to "scan". */
  consentModeHint?: "scan" | "dashboard";
}

export type BuyCheapestOutcome =
  | { status: "no_match"; reason: string }
  | ({ chosen: CatalogItem } & AgentPaymentOutcome);

/**
 * Framework-agnostic OID4Pay agent-payments client.
 *
 * Construct via {@link AgentPaymentsClient.fromAgentState} for the
 * common case (the agent was paired by the MCP `register` CLI and its
 * keys + client_id live on disk), or pass an explicit
 * {@link AgentPaymentsClientConfig} for advanced / test wiring.
 */
export class AgentPaymentsClient {
  private readonly inner: OID4PayClient;
  private readonly discoveryConfig: DiscoveryClientConfig;
  private readonly redirectUri: string;
  private readonly fetchImpl: typeof fetch;

  private constructor(args: {
    inner: OID4PayClient;
    discoveryConfig: DiscoveryClientConfig;
    redirectUri: string;
    fetchImpl: typeof fetch;
  }) {
    this.inner = args.inner;
    this.discoveryConfig = args.discoveryConfig;
    this.redirectUri = args.redirectUri;
    this.fetchImpl = args.fetchImpl;
  }

  /**
   * Bootstrap from the on-disk agent-as-holder state the MCP
   * `register` CLI or {@link registerAgentForUser} persisted. Reads the
   * DPoP + private_key_jwt keys and the registration record (client_id,
   * as_url, redirect URIs) from `storeDir`, which defaults to the MCP
   * data directory. A builder that acts for many end users passes the
   * store directory of the end user it acts for.
   *
   * @throws AgentNotRegisteredError if no registration record exists
   *   (the agent has not been paired with a Wallet Portal setup
   *   token yet). The caller should surface a "run `oid4pay-mcp
   *   register --setup-token ...` first" message to the operator.
   * @throws ClassicalKeyError if the store holds an Ed25519 or P-256
   *   key. Its message names the key file and tells the operator to
   *   generate new keys and register the agent again; nothing is
   *   converted.
   */
  static async fromAgentState(
    overrides?: Partial<AgentPaymentsClientConfig> & { storeDir?: string },
  ): Promise<AgentPaymentsClient> {
    const { storeDir, ...configOverrides } = overrides ?? {};
    const registration = await readRegistration(storeDir);
    if (registration === undefined) {
      throw new AgentNotRegisteredError(
        "OID4Pay agent is not registered: no registration record on disk. " +
          "Pair the agent first with `oid4pay-mcp register --setup-token <code>` " +
          "using a setup token issued by the Wallet Portal.",
      );
    }
    let keys: KeySet;
    try {
      keys = await readKeysStrict(storeDir);
    } catch (err) {
      // A classical key is not "missing": say exactly what to do.
      if (err instanceof ClassicalKeyError) {
        throw err;
      }
      throw new AgentNotRegisteredError(
        "OID4Pay agent registration record exists but the on-disk key " +
          "pair is missing or unreadable; re-run `oid4pay-mcp register`.",
      );
    }
    const registeredRedirectUri = registration.redirect_uris?.[0];
    return AgentPaymentsClient.fromConfig({
      asUrl: registration.as_url,
      clientId: registration.client_id,
      keys,
      ...(registeredRedirectUri !== undefined
        ? { redirectUri: registeredRedirectUri }
        : {}),
      ...configOverrides,
    });
  }

  /**
   * Construct from an explicit config (advanced wiring, tests, or a
   * non-MCP key store). Most integrators want
   * {@link fromAgentState} instead.
   */
  static fromConfig(config: AgentPaymentsClientConfig): AgentPaymentsClient {
    const fetchImpl = config.fetchImpl ?? globalThis.fetch;
    const inner = new OID4PayClient({
      asUrl: config.asUrl ?? DEFAULT_AS_URL,
      ...(config.clientId !== undefined ? { clientId: config.clientId } : {}),
      dpopKey: config.keys.dpopKey,
      clientAssertionKey: config.keys.clientAssertionKey,
      fetchImpl,
    });
    const discoveryConfig: DiscoveryClientConfig = {
      ...(config.discoveryBaseUrl !== undefined
        ? { baseUrl: config.discoveryBaseUrl }
        : {}),
      fetchImpl,
    };
    return new AgentPaymentsClient({
      inner,
      discoveryConfig,
      redirectUri: config.redirectUri ?? DEFAULT_REDIRECT_URI,
      fetchImpl,
    });
  }

  /** The registered client_id, if known. */
  get clientId(): string | undefined {
    return this.inner.getClientId();
  }

  /**
   * One-shot pairing: register this agent with the AS using a setup
   * token the principal issued from the Wallet Portal, and persist
   * the resulting client_id so subsequent process starts can
   * `fromAgentState`. This is the SDK-level equivalent of the MCP
   * `register` CLI; it does NOT mint tokens (RFC 7591 DCR only).
   */
  async register(args: {
    setupToken: string;
    keys: KeySet;
    clientName?: string;
    redirectUri?: string;
  }): Promise<{ clientId: string }> {
    const reg = await this.inner.register({
      setupToken: args.setupToken,
      redirectUris: [args.redirectUri ?? this.redirectUri],
      ...(args.clientName !== undefined ? { clientName: args.clientName } : {}),
      dpopPublicJwk: publicJwkOnly(args.keys.dpopKey),
      clientAssertionPublicJwk: publicJwkOnly(args.keys.clientAssertionKey),
    });
    await writeRegistration({
      client_id: reg.client_id,
      as_url: this.inner.asUrl,
      registered_at: Math.floor(Date.now() / 1000),
      redirect_uris: [args.redirectUri ?? this.redirectUri],
    });
    return { clientId: reg.client_id };
  }

  /**
   * List verified merchants on the OID4Pay directory. Thin proxy over
   * the directory `GET /merchants`; the agent uses this to choose
   * where to shop.
   */
  async discoverMerchants(
    filters: ListMerchantsArgs = {},
  ): Promise<DiscoveryMerchant[]> {
    const resp = await listMerchants(filters, this.discoveryConfig);
    return resp.merchants;
  }

  /**
   * Fetch a single merchant's signed catalog via the directory proxy and
   * verify its ML-DSA-65 signature against the JWKS of the merchant's
   * verified directory registration. Throws `UnverifiedCatalogError`
   * (re-exported from the discovery module) when the catalog body is not
   * signed, and `CatalogVerificationError` or `OrderOfferError` when the
   * signature, the merchant or the catalog URL does not check out, so an
   * agent never feeds an unverified catalog into a payment decision.
   */
  async browseMerchantCatalog(merchantId: string): Promise<VerifiedCatalogPage> {
    return browseVerifiedMerchant(merchantId, this.discoveryConfig);
  }

  /**
   * Fetch a merchant store's own catalog directly from its
   * well-known path (used by {@link buyCheapest}; the directory proxy
   * is preferred for discovery, this for a known store URL).
   */
  async fetchStoreCatalog(storeUrl: string): Promise<Catalog> {
    return fetchCatalog({ storeUrl, fetchImpl: this.fetchImpl });
  }

  /**
   * Local helper: pick the cheapest in-stock item from a fetched
   * catalog under a price cap / category filter. Pure function; no
   * network.
   */
  pickCheapest(
    catalog: Catalog,
    opts: { category?: string; maxAmountMinor?: number; currency?: string } = {},
  ): CatalogItem | undefined {
    return pickCheapestItem({
      catalog,
      ...(opts.category !== undefined ? { category: opts.category } : {}),
      ...(opts.maxAmountMinor !== undefined
        ? { maxAmountMinor: opts.maxAmountMinor }
        : {}),
      ...(opts.currency !== undefined ? { currency: opts.currency } : {}),
    });
  }

  /**
   * The mandate-bound payment act. Drives PAR -> authorize -> token
   * -> KB-JWT presentation -> the merchant leg via the existing
   * `OID4PayClient` and answers with one {@link AgentPaymentOutcome}.
   *
   * The payment is order-bound: the merchant-signed offer at `offerUrl`
   * decides the merchant, amount, currency and lines.
   *
   * The OID4AC `authorization_details` is built here so the integrator
   * never hand-writes the wire object.
   */
  async pay(args: AgentPayArgs): Promise<AgentPaymentOutcome> {
    if (this.clientId === undefined) {
      throw new AgentNotRegisteredError(
        "AgentPaymentsClient.pay: no client_id; call register() or " +
          "construct via fromAgentState() after pairing.",
      );
    }
    try {
      return await this.inner.pay(await this.orderPayArgs(args));
    } catch (err) {
      return failureOf(err);
    }
  }

  /**
   * One step of a payment that answered `approval_pending`: checks the
   * approval once (no waiting) and, after the human approved, finishes
   * the payment. Answers `approval_pending` again while the human has
   * not decided. The resume token is local to this process.
   */
  async resume(resumeToken: string): Promise<ResumeResult> {
    try {
      return await this.inner.resume(resumeToken);
    } catch (err) {
      return failureOf(err);
    }
  }

  /**
   * Ask the human once for a budget. The rules are checked before
   * anything is sent (integer amounts, 0 < per-payment cap <= total,
   * at most 30 days, at most 20 payees as https origins, label at most
   * 80 characters); a broken rule answers `failed`
   * (`invalid_authorization_details`). A budget always needs a human,
   * so the usual answer is `approval_pending`; `resume()` answers
   * `granted` with the `grant_id` once the human approved.
   */
  async requestBudget(args: AgentBudgetArgs): Promise<BudgetGrantResult> {
    if (this.clientId === undefined) {
      throw new AgentNotRegisteredError(
        "AgentPaymentsClient.requestBudget: no client_id; call register() or " +
          "construct via fromAgentState() after pairing.",
      );
    }
    try {
      return await this.inner.requestBudgetGrant({
        ...args,
        redirectUri: this.redirectUri,
      });
    } catch (err) {
      return failureOf(err);
    }
  }

  /**
   * Browse a store, pick the cheapest matching SKU under a cap, and
   * pay for that item's signed per-order offer: the canonical
   * agentic-commerce act. Returns either `no_match` (nothing in the
   * catalog satisfied the filter) or the chosen item alongside the
   * {@link AgentPaymentOutcome}.
   */
  async buyCheapest(args: BuyCheapestArgs): Promise<BuyCheapestOutcome> {
    const catalog = await this.fetchStoreCatalog(args.storeUrl);
    const chosen = this.pickCheapest(catalog, {
      ...(args.category !== undefined ? { category: args.category } : {}),
      maxAmountMinor: args.maxAmountMinor,
      currency: args.currency,
    });
    if (chosen === undefined) {
      return {
        status: "no_match",
        reason:
          "no in-stock catalog item matched the category / currency / " +
          "price-cap filter",
      };
    }
    if (this.clientId === undefined) {
      throw new AgentNotRegisteredError(
        "AgentPaymentsClient.buyCheapest: no client_id; call register() or " +
          "construct via fromAgentState() after pairing.",
      );
    }
    if (chosen.offer_url === undefined || chosen.offer_url.length === 0) {
      return {
        chosen,
        ...failed(
          "offer_missing",
          `catalog item ${chosen.sku} carries no offer_url, so there is no signed per-order offer to pay`,
        ),
      };
    }
    try {
      const payArgs = await this.orderPayArgs({
        offerUrl: offerUrlFor(chosen.offer_url, args.storeUrl),
        ...(args.paymentApiBase !== undefined
          ? { paymentApiBase: args.paymentApiBase }
          : {}),
        ...(args.consentModeHint !== undefined
          ? { consentModeHint: args.consentModeHint }
          : {}),
      });
      const mismatch = offerMismatch(payArgs, chosen, args);
      if (mismatch !== undefined) {
        return { chosen, ...failed("offer_mismatch", mismatch) };
      }
      return { chosen, ...(await this.inner.pay(payArgs)) };
    } catch (err) {
      return { chosen, ...failureOf(err) };
    }
  }

  // Fetch and verify the signed per-order offer and build the payment
  // arguments from it.
  private async orderPayArgs(args: AgentOrderPayArgs): Promise<PayArgs> {
    const prepared = await prepareOrderPayment({
      offerUrl: args.offerUrl,
      redirectUri: this.redirectUri,
      scope:
        args.extraScope !== undefined && args.extraScope.length > 0
          ? `openid oid4ac:payment ${args.extraScope}`
          : "openid oid4ac:payment",
      paymentApiBase: args.paymentApiBase,
      fetchImpl: this.fetchImpl,
      discovery: this.discoveryConfig,
    });
    const entry = prepared.payArgs.authorizationDetails[0];
    if (entry !== undefined) {
      entry["consent_mode_hint"] = args.consentModeHint ?? "scan";
    }
    return prepared.payArgs;
  }
}

function failed(code: string, description: string): FailedResult {
  return { status: "failed", error: { code, description } };
}

// The inner client throws only on transport / unexpected wire faults
// and the offer fetch throws a coded OrderOfferError; map both to a
// `failed` outcome so an agent loop can branch uniformly instead of
// crashing.
function failureOf(err: unknown): FailedResult {
  if (err instanceof OrderOfferError) {
    return failed(err.code, err.message);
  }
  return failed("transport_error", (err as Error).message);
}

// The signed offer, not the catalog, decides what is bought. Refuse an
// offer for another item, in another currency, or over the cap.
function offerMismatch(
  payArgs: PayArgs,
  chosen: CatalogItem,
  args: BuyCheapestArgs,
): string | undefined {
  if (!payArgs.lineItems.some((line) => line.sku === chosen.sku)) {
    return `the signed offer does not contain the chosen item ${chosen.sku}`;
  }
  if (payArgs.currency !== args.currency.toUpperCase()) {
    return `the signed offer is in ${String(payArgs.currency)}, not ${args.currency}`;
  }
  if ((payArgs.amountMinor ?? Number.POSITIVE_INFINITY) > args.maxAmountMinor) {
    return `the signed offer totals ${String(payArgs.amountMinor)}, over the cap ${args.maxAmountMinor}`;
  }
  return undefined;
}

export type {
  Catalog,
  CatalogItem,
  DiscoveryMerchant,
  ListMerchantsArgs,
  SignedCatalog,
  KeySet,
};

// Load-or-create key bootstrap re-exported so a first-run pairing
// flow can mint the agent-as-holder keys without reaching into the
// server/state module path directly.
export { loadOrCreateKeys };

// Builder onboarding: one agent client per end user.
export { registerAgentForUser } from "./onboarding.js";
export type {
  RegisterAgentForUserArgs,
  RegisteredAgent,
} from "./onboarding.js";
