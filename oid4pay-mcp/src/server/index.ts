// OID4Pay MCP server.
//
// Exposes the payment, discovery, wallet management, DSAR and
// payment-history tools. The payment tools pay only a merchant-signed
// per-order offer (offer_url, an oid4ac://pay URI, or the cheapest item of
// a store catalog): the merchant, amount and lines come from the signed
// offer, never from tool input.
//
// Core:
//   - agent_register: RFC 7591 DCR; persists the resulting client_id.
//   - agent_payment_initiate: pay one signed per-order offer.
//   - agent_pay_uri: order-bound payment from an oid4ac://pay URI.
//   - agent_payment_resume: one step of a payment or budget request that
//     waits for a human approval.
//   - agent_budget_request: ask the human once for a budget (a standing,
//     bounded spend authority of this agent).
//   - agent_buy_cheapest_from_store: catalog scan + order-bound payment.
//
// The payment tools never wait for a human: when the AS asks for an
// approval they answer `approval_pending` with a resume token at once.
//
// Discovery:
//   - discovery_list_merchants
//   - agent_browse_merchant: signature-verified catalog preview
//
// Wallet management:
//   - agent_wallet_register: DCR with display metadata for the
//     Wallet Portal agents list.
//   - agent_wallet_list_agents: GET /wallet/agents; requires
//     `wallet:read` scope on the AT.
//   - agent_wallet_revoke_agent: cascade-revoke; requires
//     `wallet:write` scope on the AT.
//
// Privacy / DSAR (GDPR Articles 15 + 20):
//   - agent_dsar_initiate: Article 15 access dump or Article 20
//     portability export on behalf of the principal. Refuses
//     agent-only tokens; the AS expects a wallet-session JWT-AT.
//
// Payment history:
//   - agent_payment_history: GET /wallet/payment-history scoped to the
//     authenticated principal. The AS reads its own audit chain and
//     projects succeeded (and optionally disputed) payments into a row
//     shape suitable for direct rendering in a chat-style agent UI.
//     Refuses agent-only tokens; AS-side IDOR defence ensures the
//     agent cannot read another principal's payments.
//
// The Authorization Server is never a tool input. Every tool talks to the
// AS recorded at registration; a first registration through a tool uses
// the AS the operator configured (the `serve --as-url` flag or
// OID4PAY_AS_URL), and a tool never replaces an existing registration.
//
// Transport: stdio (Claude Desktop, IDE MCP clients).

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { readFileSync } from "node:fs";

import { z } from "zod";

import { fetchCatalog, offerUrlFor, pickCheapest } from "../lib/catalog.js";
import {
  browseVerifiedMerchant,
  CatalogVerificationError,
} from "../lib/catalogVerify.js";
import {
  listMerchants,
  UnverifiedCatalogError,
  type DiscoveryClientConfig,
} from "../lib/discovery.js";
import {
  OID4PayClient,
  type FailedResult,
  type PayArgs,
} from "../lib/oid4ac.js";
import { publicJwkOnly } from "../lib/jwk.js";
import { requireHttps } from "../lib/netGuard.js";
import { OrderOfferError, parsePayUri } from "../lib/orderOffer.js";
import { prepareOrderPayment } from "../lib/orderPayment.js";
import {
  AgentTokenRefusedError,
  AuditChainAgentTokenRefusedError,
  AuditChainPrincipalMismatchError,
  AuditChainRateLimitedError,
  DsarRateLimitedError,
  InsufficientScopeError,
  PAYMENT_HISTORY_LIMIT_MAX,
  WalletApiError,
  WalletClient,
  type AuditChainRange,
  type WalletClientConfig,
} from "../lib/wallet.js";
import { registerAgentForUser } from "../onboarding.js";
import {
  DEFAULT_AS_URL,
  DEFAULT_REDIRECT_URI,
  dataDir,
  loadOrCreateKeys,
  readKeysStrict,
  readRegistration,
  writeRegistration,
} from "./state.js";

const PACKAGE_NAME = "oid4pay-mcp";
const PACKAGE_VERSION = readPackageVersion();

// The version the server reports is the one in package.json, which sits two
// directories above both src/server and dist/server.
function readPackageVersion(): string {
  const pkgUrl = new URL("../../package.json", import.meta.url);
  const pkg = JSON.parse(readFileSync(pkgUrl, "utf8")) as { version: string };
  return pkg.version;
}

// Tool annotations (MCP). Tools that pay, register, revoke or otherwise
// change state are destructive and reach the open world; browse and list
// tools only read.
const DESTRUCTIVE = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: true,
} as const;
const READ_ONLY = {
  readOnlyHint: true,
  openWorldHint: true,
} as const;

const AgentRegisterInput = {
  setup_token: z
    .string()
    .min(1)
    .describe("One-shot setup token issued by the Wallet Portal."),
  redirect_uris: z
    .array(z.string().url())
    .min(1)
    .describe("Redirect URIs the agent will use after consent flows."),
  client_name: z.string().optional().describe("Human-readable agent label."),
};

const AgentPaymentInitiateInput = {
  offer_url: z
    .string()
    .url()
    .describe(
      "The https URL of the merchant's signed per-order offer. The agent fetches it, verifies the merchant's RFC 9421 signature against the JWKS in the OID4Pay directory, and takes the merchant, amount, currency, line items and offer digest from the signed body. The nonce and the payment are bound to the offer's order.",
    ),
  payment_api_base: z
    .string()
    .url()
    .optional()
    .describe(
      "The merchant's payment API base (endpoints {base}/oid4ac/nonce and {base}/oid4ac/payment). Defaults to the payment_api_base in the merchant's directory registration; a value on another origin than that registration is refused.",
    ),
  // The merchant payment endpoint (/v1/oid4ac/payment) gates the bearer on
  // the oid4ac:payment scope, so the access token minted for the merchant
  // leg must carry it. payment:initiate alone is rejected with
  // insufficient_scope at settlement.
  scope: z.string().default("openid oid4ac:payment"),
  redirect_uri: z.string().url(),
  consent_mode_hint: z.enum(["auto", "dashboard", "scan"]).optional(),
};

const AgentPayUriInput = {
  uri: z
    .string()
    .min(1)
    .describe(
      "The oid4ac://pay?offer_url=...&offer_id=...&amount=...&currency=...&merchant=...&nonce=... URI the merchant shows. The parameters are hints: the signed offer decides.",
    ),
  payment_api_base: z
    .string()
    .url()
    .optional()
    .describe(
      "The merchant's payment API base. Defaults to the payment_api_base in the merchant's directory registration; a value on another origin than that registration is refused.",
    ),
  scope: z.string().default("openid oid4ac:payment"),
  redirect_uri: z.string().url(),
};

const AgentPaymentResumeInput = {
  resume_token: z
    .string()
    .min(1)
    .describe("The resume_token of an approval_pending result."),
};

const AgentBudgetRequestInput = {
  currency: z
    .string()
    .length(3)
    .describe("ISO 4217 code of the budget, for example EUR."),
  max_total_minor: z
    .number()
    .int()
    .positive()
    .describe("Lifetime cap of the budget in minor units."),
  max_per_payment_minor: z
    .number()
    .int()
    .positive()
    .describe("Cap per payment in minor units; at most max_total_minor."),
  valid_until: z
    .number()
    .int()
    .positive()
    .optional()
    .describe(
      "Unix time (seconds) the budget ends, at most 30 days ahead. Give valid_until or valid_days.",
    ),
  valid_days: z
    .number()
    .int()
    .min(1)
    .max(30)
    .optional()
    .describe("Budget lifetime in days, 1 to 30. Give valid_until or valid_days."),
  payees: z
    .array(z.string())
    .min(1)
    .max(20)
    .optional()
    .describe(
      "Merchant audiences (https origins such as https://shop.example.com) the budget may pay; leave out for any payee.",
    ),
  max_payments: z
    .number()
    .int()
    .positive()
    .optional()
    .describe("Cap on the number of payments in the budget."),
  label: z
    .string()
    .optional()
    .describe("Shown to the human on the approval page; at most 80 characters."),
  redirect_uri: z
    .string()
    .url()
    .optional()
    .describe(
      `Redirect URI the agent registered with. Defaults to the first registered redirect URI, else ${DEFAULT_REDIRECT_URI}.`,
    ),
};

const AgentBuyCheapestInput = {
  store_url: z.string().url(),
  max_amount_minor: z
    .number()
    .int()
    .min(1)
    .describe(
      "Spend cap in minor units. Applies to the catalog price and to the total of the signed per-order offer.",
    ),
  currency: z.string().length(3).default("EUR"),
  category: z.string().optional(),
  ships_to_country: z.string().optional(),
  payment_api_base: z
    .string()
    .url()
    .optional()
    .describe(
      "The merchant's payment API base. Defaults to the payment_api_base in the merchant's directory registration; a value on another origin than that registration is refused.",
    ),
  redirect_uri: z.string().url(),
};

const DiscoveryListMerchantsInput = {
  country: z
    .string()
    .length(2)
    .optional()
    .describe("Optional ISO 3166-1 alpha-2 country filter (for example, NL)."),
  currency: z
    .string()
    .length(3)
    .optional()
    .describe("Optional ISO 4217 currency filter (for example, EUR)."),
  rail: z
    .string()
    .optional()
    .describe("Optional accepted-rail filter (card, ideal, sepa_debit, ...)."),
  q: z
    .string()
    .optional()
    .describe("Optional free-text search against the merchant business name."),
  page: z.number().int().min(1).optional(),
  page_size: z.number().int().min(1).max(100).optional(),
};

const AgentBrowseMerchantInput = {
  merchant_id: z
    .string()
    .min(1)
    .describe(
      "Discovery merchant id (the `id` field on /merchants list rows).",
    ),
};

const AgentWalletRegisterInput = {
  setup_token: z
    .string()
    .min(1)
    .describe("One-shot setup token issued by the Wallet Portal QR scan."),
  redirect_uris: z
    .array(z.string().url())
    .min(1)
    .describe("Redirect URIs the agent will use after consent flows."),
  client_name: z
    .string()
    .min(1)
    .describe(
      "Human-readable agent label rendered in the Wallet Portal agents list.",
    ),
  purpose: z
    .string()
    .min(1)
    .describe(
      "Short description of what the agent is intended to do; surfaced to the principal in the Wallet Portal agents list.",
    ),
  scope: z
    .string()
    .default("wallet:read wallet:write")
    .describe(
      "Space-delimited scope set the new client should be allowed to request. Defaults to wallet:read wallet:write so the agent can immediately list and revoke peers.",
    ),
};

const AgentWalletListAgentsInput = {
  resource: z
    .string()
    .url()
    .optional()
    .describe(
      "RFC 8707 resource indicator. Defaults to the registered Authorization Server, which is the only value accepted: wallet management tokens are bound to the AS itself.",
    ),
  redirect_uri: z.string().url(),
};

const AgentWalletRevokeAgentInput = {
  agent_client_id: z
    .string()
    .min(1)
    .describe("client_id of the agent to revoke."),
  resource: z
    .string()
    .url()
    .optional()
    .describe(
      "RFC 8707 resource indicator. Defaults to the registered Authorization Server, which is the only value accepted: wallet management tokens are bound to the AS itself.",
    ),
  redirect_uri: z.string().url(),
};

const AgentDsarInitiateInput = {
  right: z
    .enum(["access", "portability"])
    .describe(
      "GDPR Article 15 (access) or Article 20 (portability). Article 15 dumps deliver asynchronously to the principal's verified email; Article 20 dumps stream synchronously as JSON.",
    ),
  principal_token: z
    .string()
    .min(1)
    .describe(
      "The principal's wallet-session JWT-AT (a bearer credential for their whole wallet, not a mandate). It is sent to the AS and passes through the model context; pass it only when the human gave it to you for this request. Agent-only JWT-ATs are refused (DSAR requires a wallet-session principal).",
    ),
  delivery_preference: z
    .enum(["email", "synchronous_json"])
    .default("email")
    .describe(
      "Forwarded to the AS verbatim; reserved for future tunable delivery channels (the AS today always emails Article 15 dumps and always returns Article 20 dumps as synchronous JSON).",
    ),
};

const AgentPaymentHistoryInput = {
  principal_token: z
    .string()
    .min(1)
    .describe(
      "The wallet-session JWT-AT the principal authorized the agent to present as proof of consent for the payment-history query. The AS resolves the principal_id from this bearer and filters the audit chain to that principal (IDOR-safe; an agent cannot query another principal's payments). Agent-only JWT-ATs are refused.",
    ),
  from_iso: z
    .string()
    .datetime()
    .optional()
    .describe(
      "Optional RFC 3339 lower bound on the entry timestamp (inclusive). Pagination: set this to one millisecond past the last returned `processed_at_iso` to fetch older payments.",
    ),
  to_iso: z
    .string()
    .datetime()
    .optional()
    .describe(
      "Optional RFC 3339 upper bound on the entry timestamp (inclusive). Omitting widens the window to the current chain head.",
    ),
  include_disputed: z
    .boolean()
    .default(true)
    .describe(
      "When true (default), the response includes both succeeded and disputed payments. When false, only succeeded payments are included.",
    ),
  limit: z
    .number()
    .int()
    .min(1)
    .max(PAYMENT_HISTORY_LIMIT_MAX)
    .default(50)
    .describe(
      `Hard cap on the result count (server enforces ${PAYMENT_HISTORY_LIMIT_MAX} max).`,
    ),
};

/**
 * Build the DiscoveryClientConfig the discovery tools hand to the
 * discovery library. The base URL is read from the
 * `OID4PAY_DISCOVERY_URL` environment variable so operators can
 * point the MCP at another discovery host without rebuilding;
 * defaults to the production URL when the env var is absent.
 */
function discoveryConfig(): DiscoveryClientConfig {
  const baseUrl = process.env.OID4PAY_DISCOVERY_URL;
  if (baseUrl !== undefined && baseUrl.length > 0) {
    return { baseUrl };
  }
  return {};
}

export interface ServerOptions {
  /**
   * The Authorization Server a first registration through a tool uses
   * (the `serve --as-url` flag). Falls back to OID4PAY_AS_URL, then to the
   * hosted AS. A tool input never names it.
   */
  asUrl?: string;
}

// The AS a first registration through a tool goes to. It comes from the
// operator (flag or environment), never from tool input.
function registrationAsUrl(options: ServerOptions): string {
  const fromEnv = process.env.OID4PAY_AS_URL;
  const chosen =
    options.asUrl !== undefined && options.asUrl.length > 0
      ? options.asUrl
      : fromEnv !== undefined && fromEnv.length > 0
        ? fromEnv
        : DEFAULT_AS_URL;
  requireHttps(chosen, "the Authorization Server URL");
  return chosen;
}

function alreadyRegisteredMessage(tool: string, clientId: string): string {
  return (
    `${tool} refused: this agent is already registered (client_id ${clientId}). ` +
    "A tool never replaces a registration, so a prompt injection cannot repoint the agent at another Authorization Server. " +
    "To register again, the human runs `oid4pay-mcp register --setup-token <code>` in a terminal."
  );
}

// Two tool calls must not both pass the "not registered yet" check.
let registrationInFlight = false;

async function withFirstRegistration(
  tool: string,
  run: () => Promise<ReturnType<typeof asTextResult>>,
): Promise<ReturnType<typeof asTextResult> | ReturnType<typeof errorResult>> {
  if (registrationInFlight) {
    return errorResult(`${tool} refused: a registration is already in progress`);
  }
  registrationInFlight = true;
  try {
    const existing = await readRegistration();
    if (existing !== undefined) {
      return errorResult(alreadyRegisteredMessage(tool, existing.client_id));
    }
    return await run();
  } catch (err) {
    return errorResult(`${tool} failed: ${(err as Error).message}`);
  } finally {
    registrationInFlight = false;
  }
}

function asTextResult(payload: unknown): {
  content: Array<{ type: "text"; text: string }>;
  structuredContent: Record<string, unknown>;
} {
  const text =
    typeof payload === "string" ? payload : JSON.stringify(payload, null, 2);
  const structured: Record<string, unknown> =
    payload !== null && typeof payload === "object" && !Array.isArray(payload)
      ? (payload as Record<string, unknown>)
      : { value: payload };
  return {
    content: [{ type: "text", text }],
    structuredContent: structured,
  };
}

function errorResult(message: string): {
  content: Array<{ type: "text"; text: string }>;
  isError: true;
} {
  return {
    content: [{ type: "text", text: message }],
    isError: true,
  };
}

// Run a payment step whose outcome must be a payment result. The client
// answers every refusal as `failed`; a transport fault (network, 5xx,
// malformed answer) that it throws is reported as `failed` too, so the
// caller always gets one result status.
async function runPayment<T>(run: () => Promise<T>): Promise<T | FailedResult> {
  try {
    return await run();
  } catch (err) {
    return {
      status: "failed",
      error: {
        code: "transport_error",
        description: (err as Error).message,
      },
    };
  }
}

// The result statuses every payment tool documents in its description.
const RESULT_STATUSES_DOC =
  "Never waits for a human. Returns one status: approval_pending (show approve_url to the human, then call agent_payment_resume with resume_token), paid (the merchant reports the settlement succeeded), processing (not final yet), action_required (the card needs its holder), failed (error, and failure_code when the refusing party named one)";
const ORDER_PAYMENT_RESULT_DOC = `${RESULT_STATUSES_DOC}.`;

// Build a fresh MCP server with every tool wired. The server can
// be tested in-process (Mcp.connect with an InMemoryTransport) or run
// over stdio in production.
export function buildServer(options: ServerOptions = {}): McpServer {
  const server = new McpServer({
    name: PACKAGE_NAME,
    version: PACKAGE_VERSION,
  });

  server.registerTool(
    "agent_register",
    {
      title: "Register the agent with the OID4Pay AS",
      description:
        "First-time pairing only. Generates or loads the agent's DPoP and private_key_jwt keypairs, then calls /oauth/register on the Authorization Server the operator configured (the serve --as-url flag or OID4PAY_AS_URL; the tool cannot name one) with the supplied setup_token. Persists the resulting client_id to client.json in the data directory: $OID4PAY_MCP_DATA_DIR when set, else ~/.local/share/oid4pay-mcp. Refuses when the agent is already registered: to register again the human runs `oid4pay-mcp register` in a terminal.",
      inputSchema: AgentRegisterInput,
      annotations: DESTRUCTIVE,
    },
    async (args) =>
      withFirstRegistration("agent_register", async () => {
        const asUrl = registrationAsUrl(options);
        const reg = await registerAgentForUser({
          setupToken: args.setup_token,
          asUrl,
          storeDir: dataDir(),
          redirectUris: args.redirect_uris,
          ...(args.client_name !== undefined ? { clientName: args.client_name } : {}),
          ...(oid4ayFetchOverride !== null
            ? { fetchImpl: oid4ayFetchOverride }
            : {}),
        });
        return asTextResult({
          ok: true,
          client_id: reg.clientId,
          as_url: asUrl,
        });
      }),
  );

  server.registerTool(
    "agent_payment_initiate",
    {
      title: "Initiate an OID4AC payment",
      description:
        "Pays one merchant-signed per-order offer through the OID4AC flow: fetches offer_url, verifies the merchant's signature against its directory JWKS, then PAR, authorize, token and the merchant leg. The merchant, amount, currency and line items come from the signed offer; none of them is an input. " +
        ORDER_PAYMENT_RESULT_DOC,
      inputSchema: AgentPaymentInitiateInput,
      annotations: DESTRUCTIVE,
    },
    async (args) => {
      let client: OID4PayClient;
      let payArgs: PayArgs;
      let context: Record<string, unknown>;
      try {
        client = await loadConfiguredClient();
        const prepared = await prepareOrderPayment({
          offerUrl: args.offer_url,
          redirectUri: args.redirect_uri,
          scope: args.scope,
          paymentApiBase: args.payment_api_base,
          discovery: discoveryConfig(),
        });
        if (args.consent_mode_hint !== undefined) {
          (prepared.payArgs.authorizationDetails[0] as Record<string, unknown>)[
            "consent_mode_hint"
          ] = args.consent_mode_hint;
        }
        payArgs = prepared.payArgs;
        context = {
          offer_id: prepared.fetched.offer.offer_id,
          offer_digest: prepared.fetched.offerDigest,
        };
      } catch (err) {
        return errorResult(
          `agent_payment_initiate failed: ${(err as Error).message}`,
        );
      }
      const result = await runPayment(() => client.pay(payArgs));
      return asTextResult({ ...context, ...result });
    },
  );

  server.registerTool(
    "agent_pay_uri",
    {
      title: "Pay an order from an oid4ac://pay URI",
      description:
        "Runs an order-bound payment from the oid4ac://pay URI a merchant shows (QR or link). Fetches the per-order offer, verifies its signature against the merchant's directory JWKS, refuses when the URI hints differ from the signed offer, then drives PAR, authorize, token, merchant nonce and the payment bound to that order. " +
        ORDER_PAYMENT_RESULT_DOC,
      inputSchema: AgentPayUriInput,
      annotations: DESTRUCTIVE,
    },
    async (args) => {
      let client: OID4PayClient;
      let payArgs: PayArgs;
      let context: Record<string, unknown>;
      try {
        const uri = parsePayUri(args.uri);
        client = await loadConfiguredClient();
        const prepared = await prepareOrderPayment({
          offerUrl: uri.offerUrl,
          redirectUri: args.redirect_uri,
          scope: args.scope,
          expect: uri,
          paymentApiBase: args.payment_api_base,
          discovery: discoveryConfig(),
        });
        payArgs = prepared.payArgs;
        context = {
          offer_id: prepared.fetched.offer.offer_id,
          offer_digest: prepared.fetched.offerDigest,
        };
      } catch (err) {
        return errorResult(`agent_pay_uri failed: ${(err as Error).message}`);
      }
      const result = await runPayment(() => client.pay(payArgs));
      return asTextResult({ ...context, ...result });
    },
  );

  server.registerTool(
    "agent_payment_resume",
    {
      title: "Resume a payment that waits for a human approval",
      description:
        "Checks once, without waiting, whether the human approved a request that answered approval_pending, and continues it. Pass the resume_token of that result. Answers approval_pending again (same resume_token) while the human has not decided; after the decision it answers like the call that started it: paid, processing, action_required or failed for a payment, granted (grant_id and the budget) or failed for agent_budget_request. A resume_token is local to this MCP server process and expires with the pending approval (expires_in: the seconds the AS gives the human, 900 when the AS does not say).",
      inputSchema: AgentPaymentResumeInput,
      annotations: DESTRUCTIVE,
    },
    async (args) => {
      const result = await runPayment(() =>
        OID4PayClient.resumeApproval(
          args.resume_token,
          oid4ayFetchOverride !== null ? { fetchImpl: oid4ayFetchOverride } : {},
        ),
      );
      return asTextResult(result);
    },
  );

  server.registerTool(
    "agent_budget_request",
    {
      title: "Ask the human once for a payment budget",
      description:
        "Asks the human to approve a budget once: a standing, bounded spend authority of this agent (an oid4pay_budget_grant_v1 authorization request). Payments inside the budget then get their mandate without a human step; anything outside it steps up to the human. The request is checked before it is sent: integer amounts, 0 < max_per_payment_minor <= max_total_minor, valid_until at most 30 days ahead (or valid_days 1 to 30), at most 20 payees given as https origins, label at most 80 characters. Never waits for a human. Returns one status: approval_pending (show approve_url to the human, then call agent_payment_resume with resume_token; that answers granted with grant_id, currency, max_total_minor, max_per_payment_minor, valid_until, payees, max_payments and label once approved) or failed (error, and failure_code when the AS named one, for example invalid_authorization_details).",
      inputSchema: AgentBudgetRequestInput,
      annotations: DESTRUCTIVE,
    },
    async (args) => {
      let client: OID4PayClient;
      let redirectUri: string;
      try {
        client = await loadConfiguredClient();
        redirectUri =
          args.redirect_uri ??
          (await readRegistration())?.redirect_uris?.[0] ??
          DEFAULT_REDIRECT_URI;
      } catch (err) {
        return errorResult(
          `agent_budget_request failed: ${(err as Error).message}`,
        );
      }
      const result = await runPayment(() =>
        client.requestBudgetGrant({
          redirectUri,
          currency: args.currency,
          maxTotalMinor: args.max_total_minor,
          maxPerPaymentMinor: args.max_per_payment_minor,
          ...(args.valid_until !== undefined
            ? { validUntil: args.valid_until }
            : {}),
          ...(args.valid_days !== undefined ? { validDays: args.valid_days } : {}),
          ...(args.payees !== undefined ? { payees: args.payees } : {}),
          ...(args.max_payments !== undefined
            ? { maxPayments: args.max_payments }
            : {}),
          ...(args.label !== undefined ? { label: args.label } : {}),
        }),
      );
      return asTextResult(result);
    },
  );

  server.registerTool(
    "discovery_list_merchants",
    {
      title: "List merchants in the OID4Pay directory",
      description:
        "Calls GET /merchants on the OID4Pay discovery service and returns the paginated list of verified merchants. Optional filters: country (ISO 3166-1 alpha-2), currency (ISO 4217), rail (card / ideal / sepa_debit / ...), q (free-text search on business_name). Pagination via page and page_size (server caps page_size at 100). Returns merchant identities only (id, audience, business name, country, accepted currencies and rails); no inventory.",
      inputSchema: DiscoveryListMerchantsInput,
      annotations: READ_ONLY,
    },
    async (args) => {
      try {
        const cfg = discoveryConfig();
        const listArgs: Parameters<typeof listMerchants>[0] = {};
        if (args.country !== undefined) {
          listArgs.country = args.country;
        }
        if (args.currency !== undefined) {
          listArgs.currency = args.currency;
        }
        if (args.rail !== undefined) {
          listArgs.rail = args.rail;
        }
        if (args.q !== undefined) {
          listArgs.q = args.q;
        }
        if (args.page !== undefined) {
          listArgs.page = args.page;
        }
        if (args.page_size !== undefined) {
          listArgs.pageSize = args.page_size;
        }
        const reply = await listMerchants(listArgs, cfg);
        return asTextResult(reply);
      } catch (err) {
        return errorResult(
          `discovery_list_merchants failed: ${(err as Error).message}`,
        );
      }
    },
  );

  server.registerTool(
    "agent_browse_merchant",
    {
      title: "Browse a single merchant's signed catalog",
      description:
        "Calls GET /merchants/{id}/catalog-preview on the OID4Pay discovery service, then verifies the merchant's ML-DSA-65 RFC 9421 signature on the catalog against the JWKS of the merchant's verified directory registration (the catalog must be unexpired, name the merchant you asked for, and match its registered catalog_url). The response carries the merchant's `signature`, `signature_input` and `content_digest` fields plus signature_verified and verified_key_id. A catalog that is unsigned or fails verification is refused. Use the returned `items` array to pick an item, then call agent_payment_initiate with that item's offer_url.",
      inputSchema: AgentBrowseMerchantInput,
      annotations: READ_ONLY,
    },
    async (args) => {
      try {
        const cfg = discoveryConfig();
        const catalog = await browseVerifiedMerchant(args.merchant_id, cfg);
        return asTextResult(catalog);
      } catch (err) {
        if (err instanceof UnverifiedCatalogError) {
          return errorResult(
            `agent_browse_merchant rejected upstream catalog (missing signed field ${JSON.stringify(err.missingField)}); refusing to act on an unsigned catalog`,
          );
        }
        if (
          err instanceof CatalogVerificationError ||
          err instanceof OrderOfferError
        ) {
          return errorResult(
            `agent_browse_merchant rejected the catalog: ${err.message}`,
          );
        }
        return errorResult(
          `agent_browse_merchant failed: ${(err as Error).message}`,
        );
      }
    },
  );

  server.registerTool(
    "agent_wallet_register",
    {
      title: "Register an agent with rich display metadata for the Wallet Portal",
      description:
        "First-time pairing only. RFC 7591 DCR call against the Authorization Server the operator configured (the serve --as-url flag or OID4PAY_AS_URL; the tool cannot name one); persists the new client_id and DPoP keypair in the data directory ($OID4PAY_MCP_DATA_DIR when set, else ~/.local/share/oid4pay-mcp). Differs from agent_register in that it ships a client_name + purpose that the Wallet Portal renders in its agents list. Returns the bound principal_id alongside the issued client_id. Refuses when the agent is already registered: to register again the human runs `oid4pay-mcp register` in a terminal.",
      inputSchema: AgentWalletRegisterInput,
      annotations: DESTRUCTIVE,
    },
    async (args) =>
      withFirstRegistration("agent_wallet_register", async () => {
        const asUrl = registrationAsUrl(options);
        const keys = await loadOrCreateKeys();
        const walletClient = walletClientFor(asUrl);
        const reg = await walletClient.registerAgent({
          setupToken: args.setup_token,
          redirectUris: args.redirect_uris,
          clientName: args.client_name,
          purpose: args.purpose,
          dpopPublicJwk: publicJwkOnly(keys.dpopKey),
          clientAssertionPublicJwk: publicJwkOnly(keys.clientAssertionKey),
          scope: args.scope,
        });
        await writeRegistration({
          client_id: reg.client_id,
          as_url: asUrl,
          registered_at: Math.floor(Date.now() / 1000),
          redirect_uris: args.redirect_uris,
        });
        return asTextResult({
          ok: true,
          client_id: reg.client_id,
          principal_id: reg.principal_id,
          client_name: reg.client_name,
          purpose: reg.purpose,
          scope: reg.scope,
          as_url: asUrl,
        });
      }),
  );

  server.registerTool(
    "agent_wallet_list_agents",
    {
      title: "List the principal's registered agents",
      description:
        "Runs a wallet:read OAuth dance against the AS to mint a JWT-AT scope=wallet:read, then GETs /wallet/agents. Returns the principal's agents (IDOR-safe: the AS filters on the JWT-AT sub claim). Errors with insufficient_scope if the AS refuses the wallet:read scope.",
      inputSchema: AgentWalletListAgentsInput,
      annotations: READ_ONLY,
    },
    async (args) => {
      try {
        const oid4acClient = await loadConfiguredClient();
        const tokenResult = await oid4acClient.getAccessToken({
          redirectUri: args.redirect_uri,
          resource: walletResource(oid4acClient.asUrl, args.resource),
          scope: "wallet:read",
        });
        const walletClient = walletClientFor(oid4acClient.asUrl);
        const reply = await walletClient.listAgents(tokenResult.access_token);
        return asTextResult(reply);
      } catch (err) {
        if (err instanceof InsufficientScopeError) {
          return errorResult(
            `agent_wallet_list_agents: insufficient_scope (need ${err.requiredScope}); ${err.description}`,
          );
        }
        if (err instanceof WalletApiError) {
          return errorResult(
            `agent_wallet_list_agents failed (${err.status} ${err.code}): ${err.description}`,
          );
        }
        return errorResult(
          `agent_wallet_list_agents failed: ${(err as Error).message}`,
        );
      }
    },
  );

  server.registerTool(
    "agent_wallet_revoke_agent",
    {
      title: "Revoke a registered agent at the AS",
      description:
        "Runs a wallet:write OAuth dance against the AS to mint a JWT-AT scope=wallet:write, then POSTs /wallet/agents/{agent_client_id}/revoke. The AS cascade-revokes every active token family for the agent. Errors with insufficient_scope if the AS refuses the wallet:write scope.",
      inputSchema: AgentWalletRevokeAgentInput,
      annotations: DESTRUCTIVE,
    },
    async (args) => {
      try {
        const oid4acClient = await loadConfiguredClient();
        const tokenResult = await oid4acClient.getAccessToken({
          redirectUri: args.redirect_uri,
          resource: walletResource(oid4acClient.asUrl, args.resource),
          scope: "wallet:write",
        });
        const walletClient = walletClientFor(oid4acClient.asUrl);
        const reply = await walletClient.revokeAgent(
          tokenResult.access_token,
          args.agent_client_id,
        );
        return asTextResult(reply);
      } catch (err) {
        if (err instanceof InsufficientScopeError) {
          return errorResult(
            `agent_wallet_revoke_agent: insufficient_scope (need ${err.requiredScope}); ${err.description}`,
          );
        }
        if (err instanceof WalletApiError) {
          return errorResult(
            `agent_wallet_revoke_agent failed (${err.status} ${err.code}): ${err.description}`,
          );
        }
        return errorResult(
          `agent_wallet_revoke_agent failed: ${(err as Error).message}`,
        );
      }
    },
  );

  server.registerTool(
    "agent_dsar_initiate",
    {
      title: "Initiate a GDPR DSAR on behalf of the principal",
      description:
        "Initiate a GDPR Article 15 (access) or Article 20 (portability) data request on behalf of the principal. WARNING: the call sends principal_token, a wallet-session bearer token for the human's whole wallet, to the Authorization Server, and you pass it as a tool argument, so it passes through the model context and any log of the conversation. It is a credential, not a mandate: use this tool only when the human deliberately gave you that token for this request. The agent's own mandate is not sent. Returns a request_id the principal can use to track delivery (Article 15 dumps deliver asynchronously to the principal's verified email; Article 20 portability dumps stream synchronously in JSON).",
      inputSchema: AgentDsarInitiateInput,
      annotations: DESTRUCTIVE,
    },
    async (args) => {
      try {
        const reg = await readRegistration();
        if (reg === undefined) {
          return errorResult(
            "agent_dsar_initiate failed: agent is not registered yet; call agent_register first",
          );
        }
        const walletClient = walletClientFor(reg.as_url);
        const reply = await walletClient.dsarInitiate(
          args.right,
          args.principal_token,
          args.delivery_preference,
        );
        return asTextResult(reply);
      } catch (err) {
        if (err instanceof AgentTokenRefusedError) {
          return errorResult(
            "agent_dsar_initiate failed: DSAR requires a wallet-session JWT-AT; agent-only tokens are refused",
          );
        }
        if (err instanceof DsarRateLimitedError) {
          return errorResult(
            "agent_dsar_initiate failed: rate limited; DSAR caps at 10/day per principal per endpoint",
          );
        }
        if (err instanceof InsufficientScopeError) {
          return errorResult(
            `agent_dsar_initiate failed: insufficient_scope (need ${err.requiredScope}); ${err.description}`,
          );
        }
        if (err instanceof WalletApiError) {
          return errorResult(
            `agent_dsar_initiate failed (${err.status} ${err.code}): ${err.description}`,
          );
        }
        return errorResult(
          `agent_dsar_initiate failed: ${(err as Error).message}`,
        );
      }
    },
  );

  server.registerTool(
    "agent_payment_history",
    {
      title: "Return the principal's payment history (UI-friendly projection)",
      description:
        "Return the principal's payment history (successful and disputed) in a UI-friendly structured form suitable for direct rendering in an agent's chat UI. Returns at most 100 payments per call; use pagination via from_iso for older payments. WARNING: principal_token is a wallet-session bearer token for the human's whole wallet; passing it as a tool argument puts it in the model context. Use this tool only when the human deliberately gave you that token.",
      inputSchema: AgentPaymentHistoryInput,
      annotations: READ_ONLY,
    },
    async (args) => {
      try {
        const reg = await readRegistration();
        if (reg === undefined) {
          return errorResult(
            "agent_payment_history failed: agent is not registered yet; call agent_register first",
          );
        }
        const walletClient = walletClientFor(reg.as_url);
        const range: AuditChainRange = {};
        if (args.from_iso !== undefined) {
          range.fromIso = args.from_iso;
        }
        if (args.to_iso !== undefined) {
          range.toIso = args.to_iso;
        }
        const reply = await walletClient.paymentHistory(
          args.principal_token,
          range,
          args.include_disputed,
          args.limit,
        );
        return asTextResult(reply);
      } catch (err) {
        if (err instanceof AuditChainAgentTokenRefusedError) {
          return errorResult(
            "agent_payment_history failed: payment history query requires a wallet-session JWT-AT",
          );
        }
        if (err instanceof AuditChainPrincipalMismatchError) {
          return errorResult(
            "agent_payment_history failed: principal_id mismatch",
          );
        }
        if (err instanceof AuditChainRateLimitedError) {
          return errorResult(
            "agent_payment_history failed: rate limited; payment history caps at 30/min per principal",
          );
        }
        if (err instanceof InsufficientScopeError) {
          return errorResult(
            `agent_payment_history failed: insufficient_scope (need ${err.requiredScope}); ${err.description}`,
          );
        }
        if (err instanceof WalletApiError) {
          return errorResult(
            `agent_payment_history failed (${err.status} ${err.code}): ${err.description}`,
          );
        }
        return errorResult(
          `agent_payment_history failed: ${(err as Error).message}`,
        );
      }
    },
  );

  server.registerTool(
    "agent_buy_cheapest_from_store",
    {
      title: "Buy the cheapest matching item from a single merchant",
      description:
        "Fetches the store's /.well-known/oid4ac-catalog and picks the cheapest in-stock item in the currency under max_amount_minor (optional category filter). Then fetches that item's signed per-order offer (offer_url), verifies it against the merchant's directory JWKS, refuses when the signed offer is for another item, in another currency or over the cap, and pays that order through the order-bound flow. Returns the chosen item, offer_id and offer_digest with the payment result. " +
        ORDER_PAYMENT_RESULT_DOC,
      inputSchema: AgentBuyCheapestInput,
      annotations: DESTRUCTIVE,
    },
    async (args) => {
      let client: OID4PayClient;
      let payArgs: PayArgs;
      let context: Record<string, unknown>;
      try {
        const catalog = await fetchCatalog({ storeUrl: args.store_url });
        const pickArgs: Parameters<typeof pickCheapest>[0] = {
          catalog,
          currency: args.currency,
          maxAmountMinor: args.max_amount_minor,
        };
        if (args.category !== undefined) {
          pickArgs.category = args.category;
        }
        if (args.ships_to_country !== undefined) {
          pickArgs.shipsToCountry = args.ships_to_country;
        }
        const chosen = pickCheapest(pickArgs);
        if (chosen === undefined) {
          return errorResult(
            "agent_buy_cheapest_from_store: no in-stock matching items under the cap",
          );
        }
        if (chosen.offer_url === undefined || chosen.offer_url.length === 0) {
          return errorResult(
            `agent_buy_cheapest_from_store: catalog item ${chosen.sku} carries no offer_url, ` +
              "so there is no signed per-order offer to pay",
          );
        }
        client = await loadConfiguredClient();
        // The order-bound path takes the merchant, amount, currency and
        // lines from the signed offer, binds its digest into the mandate
        // and pays that one order.
        const prepared = await prepareOrderPayment({
          offerUrl: offerUrlFor(chosen.offer_url, args.store_url),
          redirectUri: args.redirect_uri,
          // The merchant payment API gates on oid4ac:payment.
          scope: "openid oid4ac:payment",
          paymentApiBase: args.payment_api_base,
          discovery: discoveryConfig(),
        });
        const offer = prepared.fetched.offer;
        if (!offer.line_items.some((line) => line.sku === chosen.sku)) {
          return errorResult(
            `agent_buy_cheapest_from_store: the signed offer ${offer.offer_id} does not contain the chosen item ${chosen.sku}`,
          );
        }
        if (offer.currency !== args.currency.toUpperCase()) {
          return errorResult(
            `agent_buy_cheapest_from_store: the signed offer ${offer.offer_id} is in ${offer.currency}, not ${args.currency}`,
          );
        }
        if (offer.total_minor > args.max_amount_minor) {
          return errorResult(
            `agent_buy_cheapest_from_store: the signed offer ${offer.offer_id} totals ${offer.total_minor}, over max_amount_minor ${args.max_amount_minor}`,
          );
        }
        payArgs = prepared.payArgs;
        context = {
          chosen,
          offer_id: offer.offer_id,
          offer_digest: prepared.fetched.offerDigest,
        };
      } catch (err) {
        return errorResult(
          `agent_buy_cheapest_from_store failed: ${(err as Error).message}`,
        );
      }
      const result = await runPayment(() => client.pay(payArgs));
      return asTextResult({ ...context, ...result });
    },
  );

  return server;
}

// Per-AS-URL cache of wallet HTTP clients. Tests inject a fake
// fetch via `__setWalletClientForTest`; production reads Node's
// built-in fetch.
const walletClientCache = new Map<string, WalletClient>();
let walletClientOverride: WalletClient | null = null;
let walletClientFetchOverride: typeof fetch | null = null;

function walletClientFor(asUrl: string): WalletClient {
  if (walletClientOverride !== null) {
    return walletClientOverride;
  }
  const existing = walletClientCache.get(asUrl);
  if (existing !== undefined) {
    return existing;
  }
  const config: WalletClientConfig = { asUrl };
  if (walletClientFetchOverride !== null) {
    config.fetchImpl = walletClientFetchOverride;
  }
  const client = new WalletClient(config);
  walletClientCache.set(asUrl, client);
  return client;
}

/** Test hook: inject a deterministic WalletClient. */
export function __setWalletClientForTest(
  client: WalletClient | null,
  fetchImpl: typeof fetch | null = null,
): void {
  walletClientOverride = client;
  walletClientFetchOverride = fetchImpl;
  walletClientCache.clear();
}

// Test hook: inject a deterministic fetch implementation into the
// OID4PayClient used by every wallet tool. The tests stub the AS
// PAR / authorize / token endpoints via this seam.
let oid4ayFetchOverride: typeof fetch | null = null;
export function __setOid4PayFetchForTest(
  fetchImpl: typeof fetch | null,
): void {
  oid4ayFetchOverride = fetchImpl;
}

// The wallet tools always use the registered AS; a resource indicator
// that names anything else is refused.
function walletResource(asUrl: string, requested: string | undefined): string {
  if (requested === undefined) {
    return asUrl;
  }
  if (requested.replace(/\/+$/, "") !== asUrl.replace(/\/+$/, "")) {
    throw new Error(
      "resource must be the registered Authorization Server; wallet tokens are bound to it",
    );
  }
  return asUrl;
}

async function loadConfiguredClient(): Promise<OID4PayClient> {
  const reg = await readRegistration();
  if (reg === undefined) {
    throw new Error(
      "agent is not registered yet; call agent_register or `oid4pay-mcp register` first",
    );
  }
  const keys = await readKeysStrict();
  const config: ConstructorParameters<typeof OID4PayClient>[0] = {
    asUrl: reg.as_url,
    clientId: reg.client_id,
    dpopKey: keys.dpopKey,
    clientAssertionKey: keys.clientAssertionKey,
  };
  if (oid4ayFetchOverride !== null) {
    config.fetchImpl = oid4ayFetchOverride;
  }
  return new OID4PayClient(config);
}

// Run the MCP server on stdio (used by the `oid4pay-mcp serve` CLI).
export async function runStdio(options: ServerOptions = {}): Promise<void> {
  const server = buildServer(options);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
