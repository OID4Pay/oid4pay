// OID4Pay wallet-management HTTP client.
//
// Entry points the MCP wallet + privacy tools call against the AS:
//
//   - listAgents(bearerJwtAt): GET /wallet/agents
//     Returns the principal's registered agents. Requires the JWT-AT
//     to carry the `wallet:read` scope; the AS returns 403
//     `insufficient_scope` otherwise.
//
//   - revokeAgent(bearerJwtAt, agentClientId):
//     POST /wallet/agents/{client_id}/revoke
//     Requires the `wallet:write` scope. The AS cascade-revokes every
//     active token family for the agent.
//
//   - registerAgent(args): POST /oauth/register
//     RFC 7591 DCR call that captures user-friendly metadata (label,
//     purpose). Differs from the existing `OID4PayClient.register`
//     surface in that the caller threads `client_name` + `purpose`
//     so the Wallet Portal can display the agent in its UI without a
//     follow-up round trip.
//
//   - dsarInitiate(right, bearerJwtAt, deliveryPref):
//     POST /privacy/dsar/access or /privacy/dsar/portability per the
//     `right` value. Carries the principal's wallet-session JWT-AT as
//     `Authorization: Bearer <token>`; the AS refuses agent-only
//     tokens (GDPR Articles 15 + 20). The
//     `right === "access"` path is asynchronous (queued + email
//     delivery); `right === "portability"` streams the JSON dump
//     synchronously. The `deliveryPref` argument is forwarded to the
//     AS so a future tunable delivery channel can pick it up; the
//     current AS ignores it (Article 15 is always email, Article 20 is
//     always synchronous JSON).
//
//   - paymentHistory(bearerJwtAt, range, includeDisputed, limit):
//     GET /wallet/payment-history?from=&to=&include_disputed=&limit=
//     with the principal's wallet-session JWT-AT as `Authorization:
//     Bearer <token>`. The AS resolves the principal_id from the
//     bearer and scopes the rows to that principal (IDOR-safe; an
//     agent cannot read another principal's payments). Refuses
//     agent-only tokens with 401 `invalid_token`, and returns 503
//     while the operator has the endpoint's kill switch off.
//
// The wallet endpoints are gated by JWT-AT bearer authentication.
// The MCP carries the JWT-AT it
// obtained from a `wallet:read` / `wallet:write` PAR + token dance;
// the per-call bearer parameter keeps the wallet client stateless so
// a future caller can refresh the AT without rebuilding the client.

import type { AkpPublicJwk } from "./mldsa.js";
import { guardedFetch, readJsonCapped, requireHttps } from "./netGuard.js";

export interface WalletClientConfig {
  /** AS base URL with no trailing slash. */
  asUrl: string;
  /** Optional fetch override; production wires Node's built-in fetch. */
  fetchImpl?: typeof fetch;
}

/**
 * Wire shape of an agent row as the AS /wallet/agents endpoint emits
 * it.
 */
export interface WalletAgent {
  id: string;
  client_id: string;
  label: string;
  purpose: string;
  created_at: string;
  last_used_at: string | null;
  revoked: boolean;
  scopes: string[];
}

export interface ListAgentsResponse {
  agents: WalletAgent[];
}

export interface RevokeAgentResponse {
  ok: boolean;
  client_id: string;
  revoked_at: string;
  families_revoked: number;
}

export interface WalletRegisterArgs {
  setupToken: string;
  redirectUris: string[];
  clientName: string;
  purpose: string;
  dpopPublicJwk: AkpPublicJwk;
  clientAssertionPublicJwk: AkpPublicJwk;
  /** Optional scope to attach to the registered client; defaults to "wallet:read wallet:write". */
  scope?: string;
}

export interface WalletRegisterResponse {
  client_id: string;
  client_id_issued_at: number;
  principal_id: string;
  client_name: string;
  purpose: string;
  scope: string;
  registration_access_token: string;
  registration_client_uri: string;
}

/** Error surface for the wallet tools. */
export class WalletApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly description: string;

  constructor(status: number, code: string, description: string) {
    super(`wallet ${status} ${code}: ${description}`);
    this.name = "WalletApiError";
    this.status = status;
    this.code = code;
    this.description = description;
  }
}

/** Specialised subclass thrown when the AS returns 403 insufficient_scope. */
export class InsufficientScopeError extends WalletApiError {
  readonly requiredScope: string;

  constructor(description: string, requiredScope: string) {
    super(403, "insufficient_scope", description);
    this.name = "InsufficientScopeError";
    this.requiredScope = requiredScope;
  }
}

/**
 * Specialised subclass thrown when a DSAR endpoint refuses an
 * agent-only JWT-AT. The AS surfaces this as 401 `invalid_token` with
 * the description "DSAR endpoints require a wallet session token;...";
 * the MCP catches the subclass to render the operator-facing error
 * message documented on the tool.
 */
export class AgentTokenRefusedError extends WalletApiError {
  constructor(description: string) {
    super(401, "invalid_token", description);
    this.name = "AgentTokenRefusedError";
  }
}

/**
 * Specialised subclass thrown when a DSAR endpoint reports
 * 429 `rate_limited`. The AS caps DSAR traffic at 10 requests per day
 * per principal per endpoint; the MCP surfaces this to the operator.
 */
export class DsarRateLimitedError extends WalletApiError {
  constructor(description: string) {
    super(429, "rate_limited", description);
    this.name = "DsarRateLimitedError";
  }
}

/** Article 15 / Article 20 selector for the DSAR initiate call. */
export type DsarRight = "access" | "portability";

/** Delivery preference forwarded to the AS verbatim. */
export type DsarDeliveryPreference = "email" | "synchronous_json";

/**
 * Wire shape of the AS reply to `POST /privacy/dsar/access`. The dump
 * is generated asynchronously and emailed to the principal's verified
 * address; the synchronous reply is just the queued-marker plus the
 * estimated_delivery timestamp.
 */
export interface DsarAccessAccepted {
  status: "queued";
  request_id: string;
  estimated_delivery: string;
}

/**
 * Wire shape of the AS reply to `POST /privacy/dsar/portability`. The
 * AS returns the full structured dump synchronously; we surface the
 * payload as an opaque record so a future schema bump does not break
 * the MCP surface.
 */
export interface DsarPortabilityDump {
  schema_version: number;
  request_id: string;
  principal: Record<string, unknown>;
  agent_clients: Array<Record<string, unknown>>;
  audit_chain_entries: Array<Record<string, unknown>>;
  [k: string]: unknown;
}

export type DsarInitiateResponse = DsarAccessAccepted | DsarPortabilityDump;

/**
 * Specialised subclass thrown when a principal-scoped wallet endpoint
 * reports 401 `invalid_token` because the supplied bearer is an
 * agent-only JWT-AT rather than a wallet-session JWT-AT. These
 * endpoints read the principal's own records, so an agent-only token
 * cannot exercise them on its own behalf.
 */
export class AuditChainAgentTokenRefusedError extends WalletApiError {
  constructor(description: string) {
    super(401, "invalid_token", description);
    this.name = "AuditChainAgentTokenRefusedError";
  }
}

/**
 * Specialised subclass thrown when a wallet endpoint reports 403
 * `principal_mismatch` because the resolved principal_id on the
 * JWT-AT does not match the principal the AS expects. IDOR defence:
 * an agent cannot read another principal's records.
 */
export class AuditChainPrincipalMismatchError extends WalletApiError {
  constructor(description: string) {
    super(403, "principal_mismatch", description);
    this.name = "AuditChainPrincipalMismatchError";
  }
}

/**
 * Specialised subclass thrown when a wallet endpoint reports 429
 * `rate_limited`. The principal-scoped read endpoints cap at 30
 * requests per minute per principal.
 */
export class AuditChainRateLimitedError extends WalletApiError {
  constructor(description: string) {
    super(429, "rate_limited", description);
    this.name = "AuditChainRateLimitedError";
  }
}

/**
 * Thrown when `GET /wallet/payment-history` reports 503. The endpoint
 * sits behind the OID4PAY_WALLET_PAYMENT_HISTORY_ENABLED kill switch,
 * so a 503 means the operator has not enabled it on this AS rather
 * than that anything is wrong with the request.
 */
export class PaymentHistoryDisabledError extends WalletApiError {
  constructor(description: string) {
    super(503, "service_unavailable", description);
    this.name = "PaymentHistoryDisabledError";
  }
}

/** Optional time-window filter for a principal-scoped read. */
export interface AuditChainRange {
  fromIso?: string;
  toIso?: string;
}

/** Hard cap on the payment-history result count. */
export const PAYMENT_HISTORY_LIMIT_MAX = 100;

/**
 * Payment status as surfaced to the UI. The `succeeded` value comes
 * from an `oid4ac.payment.succeeded` audit entry; the `disputed_*`
 * variants come from an `oid4ac.payment.disputed` audit entry where
 * the `payload.dispute_status` field indicates the dispute lifecycle.
 * When the dispute_status is absent or unrecognised the projection
 * defaults
 * to `disputed_pending` so the UI surface stays conservative.
 */
export type PaymentHistoryStatus =
  | "succeeded"
  | "disputed_pending"
  | "disputed_won"
  | "disputed_lost";

/**
 * One row in the payment-centric projection. The shape is deliberately
 * UI-flat (no nested envelopes) so a chat-style agent surface can
 * render rows without a second-pass transform.
 */
export interface PaymentHistoryRow {
  payment_intent_id: string;
  merchant_audience: string;
  amount_minor: number;
  currency: string;
  processed_at_iso: string;
  status: PaymentHistoryStatus;
  mandate_id: string;
  agent_client_id: string;
  receipt_url?: string;
}

/**
 * Wire shape the MCP `agent_payment_history` tool returns to the
 * caller, forwarded verbatim from the AS. `has_more` is true when the
 * AS returned `limit` rows, so the caller knows to paginate via
 * `from_iso` shifted forward of the last row.
 */
export interface PaymentHistoryResponse {
  payments: PaymentHistoryRow[];
  total_count: number;
  has_more: boolean;
}

function stripTrailingSlash(url: string): string {
  return url.endsWith("/") ? url.slice(0, -1) : url;
}

async function parseError(res: Response): Promise<WalletApiError> {
  let body: Record<string, unknown> = {};
  try {
    body = (await readJsonCapped(res)) as Record<string, unknown>;
  } catch {
    body = {};
  }
  const detail = (body.detail ?? body) as Record<string, unknown>;
  const code = typeof detail.error === "string" ? detail.error : "unknown_error";
  const description =
    typeof detail.error_description === "string"
      ? detail.error_description
      : `HTTP ${res.status}`;
  if (res.status === 403 && code === "insufficient_scope") {
    const scope =
      typeof detail.scope === "string" ? detail.scope : "wallet:?";
    return new InsufficientScopeError(description, scope);
  }
  if (res.status === 401 && code === "invalid_token") {
    return new AgentTokenRefusedError(description);
  }
  if (res.status === 403 && code === "principal_mismatch") {
    return new AuditChainPrincipalMismatchError(description);
  }
  if (res.status === 429 && code === "rate_limited") {
    return new DsarRateLimitedError(description);
  }
  return new WalletApiError(res.status, code, description);
}

export class WalletClient {
  readonly asUrl: string;
  readonly fetchImpl: typeof fetch;
  private readonly injectedFetch: typeof fetch | undefined;

  constructor(config: WalletClientConfig) {
    requireHttps(config.asUrl, "the Authorization Server URL");
    this.asUrl = stripTrailingSlash(config.asUrl);
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch;
    this.injectedFetch = config.fetchImpl;
  }

  // Every wallet request carries a bearer token or a setup token: https
  // only, and a redirect is refused.
  private send(url: string, init: RequestInit): Promise<Response> {
    return guardedFetch(this.injectedFetch, url, init, {
      what: "the Authorization Server URL",
    });
  }

  // GET /wallet/agents. The MCP carries a JWT-AT scope=wallet:read.
  async listAgents(bearerJwtAt: string): Promise<ListAgentsResponse> {
    const url = `${this.asUrl}/wallet/agents`;
    const res = await this.send(url, {
      method: "GET",
      headers: {
        authorization: `Bearer ${bearerJwtAt}`,
        accept: "application/json",
      },
    });
    if (!res.ok) {
      throw await parseError(res);
    }
    return (await readJsonCapped(res)) as ListAgentsResponse;
  }

  // POST /wallet/agents/{client_id}/revoke. JWT-AT scope=wallet:write.
  async revokeAgent(
    bearerJwtAt: string,
    agentClientId: string,
  ): Promise<RevokeAgentResponse> {
    const url = `${this.asUrl}/wallet/agents/${encodeURIComponent(
      agentClientId,
    )}/revoke`;
    const res = await this.send(url, {
      method: "POST",
      headers: {
        authorization: `Bearer ${bearerJwtAt}`,
        accept: "application/json",
      },
    });
    if (!res.ok) {
      throw await parseError(res);
    }
    return (await readJsonCapped(res)) as RevokeAgentResponse;
  }

  // POST /privacy/dsar/{access,portability}. Carries the principal's
  // wallet-session JWT-AT as Authorization: Bearer <token>. The AS
  // refuses agent-only tokens with 401 invalid_token; the per-day
  // rate limit (10/day/principal/endpoint) is enforced by the AS and
  // surfaces here as 429 rate_limited.
  async dsarInitiate(
    right: DsarRight,
    bearerJwtAt: string,
    deliveryPreference: DsarDeliveryPreference = "email",
  ): Promise<DsarInitiateResponse> {
    if (right !== "access" && right !== "portability") {
      // Defence in depth: the tool inputSchema already enforces this,
      // but a library caller could bypass that.
      throw new Error(
        `dsarInitiate: right must be 'access' or 'portability'; got ${String(right)}`,
      );
    }
    if (typeof bearerJwtAt !== "string" || bearerJwtAt.length === 0) {
      throw new Error("dsarInitiate: bearerJwtAt is required");
    }
    const url = `${this.asUrl}/privacy/dsar/${right}`;
    const res = await this.send(url, {
      method: "POST",
      headers: {
        authorization: `Bearer ${bearerJwtAt}`,
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify({ delivery_preference: deliveryPreference }),
    });
    if (!res.ok) {
      throw await parseError(res);
    }
    return (await readJsonCapped(res)) as DsarInitiateResponse;
  }

  // GET /wallet/payment-history. The AS owns the projection: it reads
  // the principal's audit chain, filters to payment events, and emits
  // the row shape below. The MCP forwards the query window and returns
  // the reply verbatim.
  //
  // The endpoint sits behind a kill switch, so a 503 here means the
  // operator has not enabled it rather than that the request is wrong.
  async paymentHistory(
    bearerJwtAt: string,
    range: AuditChainRange = {},
    includeDisputed: boolean = true,
    limit: number = 50,
  ): Promise<PaymentHistoryResponse> {
    if (typeof bearerJwtAt !== "string" || bearerJwtAt.length === 0) {
      throw new Error("paymentHistory: bearerJwtAt is required");
    }
    if (!Number.isInteger(limit) || limit < 1) {
      throw new Error("paymentHistory: limit must be a positive integer");
    }
    const cappedLimit =
      limit > PAYMENT_HISTORY_LIMIT_MAX ? PAYMENT_HISTORY_LIMIT_MAX : limit;
    const params = new URLSearchParams();
    if (range.fromIso !== undefined && range.fromIso.length > 0) {
      params.set("from", range.fromIso);
    }
    if (range.toIso !== undefined && range.toIso.length > 0) {
      params.set("to", range.toIso);
    }
    params.set("include_disputed", includeDisputed ? "true" : "false");
    params.set("limit", String(cappedLimit));
    const url = `${this.asUrl}/wallet/payment-history?${params.toString()}`;
    const res = await this.send(url, {
      method: "GET",
      headers: {
        authorization: `Bearer ${bearerJwtAt}`,
        accept: "application/json",
      },
    });
    if (!res.ok) {
      const base = await parseError(res);
      if (base.status === 401 && base.code === "invalid_token") {
        throw new AuditChainAgentTokenRefusedError(base.description);
      }
      if (base.status === 429 && base.code === "rate_limited") {
        throw new AuditChainRateLimitedError(base.description);
      }
      if (base.status === 503) {
        throw new PaymentHistoryDisabledError(base.description);
      }
      throw base;
    }
    return (await readJsonCapped(res)) as PaymentHistoryResponse;
  }

  // POST /oauth/register. RFC 7591 DCR plus display metadata.
  async registerAgent(
    args: WalletRegisterArgs,
  ): Promise<WalletRegisterResponse> {
    const url = `${this.asUrl}/oauth/register`;
    const body = {
      setup_token: args.setupToken,
      token_endpoint_auth_method: "private_key_jwt",
      redirect_uris: args.redirectUris,
      client_name: args.clientName,
      purpose: args.purpose,
      scope: args.scope ?? "wallet:read wallet:write",
      jwks: {
        keys: [args.clientAssertionPublicJwk],
      },
      dpop_jwk: args.dpopPublicJwk,
    };
    const res = await this.send(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      throw await parseError(res);
    }
    return (await readJsonCapped(res)) as WalletRegisterResponse;
  }
}
