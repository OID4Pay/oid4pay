// In-memory fake AS used by the PAR / token / verify-mandate tests.
//
// The fake plays the AS's role: it validates the wire-level shape of
// requests (DPoP header present, client_assertion attached, form
// fields right) and returns canned successful responses so the tests
// can assert the client decoded the response correctly.
//
// Not a full RFC-9126 verifier - that lives in the AS. The fake is
// permissive about most details so a test can focus on the MCP-side
// request shape and response parsing, with one exception: like the AS,
// it verifies the ML-DSA-65 DPoP proof on PAR and token requests and
// refuses a client assertion that is not ML-DSA-65 (400), so every flow
// test also checks that what the MCP signs verifies. The tokens it
// issues are ML-DSA-65 JWTs signed with its own key.

import { randomBytes } from "node:crypto";

import { verifyDPoPProof } from "../src/lib/dpop.js";
import {
  generateMlDsaKey,
  publicJwkOnly,
  signingKeyPair,
  type StoredKey,
} from "../src/lib/jwk.js";
import { ALG, jwkThumbprint, signJwt } from "../src/lib/mldsa.js";
import { decodeJwt, decodeProtectedHeader } from "./classical.js";

export interface FakeAsEvent {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | undefined;
}

export interface FakeAsState {
  signingKey: StoredKey;
  events: FakeAsEvent[];
  lastParRequestUri: string | undefined;
  lastIssuedCode: string | undefined;
  lastIssuedAccessToken: string | undefined;
  lastIssuedMandateJwt: string | undefined;
  /**
   * The `scope` form field carried by the most recent PAR. Mirrors the
   * value persisted into the per-request_uri record so a test can
   * assert the scope the client requested (for example the
   * agent_payment_initiate default of "openid oid4ac:payment") without
   * reaching into the private parRecords map.
   */
  lastParScope: string | undefined;
  /**
   * The decoded `authorization_details` form field carried by the most
   * recent PAR. The PAR form field is a JSON string; the handler
   * JSON.parses it so a test can assert the agent bound (for example)
   * the offer_digest into authorization_details[0]. Undefined when the
   * PAR omitted the field or it failed to parse.
   */
  lastParAuthorizationDetails: Array<Record<string, unknown>> | undefined;
  registeredAgents: Array<{
    client_id: string;
    client_name: string;
    purpose: string;
    principal_id: string;
    revoked: boolean;
  }>;
  walletRevokeCalls: Array<{ client_id: string; bearer: string }>;
  walletListCalls: Array<{ bearer: string }>;
  dsarCalls: Array<{
    right: "access" | "portability";
    bearer: string;
    delivery_preference: string | undefined;
  }>;
  /**
   * DSAR mode overrides. The fake defaults to a wallet-session-aware
   * happy path (Article 15 returns 202 queued, Article 20 returns 200
   * with the synchronous dump). Tests flip these to force the AS-side
   * error branches.
   */
  dsarForceMode: "happy" | "agent_token_refused" | "rate_limited";
  /**
   * Recorded calls to `GET /wallet/payment-history`. Tests assert that
   * the bearer is forwarded verbatim, the query params reflect the
   * inputs, and the principal-scoped filter narrows the result set.
   */
  auditChainCalls: Array<{
    bearer: string;
    from_iso: string | undefined;
    to_iso: string | undefined;
    include_disputed: boolean;
    limit: number;
  }>;
  /**
   * Seeded audit-chain entries the `/wallet/payment-history` handler
   * projects in happy-path mode, mirroring the AS, which owns the
   * projection from its own chain. Tests populate this with the events
   * under inspection; the handler applies the time-range, dispute, and
   * limit filters and returns the projected rows. The
   * `principal_id` field scopes the filter so the
   * `principal_id_mismatch` mode can exercise the IDOR boundary.
   */
  auditChainEntries: Array<{
    seq: number;
    ts: string;
    event: string;
    tenant_id: string;
    principal_id: string;
    actor: Record<string, unknown>;
    payload: Record<string, unknown>;
  }>;
  /**
   * Payment-history mode overrides. `"happy"` (the default) returns
   * the projected seeded entries. `"agent_token_refused"` returns 401
   * `invalid_token`; `"principal_mismatch"` returns 403
   * `principal_mismatch`; `"rate_limited"` returns 429
   * `rate_limited`; `"disabled"` returns the 503 an AS emits while the
   * endpoint's kill switch is off.
   */
  auditChainForceMode:
    | "happy"
    | "agent_token_refused"
    | "principal_mismatch"
    | "rate_limited"
    | "disabled";
  /**
   * Scan-consent approvals the fake is holding, keyed by the PAR
   * request_uri. Created by /oauth/authorize when scan consent applies;
   * decided by the `approve` / `deny` helpers buildFakeAs returns.
   */
  pendingApprovals: Map<
    string,
    {
      status: "pending" | "approved" | "denied";
      authorizationId: string;
      approvalCode: string;
      code: string | undefined;
    }
  >;
  /** Number of GET /oauth/par/{request_uri}/status calls served. */
  statusPolls: number;
  /** Number of POST /oauth/token calls served. */
  tokenCalls: number;
  /** The grant_id the token endpoint assigned to the last budget grant. */
  lastGrantId: string | undefined;
}

export interface FakeAsConfig {
  asUrl: string;
  // Optional override to inject use_dpop_nonce challenges on the first
  // request (the client then retries with the nonce). Default false.
  requireDpopNonce?: boolean;
  // Optional default `sub` minted into issued JWT-ATs. Defaults to
  // "principal-001"; tests that exercise IDOR boundaries override.
  defaultPrincipalSub?: string;
  // Scan consent, mirroring the AS: /oauth/authorize answers HTTP 200
  // {status:"pending", approval_code, approve_url, authorization_id,
  // expires_in} instead of a redirect, and GET
  // /oauth/par/{request_uri}/status reports pending / approved (with the
  // code) / denied. "on_hint" applies it when an authorization_details
  // entry carries consent_mode_hint "scan"; "always" applies it to every
  // request. Off by default.
  scanConsent?: "on_hint" | "always";
  // The expires_in of the pending answer: seconds left on the pending
  // approval. Defaults to 900. "omit" leaves the member out (an AS that
  // does not say); "invalid" sends a value that is not a seconds count.
  pendingExpiresIn?: number | "omit" | "invalid";
  // The PAR expires_in the fake announces. Defaults to 60.
  parExpiresIn?: number;
  // A budget grant approval puts the granted authorization_details (with
  // the AS-assigned grant_id) into the JWT-AT claims and, unless this is
  // false, into the token response too.
  grantDetailsInTokenResponse?: boolean;
}

export const FAKE_APPROVE_URL = "https://wallet.oid4pay.com/approve";

// Build a fetch implementation pretending to be the AS at `asUrl`.
// The same fetchImpl can be plugged into the OID4PayClient via the
// `fetchImpl` constructor arg.
export async function buildFakeAs(config: FakeAsConfig): Promise<{
  fetchImpl: typeof fetch;
  state: FakeAsState;
  /** The human approves the pending request (the latest one by default). */
  approve: (requestUri?: string) => void;
  /** The human declines the pending request (the latest one by default). */
  deny: (requestUri?: string) => void;
}> {
  const signingKey = await generateMlDsaKey();
  const state: FakeAsState = {
    signingKey,
    events: [],
    lastParRequestUri: undefined,
    lastIssuedCode: undefined,
    lastIssuedAccessToken: undefined,
    lastIssuedMandateJwt: undefined,
    lastParScope: undefined,
    lastParAuthorizationDetails: undefined,
    registeredAgents: [],
    walletRevokeCalls: [],
    walletListCalls: [],
    dsarCalls: [],
    dsarForceMode: "happy",
    auditChainCalls: [],
    auditChainEntries: [],
    auditChainForceMode: "happy",
    pendingApprovals: new Map(),
    statusPolls: 0,
    tokenCalls: 0,
    lastGrantId: undefined,
  };
  const issuer = config.asUrl.replace(/\/$/, "");
  const defaultSub = config.defaultPrincipalSub ?? "principal-001";
  let nonceServed = !config.requireDpopNonce;
  // PAR records keyed by request_uri; preserves the scope the agent
  // requested so the token endpoint can mint it into the AT.
  const parRecords = new Map<
    string,
    {
      scope: string;
      resource: string;
      authorizationDetails: Array<Record<string, unknown>>;
    }
  >();
  const parExpiresIn = config.parExpiresIn ?? 60;

  const fetchImpl = (async (
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response> => {
    const url = typeof input === "string"
      ? input
      : input instanceof URL
        ? input.toString()
        : (input as Request).url;
    const method = (init?.method ?? "GET").toUpperCase();
    const headers = normaliseHeaders(init?.headers);
    const body = typeof init?.body === "string" ? init.body : undefined;
    state.events.push({ url, method, headers, body });
    const parsed = new URL(url);
    const path = parsed.pathname;
    if (path === "/oauth/register") return handleRegister();
    if (path === "/oauth/par") return handlePar();
    if (path === "/oauth/authorize") return handleAuthorize(parsed);
    if (path === "/oauth/token") return handleToken();
    const statusMatch = path.match(/^\/oauth\/par\/([^/]+)\/status$/);
    if (statusMatch !== null && method === "GET") {
      return handleParStatus(decodeURIComponent(statusMatch[1]!));
    }
    if (path === "/wallet/agents" && method === "GET") {
      return handleWalletAgentsList();
    }
    const revokeMatch = path.match(
      /^\/wallet\/agents\/([^/]+)\/revoke$/,
    );
    if (revokeMatch !== null && method === "POST") {
      return handleWalletAgentsRevoke(revokeMatch[1]!);
    }
    if (path === "/privacy/dsar/access" && method === "POST") {
      return handleDsar("access");
    }
    if (path === "/privacy/dsar/portability" && method === "POST") {
      return handleDsar("portability");
    }
    if (path === "/wallet/payment-history" && method === "GET") {
      return handlePaymentHistory(parsed);
    }
    return new Response("not found", { status: 404 });

    function handleRegister(): Response {
      const json = JSON.parse(body ?? "{}") as Record<string, unknown>;
      const setupToken = (json.setup_token as string) ?? "x";
      const clientId = `client-${setupToken}`;
      const clientName = (json.client_name as string) ?? "";
      const purpose = (json.purpose as string) ?? "";
      const principalId = `principal-${setupToken}`;
      state.registeredAgents.push({
        client_id: clientId,
        client_name: clientName,
        purpose,
        principal_id: principalId,
        revoked: false,
      });
      return new Response(
        JSON.stringify({
          client_id: clientId,
          client_id_issued_at: Math.floor(Date.now() / 1000),
          registration_access_token: "fake-rat",
          principal_id: principalId,
          client_name: clientName,
          purpose,
          scope: (json.scope as string) ?? "wallet:read wallet:write",
        }),
        {
          status: 201,
          headers: { "content-type": "application/json" },
        },
      );
    }

    function bearerFromHeaders(): string {
      const auth = headers["authorization"] ?? "";
      const parts = auth.split(/\s+/);
      return parts.length === 2 && parts[0]!.toLowerCase() === "bearer"
        ? parts[1]!
        : "";
    }

    function scopeFromBearer(bearer: string): Set<string> {
      try {
        const payload = decodeJwt(bearer) as Record<string, unknown>;
        const scope = typeof payload.scope === "string" ? payload.scope : "";
        return new Set(scope.split(" ").filter((s) => s.length > 0));
      } catch {
        return new Set();
      }
    }

    function handleWalletAgentsList(): Response {
      const bearer = bearerFromHeaders();
      state.walletListCalls.push({ bearer });
      const scopes = scopeFromBearer(bearer);
      if (!scopes.has("wallet:read")) {
        return new Response(
          JSON.stringify({
            detail: {
              error: "insufficient_scope",
              error_description: "JWT-AT lacks the wallet:read scope",
              scope: "wallet:read",
            },
          }),
          {
            status: 403,
            headers: {
              "content-type": "application/json",
              "www-authenticate":
                'Bearer error="insufficient_scope", scope="wallet:read"',
            },
          },
        );
      }
      const agents = state.registeredAgents.map((agent) => ({
        id: agent.client_id,
        client_id: agent.client_id,
        label: agent.client_name,
        purpose: agent.purpose,
        created_at: "2026-05-13T00:00:00Z",
        last_used_at: null,
        revoked: agent.revoked,
        scopes: ["wallet:read", "wallet:write"],
      }));
      return new Response(
        JSON.stringify({ agents }),
        {
          status: 200,
          headers: { "content-type": "application/json" },
        },
      );
    }

    function handleWalletAgentsRevoke(clientId: string): Response {
      const bearer = bearerFromHeaders();
      state.walletRevokeCalls.push({ client_id: clientId, bearer });
      const scopes = scopeFromBearer(bearer);
      if (!scopes.has("wallet:write")) {
        return new Response(
          JSON.stringify({
            detail: {
              error: "insufficient_scope",
              error_description: "JWT-AT lacks the wallet:write scope",
              scope: "wallet:write",
            },
          }),
          {
            status: 403,
            headers: {
              "content-type": "application/json",
              "www-authenticate":
                'Bearer error="insufficient_scope", scope="wallet:write"',
            },
          },
        );
      }
      const target = state.registeredAgents.find(
        (agent) => agent.client_id === clientId,
      );
      if (target === undefined) {
        return new Response(
          JSON.stringify({
            detail: {
              error: "not_found",
              error_description: `agent ${clientId} not found`,
            },
          }),
          {
            status: 404,
            headers: { "content-type": "application/json" },
          },
        );
      }
      target.revoked = true;
      return new Response(
        JSON.stringify({
          ok: true,
          client_id: clientId,
          revoked_at: "2026-05-13T00:00:00Z",
          families_revoked: 1,
        }),
        {
          status: 200,
          headers: { "content-type": "application/json" },
        },
      );
    }

    function handleDsar(right: "access" | "portability"): Response {
      const bearer = bearerFromHeaders();
      let deliveryPref: string | undefined;
      try {
        const parsed = JSON.parse(body ?? "{}") as Record<string, unknown>;
        const dp = parsed.delivery_preference;
        if (typeof dp === "string") {
          deliveryPref = dp;
        }
      } catch {
        deliveryPref = undefined;
      }
      state.dsarCalls.push({
        right,
        bearer,
        delivery_preference: deliveryPref,
      });
      if (bearer.length === 0) {
        return new Response(
          JSON.stringify({
            detail: {
              error: "invalid_token",
              error_description:
                "Authorization header is required (Bearer JWT-AT, wallet session)",
            },
          }),
          {
            status: 401,
            headers: {
              "content-type": "application/json",
              "www-authenticate": 'Bearer error="invalid_token"',
            },
          },
        );
      }
      if (state.dsarForceMode === "agent_token_refused") {
        return new Response(
          JSON.stringify({
            detail: {
              error: "invalid_token",
              error_description:
                "DSAR endpoints require a wallet session token; an agent-client token cannot exercise GDPR Articles 15-21 on behalf of the data subject",
            },
          }),
          {
            status: 401,
            headers: {
              "content-type": "application/json",
              "www-authenticate": 'Bearer error="invalid_token"',
            },
          },
        );
      }
      if (state.dsarForceMode === "rate_limited") {
        return new Response(
          JSON.stringify({
            detail: {
              error: "rate_limited",
              error_description: `DSAR endpoint /${right} is rate-limited to 10 requests per day per principal`,
            },
          }),
          {
            status: 429,
            headers: {
              "content-type": "application/json",
              "retry-after": "86400",
            },
          },
        );
      }
      // Happy path. Article 15 returns a queued marker; Article 20
      // returns the full synchronous dump.
      const requestId = randomBytes(16).toString("hex");
      if (right === "access") {
        const estimated = new Date(
          Date.now() + 30 * 24 * 3600 * 1000,
        )
          .toISOString()
          .replace(/\.\d+Z$/, "Z");
        return new Response(
          JSON.stringify({
            status: "queued",
            request_id: requestId,
            estimated_delivery: estimated,
          }),
          {
            status: 202,
            headers: { "content-type": "application/json" },
          },
        );
      }
      // Article 20 portability dump (synchronous JSON).
      return new Response(
        JSON.stringify({
          schema_version: 1,
          schema_url: "/privacy/dsar/portability-schema.json",
          request_id: requestId,
          principal: {
            principal_id: defaultSub,
            email: "user@example.com",
            display_name: "Alex Example",
            created_at: 1_700_000_000,
            last_login_at: 1_715_000_000,
            erased: false,
            erased_at: null,
            processing_restricted: false,
            marketing_objected: false,
          },
          agent_clients: state.registeredAgents.map((a) => ({
            client_id: a.client_id,
            client_name: a.client_name,
            purpose: a.purpose,
            scopes: ["wallet:read", "wallet:write"],
            redirect_uris: ["https://agent.oid4pay.local/oid4ac/callback"],
            created_at: 1_715_000_000,
            last_used_at: null,
            revoked_at: a.revoked ? 1_715_500_000 : null,
            jkts: [],
          })),
          audit_chain_entries: [],
          revoked_tokens: { jti_count_global: 0, note: "" },
          retention: {},
          recipient_categories: [],
          rights_available: [
            "Article 15 (access)",
            "Article 20 (portability)",
          ],
        }),
        {
          status: 200,
          headers: { "content-type": "application/json" },
        },
      );
    }

    function handlePaymentHistory(target: URL): Response {
      const bearer = bearerFromHeaders();
      const fromIso = target.searchParams.get("from") ?? undefined;
      const toIso = target.searchParams.get("to") ?? undefined;
      const includeDisputed =
        (target.searchParams.get("include_disputed") ?? "false") === "true";
      const eventTypes = includeDisputed
        ? ["oid4ac.payment.succeeded", "oid4ac.payment.disputed"]
        : ["oid4ac.payment.succeeded"];
      const rawLimit = target.searchParams.get("limit");
      const parsedLimit =
        rawLimit !== null && rawLimit.length > 0 ? Number(rawLimit) : 50;
      const limit = Number.isFinite(parsedLimit)
        ? Math.min(Math.max(Math.floor(parsedLimit), 1), 200)
        : 50;
      state.auditChainCalls.push({
        bearer,
        from_iso: fromIso,
        to_iso: toIso,
        include_disputed: includeDisputed,
        limit,
      });
      if (bearer.length === 0) {
        return new Response(
          JSON.stringify({
            detail: {
              error: "invalid_token",
              error_description:
                "Authorization header is required (Bearer JWT-AT, wallet session)",
            },
          }),
          {
            status: 401,
            headers: {
              "content-type": "application/json",
              "www-authenticate": 'Bearer error="invalid_token"',
            },
          },
        );
      }
      if (state.auditChainForceMode === "agent_token_refused") {
        return new Response(
          JSON.stringify({
            detail: {
              error: "invalid_token",
              error_description:
                "audit chain query requires a wallet session token; an agent-client token cannot enumerate principal-scoped audit entries",
            },
          }),
          {
            status: 401,
            headers: {
              "content-type": "application/json",
              "www-authenticate": 'Bearer error="invalid_token"',
            },
          },
        );
      }
      if (state.auditChainForceMode === "principal_mismatch") {
        return new Response(
          JSON.stringify({
            detail: {
              error: "principal_mismatch",
              error_description:
                "principal_id resolved from the bearer does not match the audit-chain principal scope",
            },
          }),
          {
            status: 403,
            headers: { "content-type": "application/json" },
          },
        );
      }
      if (state.auditChainForceMode === "rate_limited") {
        return new Response(
          JSON.stringify({
            detail: {
              error: "rate_limited",
              error_description:
                "payment history endpoint is rate-limited to 30 requests per minute per principal",
            },
          }),
          {
            status: 429,
            headers: {
              "content-type": "application/json",
              "retry-after": "60",
            },
          },
        );
      }
      if (state.auditChainForceMode === "disabled") {
        return new Response(
          JSON.stringify({
            detail: {
              error: "service_unavailable",
              error_description:
                "wallet payment history is disabled on this deployment",
            },
          }),
          {
            status: 503,
            headers: { "content-type": "application/json" },
          },
        );
      }
      // Happy-path filter pipeline. The fake resolves the principal
      // from the bearer's `sub` claim and includes only entries whose
      // `principal_id` matches; this mirrors the AS's IDOR-safe
      // filter without re-implementing the audit-chain envelope.
      let principalSub = defaultSub;
      try {
        const claims = decodeJwt(bearer) as Record<string, unknown>;
        if (typeof claims.sub === "string" && claims.sub.length > 0) {
          principalSub = claims.sub;
        }
      } catch {
        // Fall through with the default sub; the test that exercises
        // this branch feeds a non-JWT bearer to force the path.
      }
      const fromTs =
        fromIso !== undefined ? Date.parse(fromIso) : Number.NEGATIVE_INFINITY;
      const toTs =
        toIso !== undefined ? Date.parse(toIso) : Number.POSITIVE_INFINITY;
      const eventTypeSet = new Set(eventTypes);
      let filtered = state.auditChainEntries.filter((entry) => {
        if (entry.principal_id !== principalSub) {
          return false;
        }
        const entryTs = Date.parse(entry.ts);
        if (Number.isFinite(fromTs) && entryTs < (fromTs as number)) {
          return false;
        }
        if (Number.isFinite(toTs) && entryTs > (toTs as number)) {
          return false;
        }
        if (eventTypeSet.size > 0 && !eventTypeSet.has(entry.event)) {
          return false;
        }
        return true;
      });
      // Stable ordering by seq.
      filtered = [...filtered].sort((a, b) => a.seq - b.seq);
      if (filtered.length > limit) {
        filtered = filtered.slice(0, limit);
      }
      // The AS owns the projection from chain entry to payment row;
      // the fake mirrors it so the MCP tests exercise the wire shape
      // the tool actually receives.
      const rows = filtered.map((entry) => {
        const payload = entry.payload;
        let status: string;
        if (entry.event === "oid4ac.payment.succeeded") {
          status = "succeeded";
        } else {
          const raw = payload.dispute_status;
          status =
            raw === "won"
              ? "disputed_won"
              : raw === "lost"
                ? "disputed_lost"
                : "disputed_pending";
        }
        const actor = entry.actor;
        const row: Record<string, unknown> = {
          payment_intent_id:
            payload.payment_intent_id ?? payload.payment_intent ?? "",
          merchant_audience:
            payload.merchant_audience ?? payload.merchant ?? entry.tenant_id,
          amount_minor: payload.amount_minor ?? payload.amount,
          currency: payload.currency,
          processed_at_iso: payload.processed_at_iso ?? entry.ts,
          status,
          mandate_id: payload.mandate_id ?? "",
          agent_client_id:
            actor.kind === "agent" && typeof actor.id === "string"
              ? actor.id
              : "",
        };
        if (typeof payload.receipt_url === "string") {
          row.receipt_url = payload.receipt_url;
        }
        return row;
      });
      return new Response(
        JSON.stringify({
          payments: rows,
          total_count: rows.length,
          has_more: rows.length >= limit,
        }),
        {
          status: 200,
          headers: { "content-type": "application/json" },
        },
      );
    }

    async function handlePar(): Promise<Response> {
      if (!nonceServed) {
        nonceServed = true;
        return new Response(
          JSON.stringify({ error: "use_dpop_nonce" }),
          {
            status: 401,
            headers: {
              "content-type": "application/json",
              "www-authenticate": 'DPoP error="use_dpop_nonce"',
              "dpop-nonce": "test-nonce-" + randomBytes(8).toString("base64url"),
            },
          },
        );
      }
      const refused = await refuseUnlessSignedAsAgent("POST", url);
      if (refused !== undefined) return refused;
      const requestUri = `urn:ietf:params:oauth:request_uri:${randomBytes(16).toString("base64url")}`;
      state.lastParRequestUri = requestUri;
      // Persist the scope + resource the PAR carried so the token
      // endpoint mints them verbatim into the AT.
      const parsed = new URLSearchParams(body ?? "");
      const parScope = parsed.get("scope") ?? "openid";
      let parAuthorizationDetails: Array<Record<string, unknown>> = [];
      try {
        const decoded = JSON.parse(
          parsed.get("authorization_details") ?? "[]",
        ) as unknown;
        if (Array.isArray(decoded)) {
          parAuthorizationDetails = decoded as Array<Record<string, unknown>>;
        }
      } catch {
        parAuthorizationDetails = [];
      }
      parRecords.set(requestUri, {
        scope: parScope,
        resource: parsed.get("resource") ?? "https://shop.example.com",
        authorizationDetails: parAuthorizationDetails,
      });
      // Surface the scope on the state so a test can assert the scope
      // the agent requested (the AT-minting path already reads it via
      // parRecords; this exposes it without touching that private map).
      state.lastParScope = parScope;
      // The authorization_details form field is a JSON string. Decode it
      // so a test can assert the agent bound the offer_digest (and any
      // other mandate claims) into the request the AS mints the mandate
      // from. A malformed or absent field leaves the capture undefined.
      const rawAuthzDetails = parsed.get("authorization_details");
      if (rawAuthzDetails !== null) {
        try {
          const decoded = JSON.parse(rawAuthzDetails) as unknown;
          state.lastParAuthorizationDetails = Array.isArray(decoded)
            ? (decoded as Array<Record<string, unknown>>)
            : undefined;
        } catch {
          state.lastParAuthorizationDetails = undefined;
        }
      } else {
        state.lastParAuthorizationDetails = undefined;
      }
      return new Response(
        JSON.stringify({ request_uri: requestUri, expires_in: parExpiresIn }),
        {
          status: 201,
          headers: {
            "content-type": "application/json",
            "cache-control": "no-store",
          },
        },
      );
    }

    function handleAuthorize(target: URL): Response {
      const requestUri = target.searchParams.get("request_uri");
      if (requestUri === null || !parRecords.has(requestUri)) {
        return new Response("invalid request_uri", { status: 400 });
      }
      const parForScan = parRecords.get(requestUri)!;
      const scanRequested = parForScan.authorizationDetails.some(
        (entry) => entry["consent_mode_hint"] === "scan",
      );
      if (
        config.scanConsent === "always" ||
        (config.scanConsent === "on_hint" && scanRequested)
      ) {
        // The AS shape for scan consent: 200 JSON, no redirect, no code.
        const authorizationId = `authz-${randomBytes(8).toString("base64url")}`;
        const approvalCode = randomBytes(3).toString("hex").toUpperCase();
        state.pendingApprovals.set(requestUri, {
          status: "pending",
          authorizationId,
          approvalCode,
          code: undefined,
        });
        const pendingExpiresIn = config.pendingExpiresIn ?? 900;
        return new Response(
          JSON.stringify({
            status: "pending",
            approval_code: approvalCode,
            approve_url: `${FAKE_APPROVE_URL}?authorization_id=${authorizationId}`,
            authorization_id: authorizationId,
            ...(pendingExpiresIn === "omit"
              ? {}
              : {
                  expires_in:
                    pendingExpiresIn === "invalid" ? "soon" : pendingExpiresIn,
                }),
          }),
          {
            status: 200,
            headers: { "content-type": "application/json" },
          },
        );
      }
      const code = `code-${randomBytes(8).toString("base64url")}`;
      state.lastIssuedCode = code;
      // Carry the PAR record forward by recording the code's scope.
      const par = parRecords.get(requestUri)!;
      parRecords.set(code, par);
      parRecords.delete(requestUri);
      const redirect = new URL("https://agent.oid4pay.local/oid4ac/callback");
      redirect.searchParams.set("code", code);
      redirect.searchParams.set("state", "test-state");
      redirect.searchParams.set("iss", issuer);
      return new Response(null, {
        status: 302,
        headers: { location: redirect.toString() },
      });
    }

    function handleParStatus(requestUri: string): Response {
      state.statusPolls += 1;
      const pending = state.pendingApprovals.get(requestUri);
      if (pending === undefined) {
        return new Response(
          JSON.stringify({
            error: "not_found",
            error_description:
              "no scan-mode pending authorization for this request_uri",
          }),
          { status: 404, headers: { "content-type": "application/json" } },
        );
      }
      const out: Record<string, string> = {
        status: pending.status,
        authorization_id: pending.authorizationId,
      };
      if (pending.status === "approved") {
        // Mint the code once on the first approved poll; a re-poll
        // returns the same code, as the AS does.
        if (pending.code === undefined) {
          const code = `code-${randomBytes(8).toString("base64url")}`;
          const par = parRecords.get(requestUri);
          if (par !== undefined) {
            parRecords.set(code, par);
            parRecords.delete(requestUri);
          }
          pending.code = code;
          state.lastIssuedCode = code;
        }
        out.code = pending.code;
      }
      return new Response(JSON.stringify(out), {
        status: 200,
        headers: {
          "content-type": "application/json",
          "cache-control": "no-store",
        },
      });
    }

    // What the AS checks before it reads a PAR or token request: an
    // ML-DSA-65 DPoP proof for this method and URL that verifies under
    // its own header jwk, and an ML-DSA-65 client assertion (the fake
    // does not hold the client's registered key, so it checks the alg
    // only). Answers the 400 the AS sends, or undefined when both pass.
    async function refuseUnlessSignedAsAgent(
      htm: string,
      htu: string,
    ): Promise<Response | undefined> {
      const proof = headers["dpop"] ?? "";
      let headerJwk: unknown;
      try {
        headerJwk = decodeProtectedHeader(proof)["jwk"];
      } catch {
        headerJwk = undefined;
      }
      const checked = await verifyDPoPProof({
        proof,
        expectedMethod: htm,
        expectedUrl: htu,
        publicJwk: (headerJwk ?? {}) as Record<string, unknown>,
      });
      if (!checked.ok) {
        return jsonError(400, "invalid_dpop_proof", checked.reason ?? "invalid DPoP proof");
      }
      const assertion = new URLSearchParams(body ?? "").get("client_assertion");
      if (assertion !== null) {
        let alg: unknown;
        try {
          alg = decodeProtectedHeader(assertion)["alg"];
        } catch {
          alg = undefined;
        }
        if (alg !== ALG) {
          return jsonError(400, "invalid_client", `client_assertion alg ${String(alg)} is refused`);
        }
      }
      return undefined;
    }

    function jsonError(status: number, error: string, description: string): Response {
      return new Response(
        JSON.stringify({ error, error_description: description }),
        { status, headers: { "content-type": "application/json" } },
      );
    }

    async function handleToken(): Promise<Response> {
      state.tokenCalls += 1;
      const refused = await refuseUnlessSignedAsAgent("POST", url);
      if (refused !== undefined) return refused;
      const dpopHeader = decodeProtectedHeader(headers["dpop"] ?? "");
      // RFC 7638 thumbprint of the AKP key that proved possession; the
      // AS binds it into cnf.jkt of the AT and the mandate.
      const jkt = jwkThumbprint(dpopHeader["jwk"]);
      // Resolve the PAR record by the code in the form body.
      const tokenForm = new URLSearchParams(body ?? "");
      const code = tokenForm.get("code") ?? "";
      const par = parRecords.get(code);
      const scope = par?.scope ?? "openid payment:initiate";
      const audience = par?.resource ?? "https://shop.example.com";
      parRecords.delete(code);
      // A budget grant approval: the AS assigns the grant_id and returns
      // the granted authorization_details (RFC 9396).
      const grantRequested = (par?.authorizationDetails ?? []).some(
        (entry) => entry["type"] === "oid4pay_budget_grant_v1",
      );
      let grantedDetails: Array<Record<string, unknown>> | undefined;
      if (grantRequested) {
        const grantId = randomBytes(16).toString("base64url");
        state.lastGrantId = grantId;
        grantedDetails = (par?.authorizationDetails ?? []).map((entry) =>
          entry["type"] === "oid4pay_budget_grant_v1"
            ? { ...entry, grant_id: grantId }
            : entry,
        );
      }
      const accessTokenPayload = {
        iss: issuer,
        sub: defaultSub,
        aud: audience,
        exp: Math.floor(Date.now() / 1000) + 300,
        iat: Math.floor(Date.now() / 1000),
        jti: randomBytes(8).toString("base64url"),
        client_id: "client-test",
        scope,
        cnf: { jkt },
        ...(grantedDetails !== undefined
          ? { authorization_details: grantedDetails }
          : {}),
      };
      const asSecretKey = signingKeyPair(signingKey).secretKey;
      const accessToken = signJwt(
        { typ: "at+jwt", alg: ALG, kid: signingKey.kid },
        accessTokenPayload,
        asSecretKey,
      );
      const mandatePayload = {
        iss: issuer,
        sub: "principal-001",
        aud: "https://shop.example.com",
        iat: Math.floor(Date.now() / 1000),
        nbf: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
        vct: "https://schema.oid4pay.com/oid4ac/mandate/v1",
        cnf: { jkt },
        authorization_details: [
          {
            type: "oid4ac_mandate",
            amount_minor: 2599,
            currency: "EUR",
            merchant: "https://shop.example.com",
            line_items: [{ sku: "demo-blanket", qty: 1 }],
          },
        ],
        oid4ac_version: "1.0",
      };
      const mandateJwt = signJwt(
        { typ: "vc+sd-jwt", alg: ALG, kid: signingKey.kid },
        mandatePayload,
        asSecretKey,
      );
      state.lastIssuedAccessToken = accessToken;
      state.lastIssuedMandateJwt = mandateJwt;
      return new Response(
        JSON.stringify({
          access_token: accessToken,
          token_type: "DPoP",
          expires_in: 300,
          refresh_token: `rt-${randomBytes(16).toString("base64url")}`,
          mandate_jwt: mandateJwt,
          scope,
          ...(grantedDetails !== undefined &&
          config.grantDetailsInTokenResponse !== false
            ? { authorization_details: grantedDetails }
            : {}),
        }),
        {
          status: 200,
          headers: {
            "content-type": "application/json",
            "cache-control": "no-store",
          },
        },
      );
    }
  }) as typeof fetch;

  const decide = (
    status: "approved" | "denied",
    requestUri: string | undefined,
  ): void => {
    const key =
      requestUri ?? Array.from(state.pendingApprovals.keys()).pop();
    const pending = key !== undefined ? state.pendingApprovals.get(key) : undefined;
    if (pending === undefined) {
      throw new Error("fakeAs: no pending approval to decide");
    }
    pending.status = status;
  };

  return {
    fetchImpl,
    state,
    approve: (requestUri?: string) => decide("approved", requestUri),
    deny: (requestUri?: string) => decide("denied", requestUri),
  };
}

function normaliseHeaders(input: unknown): Record<string, string> {
  if (input === undefined || input === null) return {};
  if (input instanceof Headers) {
    const out: Record<string, string> = {};
    input.forEach((value, key) => {
      out[key.toLowerCase()] = value;
    });
    return out;
  }
  if (Array.isArray(input)) {
    const out: Record<string, string> = {};
    for (const [k, v] of input) {
      out[k.toLowerCase()] = v;
    }
    return out;
  }
  const obj = input as Record<string, string>;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(obj)) {
    out[k.toLowerCase()] = v;
  }
  return out;
}

// Expose the AS public JWK so tests that verify the issued AT or
// mandate can use it as a verification key.
export async function getAsPublicJwks(state: FakeAsState) {
  return [publicJwkOnly(state.signingKey)];
}

// Helper for round-trip tests: extract the decoded payload of the AT
// the fake last issued.
export function decodeLastAt(state: FakeAsState): Record<string, unknown> {
  if (state.lastIssuedAccessToken === undefined) {
    throw new Error("no AT issued yet");
  }
  return decodeJwt(state.lastIssuedAccessToken) as Record<string, unknown>;
}

export function decodeLastMandate(state: FakeAsState): Record<string, unknown> {
  if (state.lastIssuedMandateJwt === undefined) {
    throw new Error("no mandate issued yet");
  }
  return decodeJwt(state.lastIssuedMandateJwt) as Record<string, unknown>;
}
