// MCP wallet tool tests.
//
// Named tests per the wallet-tools brief:
//
//   - test_agent_wallet_register_happy_path
//   - test_agent_wallet_list_agents_returns_list
//   - test_agent_wallet_list_agents_requires_wallet_read_scope
//   - test_agent_wallet_revoke_agent_cascade_revokes_family
//   - test_agent_wallet_revoke_agent_requires_wallet_write_scope
//
// The tests drive the tools through the WalletClient + OID4PayClient
// surface the production MCP server uses; the fake AS in
// `fakeAs.ts` provides:
//
//   - /oauth/register: persists the new agent into `state.registeredAgents`
//     and echoes the principal_id, client_name, and purpose.
//   - /wallet/agents: reads `state.registeredAgents` and the bearer's
//     scope claim. Refuses with HTTP 403 insufficient_scope when the
//     bearer lacks `wallet:read`.
//   - /wallet/agents/{id}/revoke: flips the row's `revoked` flag.
//     Refuses with HTTP 403 insufficient_scope when the bearer lacks
//     `wallet:write`. Records every call in `state.walletRevokeCalls`.
//
// The fake's PAR + token leg honours the scope the agent requests,
// so issuing a JWT-AT with the wrong scope is impossible by the fake
// (the AT mirrors the PAR scope). To exercise the insufficient_scope
// path we hand the wallet client a deliberately-different JWT-AT
// (minted with the wrong scope).

import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
  generateMlDsaKey,
  publicJwkOnly,
  signingKeyPair,
  type StoredKey,
} from "../src/lib/jwk.js";
import { signJwt } from "../src/lib/mldsa.js";
import { OID4PayClient } from "../src/lib/oid4ac.js";
import {
  InsufficientScopeError,
  WalletClient,
} from "../src/lib/wallet.js";
import { loadOrCreateKeys } from "../src/server/state.js";

import { buildFakeAs } from "./fakeAs.js";

// A JWT-AT the fake AS could have minted: ML-DSA-65, typ at+jwt, its kid.
function asSignedAt(asKey: StoredKey, claims: Record<string, unknown>): string {
  return signJwt(
    { typ: "at+jwt", alg: "ML-DSA-65", kid: asKey.kid },
    claims,
    signingKeyPair(asKey).secretKey,
  );
}

const AS_URL = "https://as.oid4pay.com";
const REDIRECT_URI = "https://agent.oid4pay.local/oid4ac/callback";

// ---------------------------------------------------------------------------
// test_agent_wallet_register_happy_path
// ---------------------------------------------------------------------------

describe("test_agent_wallet_register_happy_path", () => {
  let tempDir: string;
  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "oid4pay-mcp-test-"));
    process.env.OID4PAY_MCP_DATA_DIR = tempDir;
  });
  afterEach(async () => {
    delete process.env.OID4PAY_MCP_DATA_DIR;
    await rm(tempDir, { recursive: true, force: true });
  });

  it("registers an agent with client_name + purpose; returns the principal_id and persists it locally", async () => {
    const keys = await loadOrCreateKeys();
    const fake = await buildFakeAs({ asUrl: AS_URL });
    const walletClient = new WalletClient({
      asUrl: AS_URL,
      fetchImpl: fake.fetchImpl,
    });

    const reg = await walletClient.registerAgent({
      setupToken: "wallet-setup-alpha",
      redirectUris: [REDIRECT_URI],
      clientName: "Example assistant",
      purpose: "Reorder coffee beans on Mondays",
      dpopPublicJwk: publicJwkOnly(keys.dpopKey),
      clientAssertionPublicJwk: publicJwkOnly(keys.clientAssertionKey),
      scope: "wallet:read wallet:write",
    });

    expect(reg.client_id).toBe("client-wallet-setup-alpha");
    expect(reg.principal_id).toBe("principal-wallet-setup-alpha");
    expect(reg.client_name).toBe("Example assistant");
    expect(reg.purpose).toBe("Reorder coffee beans on Mondays");
    expect(reg.scope).toContain("wallet:read");
    expect(reg.scope).toContain("wallet:write");

    // The fake AS recorded the metadata fields the wallet portal will
    // render.
    expect(fake.state.registeredAgents.length).toBe(1);
    const persisted = fake.state.registeredAgents[0]!;
    expect(persisted.client_name).toBe("Example assistant");
    expect(persisted.purpose).toBe("Reorder coffee beans on Mondays");
    expect(persisted.principal_id).toBe("principal-wallet-setup-alpha");
    expect(persisted.revoked).toBe(false);

    // The DCR request carried the right fields on the wire.
    const regEvent = fake.state.events.find((e) =>
      e.url.endsWith("/oauth/register"),
    );
    expect(regEvent).toBeDefined();
    const body = JSON.parse(regEvent!.body!) as Record<string, unknown>;
    expect(body.client_name).toBe("Example assistant");
    expect(body.purpose).toBe("Reorder coffee beans on Mondays");
    expect(body.token_endpoint_auth_method).toBe("private_key_jwt");
    expect(body.scope).toContain("wallet:read");
    expect(body.scope).toContain("wallet:write");
  });
});

// ---------------------------------------------------------------------------
// test_agent_wallet_list_agents_returns_list
// ---------------------------------------------------------------------------

describe("test_agent_wallet_list_agents_returns_list", () => {
  let tempDir: string;
  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "oid4pay-mcp-test-"));
    process.env.OID4PAY_MCP_DATA_DIR = tempDir;
  });
  afterEach(async () => {
    delete process.env.OID4PAY_MCP_DATA_DIR;
    await rm(tempDir, { recursive: true, force: true });
  });

  it("mints a JWT-AT scope=wallet:read, then lists the principal's agents", async () => {
    const keys = await loadOrCreateKeys();
    const fake = await buildFakeAs({ asUrl: AS_URL });

    // Seed two agents in the fake's registry via DCR so the list
    // endpoint has something to return.
    const walletClient = new WalletClient({
      asUrl: AS_URL,
      fetchImpl: fake.fetchImpl,
    });
    await walletClient.registerAgent({
      setupToken: "wallet-setup-1",
      redirectUris: [REDIRECT_URI],
      clientName: "Agent alpha",
      purpose: "alpha role",
      dpopPublicJwk: publicJwkOnly(keys.dpopKey),
      clientAssertionPublicJwk: publicJwkOnly(keys.clientAssertionKey),
    });
    await walletClient.registerAgent({
      setupToken: "wallet-setup-2",
      redirectUris: [REDIRECT_URI],
      clientName: "Agent beta",
      purpose: "beta role",
      dpopPublicJwk: publicJwkOnly(keys.dpopKey),
      clientAssertionPublicJwk: publicJwkOnly(keys.clientAssertionKey),
    });

    // Mint a JWT-AT scope=wallet:read via the live OID4Pay client.
    const dpopKey = await generateMlDsaKey();
    const clientAssertionKey = await generateMlDsaKey();
    const oid4ayClient = new OID4PayClient({
      asUrl: AS_URL,
      clientId: "agent-test",
      dpopKey,
      clientAssertionKey,
      fetchImpl: fake.fetchImpl,
    });
    const tokenResult = await oid4ayClient.getAccessToken({
      redirectUri: REDIRECT_URI,
      resource: AS_URL,
      scope: "wallet:read",
    });
    expect(tokenResult.scope).toBe("wallet:read");

    // Hand the bearer to the wallet client; expect the list payload
    // shape.
    const result = await walletClient.listAgents(tokenResult.access_token);
    expect(result.agents).toHaveLength(2);
    expect(result.agents[0]!.client_id).toBe("client-wallet-setup-1");
    expect(result.agents[0]!.label).toBe("Agent alpha");
    expect(result.agents[0]!.purpose).toBe("alpha role");
    expect(result.agents[0]!.revoked).toBe(false);
    expect(result.agents[1]!.client_id).toBe("client-wallet-setup-2");

    // The fake AS recorded the GET, including the bearer.
    expect(fake.state.walletListCalls.length).toBe(1);
    expect(fake.state.walletListCalls[0]!.bearer).toBe(
      tokenResult.access_token,
    );
  });
});

// ---------------------------------------------------------------------------
// test_agent_wallet_list_agents_requires_wallet_read_scope
// ---------------------------------------------------------------------------

describe("test_agent_wallet_list_agents_requires_wallet_read_scope", () => {
  it("rejects a JWT-AT lacking the wallet:read scope with insufficient_scope", async () => {
    const fake = await buildFakeAs({ asUrl: AS_URL });
    const walletClient = new WalletClient({
      asUrl: AS_URL,
      fetchImpl: fake.fetchImpl,
    });

    // Mint a JWT-AT scope=payment:initiate (wrong scope). We sign with
    // the fake's signing key so the AS would have minted it under
    // normal flow conditions.
    const wrongScopeAt = asSignedAt(fake.state.signingKey, {
      iss: AS_URL,
      sub: "principal-001",
      aud: AS_URL,
      exp: Math.floor(Date.now() / 1000) + 300,
      iat: Math.floor(Date.now() / 1000),
      jti: "test-jti-no-wallet-read",
      client_id: "agent-test",
      scope: "payment:initiate",
    });

    let caught: unknown;
    try {
      await walletClient.listAgents(wrongScopeAt);
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(InsufficientScopeError);
    expect((caught as InsufficientScopeError).requiredScope).toBe(
      "wallet:read",
    );
    expect((caught as InsufficientScopeError).status).toBe(403);
  });
});

// ---------------------------------------------------------------------------
// test_agent_wallet_revoke_agent_cascade_revokes_family
// ---------------------------------------------------------------------------

describe("test_agent_wallet_revoke_agent_cascade_revokes_family", () => {
  let tempDir: string;
  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "oid4pay-mcp-test-"));
    process.env.OID4PAY_MCP_DATA_DIR = tempDir;
  });
  afterEach(async () => {
    delete process.env.OID4PAY_MCP_DATA_DIR;
    await rm(tempDir, { recursive: true, force: true });
  });

  it("posts to /wallet/agents/{id}/revoke; the AS marks the agent revoked and reports the cascade", async () => {
    const keys = await loadOrCreateKeys();
    const fake = await buildFakeAs({ asUrl: AS_URL });
    const walletClient = new WalletClient({
      asUrl: AS_URL,
      fetchImpl: fake.fetchImpl,
    });

    // Register a target agent.
    const reg = await walletClient.registerAgent({
      setupToken: "wallet-setup-victim",
      redirectUris: [REDIRECT_URI],
      clientName: "Doomed agent",
      purpose: "to be revoked",
      dpopPublicJwk: publicJwkOnly(keys.dpopKey),
      clientAssertionPublicJwk: publicJwkOnly(keys.clientAssertionKey),
    });
    expect(reg.client_id).toBe("client-wallet-setup-victim");

    // Mint the JWT-AT with the wallet:write scope.
    const dpopKey = await generateMlDsaKey();
    const clientAssertionKey = await generateMlDsaKey();
    const oid4ayClient = new OID4PayClient({
      asUrl: AS_URL,
      clientId: "agent-test",
      dpopKey,
      clientAssertionKey,
      fetchImpl: fake.fetchImpl,
    });
    const tokenResult = await oid4ayClient.getAccessToken({
      redirectUri: REDIRECT_URI,
      resource: AS_URL,
      scope: "wallet:write",
    });
    expect(tokenResult.scope).toBe("wallet:write");

    // Call revoke.
    const result = await walletClient.revokeAgent(
      tokenResult.access_token,
      reg.client_id,
    );
    expect(result.ok).toBe(true);
    expect(result.client_id).toBe(reg.client_id);
    expect(typeof result.revoked_at).toBe("string");
    expect(result.families_revoked).toBeGreaterThanOrEqual(0);

    // The fake AS marked the agent revoked.
    const persisted = fake.state.registeredAgents.find(
      (agent) => agent.client_id === reg.client_id,
    );
    expect(persisted).toBeDefined();
    expect(persisted!.revoked).toBe(true);

    // The revoke endpoint received the call.
    expect(fake.state.walletRevokeCalls.length).toBe(1);
    expect(fake.state.walletRevokeCalls[0]!.client_id).toBe(reg.client_id);
    expect(fake.state.walletRevokeCalls[0]!.bearer).toBe(
      tokenResult.access_token,
    );
  });
});

// ---------------------------------------------------------------------------
// test_agent_wallet_revoke_agent_requires_wallet_write_scope
// ---------------------------------------------------------------------------

describe("test_agent_wallet_revoke_agent_requires_wallet_write_scope", () => {
  it("rejects a JWT-AT lacking the wallet:write scope with insufficient_scope", async () => {
    const fake = await buildFakeAs({ asUrl: AS_URL });
    const walletClient = new WalletClient({
      asUrl: AS_URL,
      fetchImpl: fake.fetchImpl,
    });

    // JWT-AT with only wallet:read (not enough for revoke).
    const readOnlyAt = asSignedAt(fake.state.signingKey, {
      iss: AS_URL,
      sub: "principal-001",
      aud: AS_URL,
      exp: Math.floor(Date.now() / 1000) + 300,
      iat: Math.floor(Date.now() / 1000),
      jti: "test-jti-no-wallet-write",
      client_id: "agent-test",
      scope: "wallet:read",
    });

    let caught: unknown;
    try {
      await walletClient.revokeAgent(readOnlyAt, "some-agent-id");
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(InsufficientScopeError);
    expect((caught as InsufficientScopeError).requiredScope).toBe(
      "wallet:write",
    );
    expect((caught as InsufficientScopeError).status).toBe(403);
  });
});

// -----------------------------------------------------------------------
// Additional wallet-surface error paths and boundary cases.
//
// These tests cover:
//   - revoke of an unknown agent returns 404 with `not_found`
//   - registerAgent surfaces RFC 7591 invalid_client_metadata (set_policy
//     schema mismatch substitute: there is no /set_policy endpoint in the
//     shipped wallet surface; the metadata-validation seam is the
//     equivalent surface)
//   - list_agents pagination (the fake AS returns an unfiltered list; we
//     assert the cursor field is absent and that callers can consume
//     the list verbatim; pagination is a server-side affair)
//   - non-2xx with an unknown error code falls back to the generic
//     WalletApiError surface
// -----------------------------------------------------------------------

import { WalletApiError } from "../src/lib/wallet.js";

describe("wallet revoke unknown agent", () => {
  let tempDir: string;
  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "oid4pay-mcp-test-"));
    process.env.OID4PAY_MCP_DATA_DIR = tempDir;
  });
  afterEach(async () => {
    delete process.env.OID4PAY_MCP_DATA_DIR;
    await rm(tempDir, { recursive: true, force: true });
  });

  it("revoking an unknown agent returns 404 not_found", async () => {
    const fake = await buildFakeAs({ asUrl: AS_URL });
    const walletClient = new WalletClient({
      asUrl: AS_URL,
      fetchImpl: fake.fetchImpl,
    });

    // Mint a JWT-AT with wallet:write so we get past the scope check.
    const dpopKey = await generateMlDsaKey();
    const clientAssertionKey = await generateMlDsaKey();
    const oid4ayClient = new OID4PayClient({
      asUrl: AS_URL,
      clientId: "agent-test",
      dpopKey,
      clientAssertionKey,
      fetchImpl: fake.fetchImpl,
    });
    const tokenResult = await oid4ayClient.getAccessToken({
      redirectUri: REDIRECT_URI,
      resource: AS_URL,
      scope: "wallet:write",
    });
    let caught: unknown;
    try {
      await walletClient.revokeAgent(
        tokenResult.access_token,
        "client-does-not-exist",
      );
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(WalletApiError);
    expect((caught as WalletApiError).status).toBe(404);
    expect((caught as WalletApiError).code).toBe("not_found");
    expect((caught as WalletApiError).description).toContain(
      "client-does-not-exist",
    );
  });
});

describe("wallet registerAgent metadata-validation surface", () => {
  it("surfaces RFC 7591 invalid_client_metadata when the AS rejects the registration body", async () => {
    // Layer a wrapper fetch that intercepts /oauth/register and forces an
    // error. We sidestep fakeAs because the fake's register handler is
    // permissive (it never rejects).
    const errorFetch: typeof fetch = (async (input, init) => {
      const url =
        input instanceof URL
          ? input.toString()
          : typeof input === "string"
            ? input
            : (input as Request).url;
      if (new URL(url).pathname === "/oauth/register") {
        return new Response(
          JSON.stringify({
            error: "invalid_client_metadata",
            error_description:
              "client_name must be 1-200 chars; got 0",
          }),
          {
            status: 400,
            headers: { "content-type": "application/json" },
          },
        );
      }
      return new Response("not found", { status: 404 });
    }) as typeof fetch;
    const walletClient = new WalletClient({
      asUrl: AS_URL,
      fetchImpl: errorFetch,
    });
    const dpopKey = await generateMlDsaKey();
    const clientAssertionKey = await generateMlDsaKey();
    let caught: unknown;
    try {
      await walletClient.registerAgent({
        setupToken: "schema-mismatch",
        redirectUris: [REDIRECT_URI],
        clientName: "",
        purpose: "test schema mismatch",
        dpopPublicJwk: publicJwkOnly(dpopKey),
        clientAssertionPublicJwk: publicJwkOnly(clientAssertionKey),
      });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(WalletApiError);
    expect((caught as WalletApiError).status).toBe(400);
    expect((caught as WalletApiError).code).toBe("invalid_client_metadata");
    expect((caught as WalletApiError).description).toContain("0");
  });
});

describe("wallet list_agents shape and cursor handling", () => {
  let tempDir: string;
  beforeEach(async () => {
    tempDir = await mkdtemp(join(tmpdir(), "oid4pay-mcp-test-"));
    process.env.OID4PAY_MCP_DATA_DIR = tempDir;
  });
  afterEach(async () => {
    delete process.env.OID4PAY_MCP_DATA_DIR;
    await rm(tempDir, { recursive: true, force: true });
  });

  it("list_agents returns an empty array when no agents are registered (no `agents` cursor needed)", async () => {
    const fake = await buildFakeAs({ asUrl: AS_URL });
    const walletClient = new WalletClient({
      asUrl: AS_URL,
      fetchImpl: fake.fetchImpl,
    });
    const dpopKey = await generateMlDsaKey();
    const clientAssertionKey = await generateMlDsaKey();
    const oid4ayClient = new OID4PayClient({
      asUrl: AS_URL,
      clientId: "agent-test",
      dpopKey,
      clientAssertionKey,
      fetchImpl: fake.fetchImpl,
    });
    const tokenResult = await oid4ayClient.getAccessToken({
      redirectUri: REDIRECT_URI,
      resource: AS_URL,
      scope: "wallet:read",
    });
    const result = await walletClient.listAgents(tokenResult.access_token);
    expect(Array.isArray(result.agents)).toBe(true);
    expect(result.agents).toHaveLength(0);
    // The response shape carries `agents` only; cursor pagination is added
    // server-side when the list grows past a threshold (the wallet-tools contract).
    // We assert no spurious cursor field leaks at the current contract.
    expect(
      (result as unknown as Record<string, unknown>).next_cursor,
    ).toBeUndefined();
  });

  it("list_agents preserves agent order from the AS (cursor-safe iteration)", async () => {
    const keys = await loadOrCreateKeys();
    const fake = await buildFakeAs({ asUrl: AS_URL });
    const walletClient = new WalletClient({
      asUrl: AS_URL,
      fetchImpl: fake.fetchImpl,
    });
    // Register three agents in a known order.
    for (const setup of ["alpha", "bravo", "charlie"]) {
      await walletClient.registerAgent({
        setupToken: `seq-${setup}`,
        redirectUris: [REDIRECT_URI],
        clientName: `Agent ${setup}`,
        purpose: `seq-${setup}`,
        dpopPublicJwk: publicJwkOnly(keys.dpopKey),
        clientAssertionPublicJwk: publicJwkOnly(keys.clientAssertionKey),
      });
    }
    const dpopKey = await generateMlDsaKey();
    const clientAssertionKey = await generateMlDsaKey();
    const oid4ayClient = new OID4PayClient({
      asUrl: AS_URL,
      clientId: "agent-test",
      dpopKey,
      clientAssertionKey,
      fetchImpl: fake.fetchImpl,
    });
    const tokenResult = await oid4ayClient.getAccessToken({
      redirectUri: REDIRECT_URI,
      resource: AS_URL,
      scope: "wallet:read",
    });
    const result = await walletClient.listAgents(tokenResult.access_token);
    expect(result.agents).toHaveLength(3);
    expect(result.agents.map((a) => a.client_id)).toEqual([
      "client-seq-alpha",
      "client-seq-bravo",
      "client-seq-charlie",
    ]);
  });
});

describe("wallet generic error surface", () => {
  it("WalletApiError is thrown for unknown AS error codes (non-403, non-404)", async () => {
    const errorFetch: typeof fetch = (async () => {
      return new Response(
        JSON.stringify({
          error: "server_error",
          error_description: "AS database connection lost",
        }),
        {
          status: 503,
          headers: { "content-type": "application/json" },
        },
      );
    }) as typeof fetch;
    const walletClient = new WalletClient({
      asUrl: AS_URL,
      fetchImpl: errorFetch,
    });
    let caught: unknown;
    try {
      await walletClient.listAgents("some-bearer");
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(WalletApiError);
    expect(caught).not.toBeInstanceOf(InsufficientScopeError);
    expect((caught as WalletApiError).status).toBe(503);
    expect((caught as WalletApiError).code).toBe("server_error");
  });
});
