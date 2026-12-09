// MCP tool tests for `agent_dsar_initiate` (data subject access and
// portability under GDPR Articles 15 and 20).
//
// Named tests:
//
//   1. test_dsar_access_happy_path:
//      POST /privacy/dsar/access returns 202 queued; the tool surfaces
//      `{request_id, estimated_delivery}`.
//   2. test_dsar_portability_happy_path:
//      POST /privacy/dsar/portability returns the full JSON dump; the
//      tool streams it back.
//   3. test_dsar_agent_token_refused:
//      AS returns 401 invalid_token; the tool returns isError=true
//      with the operator-facing message.
//   4. test_dsar_rate_limited:
//      AS returns 429 rate_limited; the tool surfaces the per-day cap
//      reason.
//   5. test_dsar_invalid_right_value:
//      `right=erasure` is rejected at the tool layer (zod enum check);
//      the wire never sees a call.
//   6. test_dsar_missing_principal_token:
//      `principal_token` omitted; the tool refuses early via the
//      inputSchema required check.
//
// Strategy:
//   - Seed `OID4PAY_MCP_DATA_DIR` with a real keypair + a registration
//     pointing at AS_URL so the tool's `readRegistration()` succeeds.
//   - Inject the fake AS as the `WalletClient` fetch via the existing
//     `__setWalletClientForTest` seam. The fake's new
//     `/privacy/dsar/{access,portability}` handlers honour the
//     `dsarForceMode` flag on `FakeAsState`, so a test can flip the
//     mode to `agent_token_refused` or `rate_limited` to exercise
//     the error branches without rewriting the route.
//   - Drive the tool via `Client.callTool` over an `InMemoryTransport`
//     linked pair, the same harness `buy_cheapest.test.ts` uses.

import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";

import {
  buildServer,
  __setWalletClientForTest,
} from "../src/server/index.js";
import { WalletClient } from "../src/lib/wallet.js";
import { loadOrCreateKeys, writeRegistration } from "../src/server/state.js";

import { buildFakeAs, type FakeAsState } from "./fakeAs.js";

const AS_URL = "https://as.oid4pay.com";

// A non-empty placeholder JWT-AT. The fake authorization server's DSAR
// handlers do not validate the signature (the real server does that and
// covers it in its own suite). The MCP layer must pass the bearer
// through verbatim; the tests assert that propagation.
const FAKE_WALLET_BEARER =
  "eyJhbGciOiJNTC1EU0EtNjUiLCJ0eXAiOiJhdCtqd3QifQ." +
  "eyJzdWIiOiJwcmluY2lwYWwtMDAxIn0." +
  "fake-signature-not-validated-by-fake-as";

interface Harness {
  state: FakeAsState;
  client: Client;
  close: () => Promise<void>;
}

async function buildHarness(): Promise<Harness> {
  // Persist a registration so the tool's `readRegistration()` lookup
  // succeeds; the tool reads `as_url` from this file.
  await loadOrCreateKeys();
  await writeRegistration({
    client_id: "client-test-dsar",
    as_url: AS_URL,
    registered_at: Math.floor(Date.now() / 1000),
  });

  const fake = await buildFakeAs({ asUrl: AS_URL });
  const walletClient = new WalletClient({
    asUrl: AS_URL,
    fetchImpl: fake.fetchImpl,
  });
  __setWalletClientForTest(walletClient);

  const server = buildServer();
  const [clientTransport, serverTransport] =
    InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test-dsar-client", version: "0.0.0" });
  await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);
  return {
    state: fake.state,
    client,
    close: async () => {
      await client.close();
      await server.close();
      __setWalletClientForTest(null);
    },
  };
}

function firstText(result: unknown): string {
  const arr = (result as { content: unknown }).content as Array<{
    type: string;
    text: string;
  }>;
  expect(Array.isArray(arr)).toBe(true);
  expect(arr.length).toBeGreaterThan(0);
  return arr[0]!.text;
}

let tempDir: string;

beforeEach(async () => {
  tempDir = await mkdtemp(join(tmpdir(), "oid4pay-mcp-dsar-"));
  process.env.OID4PAY_MCP_DATA_DIR = tempDir;
});

afterEach(async () => {
  __setWalletClientForTest(null);
  delete process.env.OID4PAY_MCP_DATA_DIR;
  await rm(tempDir, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// 1. test_dsar_access_happy_path
// ---------------------------------------------------------------------------

describe("test_dsar_access_happy_path", () => {
  it("Article 15 access dump: AS returns 202 queued; tool surfaces request_id + estimated_delivery", async () => {
    const harness = await buildHarness();
    try {
      const result = await harness.client.callTool({
        name: "agent_dsar_initiate",
        arguments: {
          right: "access",
          principal_token: FAKE_WALLET_BEARER,
          delivery_preference: "email",
        },
      });
      expect(result.isError ?? false).toBe(false);
      const payload = JSON.parse(firstText(result)) as {
        status: string;
        request_id: string;
        estimated_delivery: string;
      };
      expect(payload.status).toBe("queued");
      expect(typeof payload.request_id).toBe("string");
      expect(payload.request_id.length).toBeGreaterThan(0);
      // RFC 3339 timestamp ending in Z (UTC).
      expect(payload.estimated_delivery).toMatch(
        /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/,
      );

      // The fake AS recorded one /access call carrying the verbatim
      // bearer and delivery preference.
      expect(harness.state.dsarCalls.length).toBe(1);
      expect(harness.state.dsarCalls[0]!.right).toBe("access");
      expect(harness.state.dsarCalls[0]!.bearer).toBe(FAKE_WALLET_BEARER);
      expect(harness.state.dsarCalls[0]!.delivery_preference).toBe("email");
    } finally {
      await harness.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 2. test_dsar_portability_happy_path
// ---------------------------------------------------------------------------

describe("test_dsar_portability_happy_path", () => {
  it("Article 20 portability dump: AS returns 200 with synchronous JSON; tool streams it back", async () => {
    const harness = await buildHarness();
    try {
      const result = await harness.client.callTool({
        name: "agent_dsar_initiate",
        arguments: {
          right: "portability",
          principal_token: FAKE_WALLET_BEARER,
          delivery_preference: "synchronous_json",
        },
      });
      expect(result.isError ?? false).toBe(false);
      const payload = JSON.parse(firstText(result)) as {
        schema_version: number;
        request_id: string;
        principal: { principal_id: string };
        agent_clients: unknown[];
        audit_chain_entries: unknown[];
      };
      expect(payload.schema_version).toBe(1);
      expect(typeof payload.request_id).toBe("string");
      expect(payload.principal.principal_id).toBe("principal-001");
      expect(Array.isArray(payload.agent_clients)).toBe(true);
      expect(Array.isArray(payload.audit_chain_entries)).toBe(true);

      // The fake AS recorded one /portability call.
      expect(harness.state.dsarCalls.length).toBe(1);
      expect(harness.state.dsarCalls[0]!.right).toBe("portability");
      expect(harness.state.dsarCalls[0]!.delivery_preference).toBe(
        "synchronous_json",
      );
    } finally {
      await harness.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 3. test_dsar_agent_token_refused
// ---------------------------------------------------------------------------

describe("test_dsar_agent_token_refused", () => {
  it("AS returns 401 invalid_token for agent-only tokens; tool surfaces the operator-facing message", async () => {
    const harness = await buildHarness();
    harness.state.dsarForceMode = "agent_token_refused";
    try {
      const result = await harness.client.callTool({
        name: "agent_dsar_initiate",
        arguments: {
          right: "access",
          principal_token: FAKE_WALLET_BEARER,
        },
      });
      expect(result.isError).toBe(true);
      const text = firstText(result);
      expect(text).toMatch(
        /DSAR requires a wallet-session JWT-AT; agent-only tokens are refused/,
      );

      // The bearer was forwarded; the refusal originated at the AS.
      expect(harness.state.dsarCalls.length).toBe(1);
      expect(harness.state.dsarCalls[0]!.bearer).toBe(FAKE_WALLET_BEARER);
    } finally {
      await harness.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 4. test_dsar_rate_limited
// ---------------------------------------------------------------------------

describe("test_dsar_rate_limited", () => {
  it("AS returns 429 rate_limited; tool surfaces the per-day cap reason", async () => {
    const harness = await buildHarness();
    harness.state.dsarForceMode = "rate_limited";
    try {
      const result = await harness.client.callTool({
        name: "agent_dsar_initiate",
        arguments: {
          right: "portability",
          principal_token: FAKE_WALLET_BEARER,
        },
      });
      expect(result.isError).toBe(true);
      const text = firstText(result);
      expect(text).toMatch(
        /rate limited; DSAR caps at 10\/day per principal per endpoint/,
      );
    } finally {
      await harness.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 5. test_dsar_invalid_right_value
// ---------------------------------------------------------------------------

describe("test_dsar_invalid_right_value", () => {
  it("rejects right=erasure at the tool layer (inputSchema enum); the wire never sees the call", async () => {
    const harness = await buildHarness();
    try {
      let caught: unknown;
      try {
        await harness.client.callTool({
          name: "agent_dsar_initiate",
          arguments: {
            right: "erasure",
            principal_token: FAKE_WALLET_BEARER,
          },
        });
      } catch (err) {
        caught = err;
      }
      // The SDK throws an McpError on input schema failure; we accept
      // either the thrown error path or a structured isError reply
      // (different SDK versions surface differently). Whichever path
      // the SDK takes, the upstream AS must NOT have seen the call.
      if (caught !== undefined) {
        const message = String((caught as Error).message ?? caught);
        expect(message).toMatch(/right/i);
      }
      expect(harness.state.dsarCalls.length).toBe(0);
    } finally {
      await harness.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 6. test_dsar_missing_principal_token
// ---------------------------------------------------------------------------

describe("test_dsar_missing_principal_token", () => {
  it("refuses early when principal_token is omitted (inputSchema required check)", async () => {
    const harness = await buildHarness();
    try {
      let caught: unknown;
      try {
        await harness.client.callTool({
          name: "agent_dsar_initiate",
          arguments: {
            right: "access",
            // principal_token deliberately omitted.
          },
        });
      } catch (err) {
        caught = err;
      }
      if (caught !== undefined) {
        const message = String((caught as Error).message ?? caught);
        expect(message).toMatch(/principal_token/i);
      }
      // The wire never saw the call: the inputSchema gate fires before
      // the tool body executes.
      expect(harness.state.dsarCalls.length).toBe(0);
    } finally {
      await harness.close();
    }
  });
});
