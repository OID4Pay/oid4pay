// MCP tool tests for `agent_payment_history` (UI-friendly projection
// over the audit chain).
//
// Named tests:
//
//   1. test_payment_history_happy_path:
//      3 succeeded + 1 disputed seeded events; the tool surfaces all
//      four payment rows with the payment-centric wire shape.
//   2. test_payment_history_include_disputed_false:
//      include_disputed=false drops the disputed events; only the 3
//      succeeded payments survive.
//   3. test_payment_history_time_range_filter:
//      A narrow [from_iso, to_iso] window drops out-of-range payments.
//   4. test_payment_history_pagination_has_more:
//      limit=2 against 4 payments returns 2 rows and has_more=true so
//      the caller knows to paginate via from_iso.
//   5. test_payment_history_empty_result_set:
//      No payments in the time range; the tool returns an empty
//      payments array (not an error) with total_count=0,
//      has_more=false.
//   6. test_payment_history_total_count_matches:
//      total_count on the response equals payments.length after
//      projection (and matches the audit chain count for the
//      payment-only event-type filter).
//   7. test_payment_history_receipt_url_surfaces:
//      When an audit entry carries `receipt_url` in the payload, the
//      projected row carries it through. When absent the field is
//      omitted from the row.
//   8. test_payment_history_dispute_status_propagates:
//      The disputed payload's `dispute_status` field maps to the
//      UI-facing status string verbatim (won -> disputed_won, lost
//      -> disputed_lost, pending or absent -> disputed_pending).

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

// Wallet-session bearer with `sub=principal-001` so the fake AS scopes
// the chain query to that principal.
// Header: {"alg":"ML-DSA-65","typ":"at+jwt"}
// Claims: {"sub":"principal-001"}
const WALLET_BEARER_A =
  "eyJhbGciOiJNTC1EU0EtNjUiLCJ0eXAiOiJhdCtqd3QifQ." +
  "eyJzdWIiOiJwcmluY2lwYWwtMDAxIn0." +
  "fake-signature-not-validated-by-fake-as";

interface Harness {
  state: FakeAsState;
  client: Client;
  close: () => Promise<void>;
}

async function buildHarness(): Promise<Harness> {
  await loadOrCreateKeys();
  await writeRegistration({
    client_id: "client-test-payment-history",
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
  const client = new Client({
    name: "test-payment-history-client",
    version: "0.0.0",
  });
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

function firstText(result: { content: unknown }): string {
  const arr = result.content as Array<{ type: string; text: string }>;
  expect(Array.isArray(arr)).toBe(true);
  expect(arr.length).toBeGreaterThan(0);
  return arr[0]!.text;
}

/**
 * Seed three successful payments + one disputed payment (pending) on
 * the principal-001 chain. Timestamps span 2026-05-08 through
 * 2026-05-11 so the time-range tests can exercise sub-window
 * filtering.
 */
function seedFourPayments(state: FakeAsState): void {
  state.auditChainEntries.push(
    {
      seq: 11,
      ts: "2026-05-08T09:00:00.000Z",
      event: "oid4ac.payment.succeeded",
      tenant_id: "https://shop.example.com",
      principal_id: "principal-001",
      actor: { kind: "agent", id: "client-agent-a" },
      payload: {
        payment_intent_id: "pay_succ_1",
        merchant_audience: "https://shop.example.com",
        amount_minor: 1299,
        currency: "EUR",
        mandate_id: "m-succ-1",
        agent_client_id: "client-agent-a",
      },
    },
    {
      seq: 12,
      ts: "2026-05-09T10:00:00.000Z",
      event: "oid4ac.payment.succeeded",
      tenant_id: "https://shop.example.com",
      principal_id: "principal-001",
      actor: { kind: "agent", id: "client-agent-a" },
      payload: {
        payment_intent_id: "pay_succ_2",
        merchant_audience: "https://shop.example.com",
        amount_minor: 2499,
        currency: "EUR",
        mandate_id: "m-succ-2",
        agent_client_id: "client-agent-a",
        receipt_url: "https://as.oid4pay.com/receipts/pay_succ_2.jws",
      },
    },
    {
      seq: 13,
      ts: "2026-05-10T11:00:00.000Z",
      event: "oid4ac.payment.succeeded",
      tenant_id: "https://store.example.com",
      principal_id: "principal-001",
      actor: { kind: "agent", id: "client-agent-b" },
      payload: {
        payment_intent_id: "pay_succ_3",
        merchant_audience: "https://store.example.com",
        amount_minor: 4599,
        currency: "EUR",
        mandate_id: "m-succ-3",
        agent_client_id: "client-agent-b",
      },
    },
    {
      seq: 14,
      ts: "2026-05-11T12:00:00.000Z",
      event: "oid4ac.payment.disputed",
      tenant_id: "https://store.example.com",
      principal_id: "principal-001",
      actor: { kind: "agent", id: "client-agent-b" },
      payload: {
        payment_intent_id: "pay_disp_1",
        merchant_audience: "https://store.example.com",
        amount_minor: 8999,
        currency: "EUR",
        mandate_id: "m-disp-1",
        agent_client_id: "client-agent-b",
        dispute_status: "pending",
      },
    },
  );
}

let tempDir: string;

beforeEach(async () => {
  tempDir = await mkdtemp(join(tmpdir(), "oid4pay-mcp-payment-history-"));
  process.env.OID4PAY_MCP_DATA_DIR = tempDir;
});

afterEach(async () => {
  __setWalletClientForTest(null);
  delete process.env.OID4PAY_MCP_DATA_DIR;
  await rm(tempDir, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// 1. test_payment_history_happy_path
// ---------------------------------------------------------------------------

describe("test_payment_history_happy_path", () => {
  it("returns 3 succeeded + 1 disputed payment in the projected shape", async () => {
    const harness = await buildHarness();
    seedFourPayments(harness.state);
    try {
      const result = await harness.client.callTool({
        name: "agent_payment_history",
        arguments: {
          principal_token: WALLET_BEARER_A,
        },
      });
      expect(result.isError ?? false).toBe(false);
      const payload = JSON.parse(firstText(result)) as {
        payments: Array<Record<string, unknown>>;
        total_count: number;
        has_more: boolean;
      };
      expect(payload.payments.length).toBe(4);
      expect(payload.total_count).toBe(4);
      expect(payload.has_more).toBe(false);
      // Validate the projected shape on the first row.
      const first = payload.payments[0]!;
      expect(first.payment_intent_id).toBe("pay_succ_1");
      expect(first.merchant_audience).toBe("https://shop.example.com");
      expect(first.amount_minor).toBe(1299);
      expect(first.currency).toBe("EUR");
      expect(first.status).toBe("succeeded");
      expect(first.mandate_id).toBe("m-succ-1");
      expect(first.agent_client_id).toBe("client-agent-a");
      expect(first.processed_at_iso).toBe("2026-05-08T09:00:00.000Z");
      // The disputed row preserves dispute status.
      const disputed = payload.payments[3]!;
      expect(disputed.payment_intent_id).toBe("pay_disp_1");
      expect(disputed.status).toBe("disputed_pending");
      // The wire call asked the AS for disputed rows too.
      expect(harness.state.auditChainCalls.length).toBe(1);
      const call = harness.state.auditChainCalls[0]!;
      expect(call.bearer).toBe(WALLET_BEARER_A);
      expect(call.include_disputed).toBe(true);
      expect(call.limit).toBe(50);
    } finally {
      await harness.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 2. test_payment_history_include_disputed_false
// ---------------------------------------------------------------------------

describe("test_payment_history_include_disputed_false", () => {
  it("filters out disputed payments when include_disputed=false", async () => {
    const harness = await buildHarness();
    seedFourPayments(harness.state);
    try {
      const result = await harness.client.callTool({
        name: "agent_payment_history",
        arguments: {
          principal_token: WALLET_BEARER_A,
          include_disputed: false,
        },
      });
      expect(result.isError ?? false).toBe(false);
      const payload = JSON.parse(firstText(result)) as {
        payments: Array<{ payment_intent_id: string; status: string }>;
        total_count: number;
      };
      expect(payload.payments.length).toBe(3);
      expect(payload.total_count).toBe(3);
      // No disputed rows reached the projection.
      for (const row of payload.payments) {
        expect(row.status).toBe("succeeded");
      }
      // The wire call asked the AS to leave disputed rows out.
      expect(harness.state.auditChainCalls.length).toBe(1);
      expect(harness.state.auditChainCalls[0]!.include_disputed).toBe(false);
    } finally {
      await harness.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 3. test_payment_history_time_range_filter
// ---------------------------------------------------------------------------

describe("test_payment_history_time_range_filter", () => {
  it("narrows the result set to entries inside the [from_iso, to_iso] window", async () => {
    const harness = await buildHarness();
    seedFourPayments(harness.state);
    try {
      // Window includes only the May 9 + May 10 succeeded entries.
      const result = await harness.client.callTool({
        name: "agent_payment_history",
        arguments: {
          principal_token: WALLET_BEARER_A,
          from_iso: "2026-05-09T00:00:00Z",
          to_iso: "2026-05-10T23:59:59Z",
        },
      });
      expect(result.isError ?? false).toBe(false);
      const payload = JSON.parse(firstText(result)) as {
        payments: Array<{ payment_intent_id: string }>;
        total_count: number;
      };
      expect(payload.payments.length).toBe(2);
      expect(payload.payments[0]!.payment_intent_id).toBe("pay_succ_2");
      expect(payload.payments[1]!.payment_intent_id).toBe("pay_succ_3");
      expect(payload.total_count).toBe(2);
      // The from / to query params reached the AS verbatim.
      const call = harness.state.auditChainCalls[0]!;
      expect(call.from_iso).toBe("2026-05-09T00:00:00Z");
      expect(call.to_iso).toBe("2026-05-10T23:59:59Z");
    } finally {
      await harness.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 4. test_payment_history_pagination_has_more
// ---------------------------------------------------------------------------

describe("test_payment_history_pagination_has_more", () => {
  it("sets has_more=true when limit is reached so the caller can paginate via from_iso", async () => {
    const harness = await buildHarness();
    seedFourPayments(harness.state);
    try {
      const result = await harness.client.callTool({
        name: "agent_payment_history",
        arguments: {
          principal_token: WALLET_BEARER_A,
          limit: 2,
        },
      });
      expect(result.isError ?? false).toBe(false);
      const payload = JSON.parse(firstText(result)) as {
        payments: Array<{ payment_intent_id: string }>;
        total_count: number;
        has_more: boolean;
      };
      expect(payload.payments.length).toBe(2);
      expect(payload.total_count).toBe(2);
      expect(payload.has_more).toBe(true);
      // The wire saw limit=2 verbatim.
      expect(harness.state.auditChainCalls[0]!.limit).toBe(2);
    } finally {
      await harness.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 5. test_payment_history_empty_result_set
// ---------------------------------------------------------------------------

describe("test_payment_history_empty_result_set", () => {
  it("returns an empty payments array (not an error) when no payments match", async () => {
    const harness = await buildHarness();
    seedFourPayments(harness.state);
    try {
      // Window that pre-dates every seeded entry.
      const result = await harness.client.callTool({
        name: "agent_payment_history",
        arguments: {
          principal_token: WALLET_BEARER_A,
          from_iso: "2024-01-01T00:00:00Z",
          to_iso: "2024-12-31T23:59:59Z",
        },
      });
      expect(result.isError ?? false).toBe(false);
      const payload = JSON.parse(firstText(result)) as {
        payments: unknown[];
        total_count: number;
        has_more: boolean;
      };
      expect(payload.payments.length).toBe(0);
      expect(payload.total_count).toBe(0);
      expect(payload.has_more).toBe(false);
    } finally {
      await harness.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 6. test_payment_history_total_count_matches
// ---------------------------------------------------------------------------

describe("test_payment_history_total_count_matches", () => {
  it("total_count equals the projected payments length and matches the audit-chain payment-only count", async () => {
    const harness = await buildHarness();
    // Seed two extra non-payment entries (mandate.issued, token.revoked)
    // alongside the four payments to confirm the event-type filter
    // narrows the wire response so total_count matches only payments.
    seedFourPayments(harness.state);
    harness.state.auditChainEntries.push(
      {
        seq: 1,
        ts: "2026-05-08T08:00:00.000Z",
        event: "oid4ac.mandate.issued",
        tenant_id: "https://shop.example.com",
        principal_id: "principal-001",
        actor: { kind: "principal", id: "principal-001" },
        payload: { mandate_id: "m-succ-1" },
      },
      {
        seq: 99,
        ts: "2026-05-12T13:00:00.000Z",
        event: "oid4ac.token.revoked",
        tenant_id: "https://shop.example.com",
        principal_id: "principal-001",
        actor: { kind: "principal", id: "principal-001" },
        payload: { agent_client_id: "client-agent-a" },
      },
    );
    try {
      const result = await harness.client.callTool({
        name: "agent_payment_history",
        arguments: {
          principal_token: WALLET_BEARER_A,
        },
      });
      expect(result.isError ?? false).toBe(false);
      const payload = JSON.parse(firstText(result)) as {
        payments: unknown[];
        total_count: number;
      };
      expect(payload.payments.length).toBe(4);
      expect(payload.total_count).toBe(payload.payments.length);
      // The event-type filter narrowed the wire response to the four
      // payment events; the mandate.issued + token.revoked entries
      // never reached the projection.
    } finally {
      await harness.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 7. test_payment_history_receipt_url_surfaces
// ---------------------------------------------------------------------------

describe("test_payment_history_receipt_url_surfaces", () => {
  it("propagates receipt_url from the audit payload and omits the field when absent", async () => {
    const harness = await buildHarness();
    seedFourPayments(harness.state);
    try {
      const result = await harness.client.callTool({
        name: "agent_payment_history",
        arguments: {
          principal_token: WALLET_BEARER_A,
        },
      });
      expect(result.isError ?? false).toBe(false);
      const payload = JSON.parse(firstText(result)) as {
        payments: Array<Record<string, unknown>>;
      };
      // pay_succ_2 (seq=12) has the receipt_url in the seed payload.
      const withReceipt = payload.payments.find(
        (row) => row.payment_intent_id === "pay_succ_2",
      )!;
      expect(withReceipt.receipt_url).toBe(
        "https://as.oid4pay.com/receipts/pay_succ_2.jws",
      );
      // pay_succ_1 (seq=11) does not have the receipt_url; the field
      // is omitted (not present as `undefined`, not present at all)
      // so JSON consumers reading it via Object.prototype.hasOwnProperty
      // see the absence cleanly.
      const withoutReceipt = payload.payments.find(
        (row) => row.payment_intent_id === "pay_succ_1",
      )!;
      expect(Object.prototype.hasOwnProperty.call(withoutReceipt, "receipt_url")).toBe(
        false,
      );
    } finally {
      await harness.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 8. test_payment_history_dispute_status_propagates
// ---------------------------------------------------------------------------

describe("test_payment_history_dispute_status_propagates", () => {
  it("maps dispute_status payload values to the UI status string (pending/won/lost)", async () => {
    const harness = await buildHarness();
    // Seed three disputed entries: pending, won, lost.
    harness.state.auditChainEntries.push(
      {
        seq: 21,
        ts: "2026-05-08T09:00:00.000Z",
        event: "oid4ac.payment.disputed",
        tenant_id: "https://shop.example.com",
        principal_id: "principal-001",
        actor: { kind: "agent", id: "client-agent-a" },
        payload: {
          payment_intent_id: "pay_disp_pending",
          merchant_audience: "https://shop.example.com",
          amount_minor: 1299,
          currency: "EUR",
          mandate_id: "m-disp-pending",
          agent_client_id: "client-agent-a",
          dispute_status: "pending",
        },
      },
      {
        seq: 22,
        ts: "2026-05-09T10:00:00.000Z",
        event: "oid4ac.payment.disputed",
        tenant_id: "https://shop.example.com",
        principal_id: "principal-001",
        actor: { kind: "agent", id: "client-agent-a" },
        payload: {
          payment_intent_id: "pay_disp_won",
          merchant_audience: "https://shop.example.com",
          amount_minor: 2499,
          currency: "EUR",
          mandate_id: "m-disp-won",
          agent_client_id: "client-agent-a",
          dispute_status: "won",
        },
      },
      {
        seq: 23,
        ts: "2026-05-10T11:00:00.000Z",
        event: "oid4ac.payment.disputed",
        tenant_id: "https://shop.example.com",
        principal_id: "principal-001",
        actor: { kind: "agent", id: "client-agent-a" },
        payload: {
          payment_intent_id: "pay_disp_lost",
          merchant_audience: "https://shop.example.com",
          amount_minor: 3499,
          currency: "EUR",
          mandate_id: "m-disp-lost",
          agent_client_id: "client-agent-a",
          dispute_status: "lost",
        },
      },
    );
    try {
      const result = await harness.client.callTool({
        name: "agent_payment_history",
        arguments: {
          principal_token: WALLET_BEARER_A,
        },
      });
      expect(result.isError ?? false).toBe(false);
      const payload = JSON.parse(firstText(result)) as {
        payments: Array<{ payment_intent_id: string; status: string }>;
      };
      const pending = payload.payments.find(
        (row) => row.payment_intent_id === "pay_disp_pending",
      )!;
      expect(pending.status).toBe("disputed_pending");
      const won = payload.payments.find(
        (row) => row.payment_intent_id === "pay_disp_won",
      )!;
      expect(won.status).toBe("disputed_won");
      const lost = payload.payments.find(
        (row) => row.payment_intent_id === "pay_disp_lost",
      )!;
      expect(lost.status).toBe("disputed_lost");
    } finally {
      await harness.close();
    }
  });
});

// ---------------------------------------------------------------------------
// 9. test_payment_history_kill_switch_off
//    The endpoint ships behind OID4PAY_WALLET_PAYMENT_HISTORY_ENABLED.
//    A 503 means the operator has not enabled it, so the tool says that
//    rather than reporting a malformed request.
// ---------------------------------------------------------------------------

describe("test_payment_history_kill_switch_off", () => {
  it("surfaces the AS 503 as an operator-facing tool error", async () => {
    const harness = await buildHarness();
    seedFourPayments(harness.state);
    harness.state.auditChainForceMode = "disabled";
    try {
      const result = await harness.client.callTool({
        name: "agent_payment_history",
        arguments: {
          principal_token: WALLET_BEARER_A,
        },
      });
      expect(result.isError).toBe(true);
      expect(firstText(result)).toContain("503");
    } finally {
      await harness.close();
    }
  });
});
