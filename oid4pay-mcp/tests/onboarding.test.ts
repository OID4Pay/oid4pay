// Builder onboarding: one agent client per end user.
//
// registerAgentForUser() runs the dynamic client registration of the
// `oid4pay-mcp register` CLI with the setup token an end user minted in
// the Wallet Portal, and keeps that end user's keys and registration in
// that end user's own store directory. AgentPaymentsClient.fromAgentState
// ({ storeDir }) then acts for exactly that end user.

import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { AgentPaymentsClient, registerAgentForUser } from "../src/agent-sdk.js";
import { HttpStatusError } from "../src/lib/oid4ac.js";
import { readRegistration } from "../src/server/state.js";

import { buildFakeAs } from "./fakeAs.js";
import { startMcpWorld, type McpWorld } from "./orderWorld.js";

const AS_URL = "https://as.oid4pay.com";

let root: string;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "oid4pay-mcp-onboarding-"));
});

afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

function registerBodies(fake: Awaited<ReturnType<typeof buildFakeAs>>) {
  return fake.state.events
    .filter((e) => e.url.endsWith("/oauth/register"))
    .map((e) => JSON.parse(e.body ?? "{}") as Record<string, unknown>);
}

describe("registerAgentForUser", () => {
  it("registers with the setup token and keeps keys and registration in the store directory", async () => {
    const fake = await buildFakeAs({ asUrl: AS_URL });
    const storeDir = join(root, "user-alice");
    const reg = await registerAgentForUser({
      setupToken: "alice-setup-token",
      asUrl: AS_URL,
      storeDir,
      clientName: "Acme shopping agent",
      fetchImpl: fake.fetchImpl,
    });
    expect(reg).toEqual({
      clientId: "client-alice-setup-token",
      asUrl: AS_URL,
      storeDir,
    });

    const [body] = registerBodies(fake);
    expect(body).toMatchObject({
      setup_token: "alice-setup-token",
      client_type: "agent",
      token_endpoint_auth_method: "private_key_jwt",
      redirect_uris: ["http://127.0.0.1:8765/oid4ac/callback"],
      client_name: "Acme shopping agent",
    });
    // DPoP and private_key_jwt keys are distinct.
    expect(body!.dpop_jwk).not.toEqual(body!.private_key_jwt_jwk);

    const record = await readRegistration(storeDir);
    expect(record).toMatchObject({
      client_id: "client-alice-setup-token",
      as_url: AS_URL,
      redirect_uris: ["http://127.0.0.1:8765/oid4ac/callback"],
    });
    for (const file of ["client.json", "dpop_jwk.json", "client_assertion_jwk.json"]) {
      expect((await stat(join(storeDir, file))).mode & 0o777).toBe(0o600);
    }
  });

  it("gives each end user its own client and keys; fromAgentState acts for the end user of the store", async () => {
    const fake = await buildFakeAs({ asUrl: AS_URL });
    const alice = await registerAgentForUser({
      setupToken: "alice",
      asUrl: AS_URL,
      storeDir: join(root, "alice"),
      redirectUris: ["https://builder.example.com/oid4pay/callback"],
      fetchImpl: fake.fetchImpl,
    });
    const bob = await registerAgentForUser({
      setupToken: "bob",
      asUrl: AS_URL,
      storeDir: join(root, "bob"),
      fetchImpl: fake.fetchImpl,
    });
    expect(alice.clientId).not.toBe(bob.clientId);
    const [aliceBody, bobBody] = registerBodies(fake);
    expect(aliceBody!.dpop_jwk).not.toEqual(bobBody!.dpop_jwk);

    const asAlice = await AgentPaymentsClient.fromAgentState({
      storeDir: alice.storeDir,
      fetchImpl: fake.fetchImpl,
    });
    const asBob = await AgentPaymentsClient.fromAgentState({
      storeDir: bob.storeDir,
      fetchImpl: fake.fetchImpl,
    });
    expect(asAlice.clientId).toBe("client-alice");
    expect(asBob.clientId).toBe("client-bob");

    // A budget request for Alice goes out as Alice's client, with the
    // redirect URI Alice's agent registered.
    const started = await asAlice.requestBudget({
      currency: "EUR",
      maxTotalMinor: 1000,
      maxPerPaymentMinor: 500,
      validDays: 2,
    });
    expect(started.status).not.toBe("failed");
    const par = fake.state.events.find((e) => e.url.endsWith("/oauth/par"))!;
    const form = new URLSearchParams(par.body ?? "");
    expect(form.get("client_id")).toBe("client-alice");
    expect(form.get("redirect_uri")).toBe(
      "https://builder.example.com/oid4pay/callback",
    );
  });

  it("reuses the keys already in the store directory", async () => {
    const fake = await buildFakeAs({ asUrl: AS_URL });
    const storeDir = join(root, "carol");
    await registerAgentForUser({ setupToken: "c1", asUrl: AS_URL, storeDir, fetchImpl: fake.fetchImpl });
    const firstKey = await readFile(join(storeDir, "dpop_jwk.json"), "utf-8");
    await registerAgentForUser({ setupToken: "c2", asUrl: AS_URL, storeDir, fetchImpl: fake.fetchImpl });
    expect(await readFile(join(storeDir, "dpop_jwk.json"), "utf-8")).toBe(firstKey);
    expect((await readRegistration(storeDir))?.client_id).toBe("client-c2");
  });

  it("throws on a refused setup token and writes no registration", async () => {
    const refusing = (async () =>
      new Response(
        JSON.stringify({
          error: "invalid_setup_token",
          error_description: "setup token already used",
        }),
        { status: 400, headers: { "content-type": "application/json" } },
      )) as typeof fetch;
    const storeDir = join(root, "dave");
    const attempt = registerAgentForUser({
      setupToken: "used",
      asUrl: AS_URL,
      storeDir,
      fetchImpl: refusing,
    });
    await expect(attempt).rejects.toBeInstanceOf(HttpStatusError);
    await expect(attempt).rejects.toThrow(/agent_register failed: 400.*invalid_setup_token/);
    expect(await readRegistration(storeDir)).toBeUndefined();
  });

  it("refuses an empty setup token or store directory before any request", async () => {
    let calls = 0;
    const counting = (async () => {
      calls += 1;
      return new Response("{}", { status: 500 });
    }) as typeof fetch;
    await expect(
      registerAgentForUser({ setupToken: "", asUrl: AS_URL, storeDir: root, fetchImpl: counting }),
    ).rejects.toThrow(/setupToken is required/);
    await expect(
      registerAgentForUser({ setupToken: "x", asUrl: AS_URL, storeDir: "", fetchImpl: counting }),
    ).rejects.toThrow(/storeDir is required/);
    expect(calls).toBe(0);
  });
});

describe("agent_register (MCP) registers through the same helper", () => {
  let mcp: McpWorld | undefined;
  afterEach(async () => {
    await mcp?.close();
    mcp = undefined;
  });

  it("persists the client_id and the redirect URIs in the data directory", async () => {
    mcp = await startMcpWorld({ registered: false });
    const reply = await mcp.callTool("agent_register", {
      setup_token: "mcp-user",
      redirect_uris: ["https://builder.example.com/cb"],
      client_name: "MCP agent",
    });
    expect(reply.isError).toBe(false);
    expect(reply.json()).toEqual({
      ok: true,
      client_id: "client-mcp-user",
      as_url: AS_URL,
    });
    expect(await readRegistration()).toMatchObject({
      client_id: "client-mcp-user",
      redirect_uris: ["https://builder.example.com/cb"],
    });
  });
});
