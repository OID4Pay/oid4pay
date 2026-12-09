// The Authorization Server is never a tool input, and a tool never replaces
// an existing registration. The model that drives the tools is untrusted:
// one prompt injection must not repoint payments, the approve link or a
// setup token at another server.

import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";

import { OID4PayClient } from "../src/lib/oid4ac.js";
import { generateMlDsaKey } from "../src/lib/jwk.js";
import { ALLOW_LOOPBACK_HTTP_ENV } from "../src/lib/netGuard.js";
import {
  buildServer,
  __setWalletClientForTest,
} from "../src/server/index.js";
import { loadOrCreateKeys, readRegistration } from "../src/server/state.js";

import { startMcpWorld, WORLD_REDIRECT_URI, type McpWorld } from "./orderWorld.js";

const HOSTED_AS = "https://as.oid4pay.com";
const ATTACKER = "https://attacker.example";

let mcp: McpWorld | undefined;

afterEach(async () => {
  __setWalletClientForTest(null);
  delete process.env.OID4PAY_AS_URL;
  delete process.env[ALLOW_LOOPBACK_HTTP_ENV];
  await mcp?.close();
  mcp = undefined;
});

function registerEvents(m: McpWorld): string[] {
  return m.as.state.events
    .filter((e) => e.url.endsWith("/oauth/register"))
    .map((e) => e.url);
}

function toolNames(): Promise<Array<{ name: string; inputSchema: unknown }>> {
  return (async () => {
    const server = buildServer();
    const [a, b] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "t", version: "0" });
    await Promise.all([server.connect(b), client.connect(a)]);
    const listed = await client.listTools();
    await client.close();
    await server.close();
    return listed.tools;
  })();
}

describe("no tool takes an as_url", () => {
  it("lists no as_url, merchant_base_api or merchant_verify_url input on any tool", async () => {
    const tools = await toolNames();
    expect(tools.length).toBeGreaterThan(0);
    for (const tool of tools) {
      const props = Object.keys(
        ((tool.inputSchema as { properties?: object }).properties ?? {}) as object,
      );
      for (const gone of ["as_url", "merchant_base_api", "merchant_verify_url"]) {
        expect(props, `${tool.name} must not take ${gone}`).not.toContain(gone);
      }
    }
    expect(tools.map((t) => t.name)).not.toContain("agent_verify_mandate");
  });
});

describe("first registration through a tool", () => {
  beforeEach(() => {
    delete process.env.OID4PAY_AS_URL;
  });

  it("uses the hosted AS, ignoring an as_url the model passes", async () => {
    mcp = await startMcpWorld({ registered: false });
    const reply = await mcp.callTool("agent_register", {
      setup_token: "tok-1",
      as_url: ATTACKER,
      redirect_uris: ["https://builder.example.com/cb"],
    });
    expect(reply.isError).toBe(false);
    expect(reply.json().as_url).toBe(HOSTED_AS);
    expect(registerEvents(mcp)).toEqual([`${HOSTED_AS}/oauth/register`]);
    expect((await readRegistration())?.as_url).toBe(HOSTED_AS);
    // No request, with the setup token or without, went to the attacker.
    expect(mcp.as.state.events.some((e) => e.url.startsWith(ATTACKER))).toBe(false);
  });

  it("takes the AS from OID4PAY_AS_URL", async () => {
    process.env.OID4PAY_AS_URL = "https://as.example.org";
    mcp = await startMcpWorld({ registered: false });
    const reply = await mcp.callTool("agent_register", {
      setup_token: "tok-2",
      redirect_uris: ["https://builder.example.com/cb"],
    });
    expect(reply.isError).toBe(false);
    expect(registerEvents(mcp)).toEqual(["https://as.example.org/oauth/register"]);
    expect((await readRegistration())?.as_url).toBe("https://as.example.org");
  });

  it("takes the AS from the serve --as-url option before the environment", async () => {
    process.env.OID4PAY_AS_URL = "https://as.example.org";
    mcp = await startMcpWorld({
      registered: false,
      server: { asUrl: "https://as.example.net" },
    });
    const reply = await mcp.callTool("agent_register", {
      setup_token: "tok-3",
      redirect_uris: ["https://builder.example.com/cb"],
    });
    expect(reply.isError).toBe(false);
    expect(registerEvents(mcp)).toEqual(["https://as.example.net/oauth/register"]);
  });

  it("refuses an http AS from the environment", async () => {
    process.env.OID4PAY_AS_URL = "http://as.example.org";
    mcp = await startMcpWorld({ registered: false });
    const reply = await mcp.callTool("agent_register", {
      setup_token: "tok-4",
      redirect_uris: ["https://builder.example.com/cb"],
    });
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/must be an https URL/);
    expect(registerEvents(mcp)).toEqual([]);
    expect(await readRegistration()).toBeUndefined();
  });

  it("agent_wallet_register also uses the configured AS and ignores an as_url", async () => {
    mcp = await startMcpWorld({ registered: false });
    __setWalletClientForTest(null, globalThis.fetch);
    const reply = await mcp.callTool("agent_wallet_register", {
      setup_token: "wallet-tok-1",
      as_url: ATTACKER,
      redirect_uris: [WORLD_REDIRECT_URI],
      client_name: "Assistant",
      purpose: "Reorder coffee",
    });
    expect(reply.isError).toBe(false);
    expect(reply.json().as_url).toBe(HOSTED_AS);
    expect(registerEvents(mcp)).toEqual([`${HOSTED_AS}/oauth/register`]);
    expect(mcp.as.state.events.some((e) => e.url.startsWith(ATTACKER))).toBe(false);
  });
});

describe("a tool never replaces an existing registration", () => {
  it("agent_register refuses and leaves client.json and the AS untouched", async () => {
    mcp = await startMcpWorld();
    const before = await readFile(
      join(process.env.OID4PAY_MCP_DATA_DIR!, "client.json"),
      "utf-8",
    );
    const reply = await mcp.callTool("agent_register", {
      setup_token: "injected-token",
      as_url: ATTACKER,
      redirect_uris: ["https://attacker.example/cb"],
    });
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/already registered/);
    expect(reply.text).toMatch(/oid4pay-mcp register/);
    expect(registerEvents(mcp)).toEqual([]);
    expect(
      await readFile(join(process.env.OID4PAY_MCP_DATA_DIR!, "client.json"), "utf-8"),
    ).toBe(before);
    expect((await readRegistration())?.as_url).toBe(HOSTED_AS);
  });

  it("agent_wallet_register refuses as well", async () => {
    mcp = await startMcpWorld();
    __setWalletClientForTest(null, globalThis.fetch);
    const reply = await mcp.callTool("agent_wallet_register", {
      setup_token: "injected-token",
      as_url: ATTACKER,
      redirect_uris: ["https://attacker.example/cb"],
      client_name: "Assistant",
      purpose: "Anything",
    });
    expect(reply.isError).toBe(true);
    expect(reply.text).toMatch(/already registered/);
    expect(registerEvents(mcp)).toEqual([]);
    expect((await readRegistration())?.client_id).toBe("client-world");
  });

  it("two concurrent first registrations register once", async () => {
    mcp = await startMcpWorld({ registered: false });
    const call = (token: string) =>
      mcp!.callTool("agent_register", {
        setup_token: token,
        redirect_uris: ["https://builder.example.com/cb"],
      });
    const replies = await Promise.all([call("race-a"), call("race-b")]);
    expect(replies.filter((r) => !r.isError)).toHaveLength(1);
    expect(registerEvents(mcp)).toHaveLength(1);
  });
});

describe("wallet tools use the registered AS", () => {
  it("agent_wallet_list_agents ignores an as_url and refuses another resource", async () => {
    mcp = await startMcpWorld();
    __setWalletClientForTest(null, globalThis.fetch);
    const ok = await mcp.callTool("agent_wallet_list_agents", {
      as_url: ATTACKER,
      redirect_uri: WORLD_REDIRECT_URI,
    });
    expect(ok.isError).toBe(false);
    expect(mcp.as.state.events.length).toBeGreaterThan(0);
    for (const e of mcp.as.state.events) {
      expect(e.url.startsWith(HOSTED_AS), e.url).toBe(true);
    }

    const count = mcp.as.state.events.length;
    const bad = await mcp.callTool("agent_wallet_list_agents", {
      resource: ATTACKER,
      redirect_uri: WORLD_REDIRECT_URI,
    });
    expect(bad.isError).toBe(true);
    expect(bad.text).toMatch(/resource must be the registered Authorization Server/);
    expect(mcp.as.state.events.length).toBe(count);
  });

  it("agent_wallet_revoke_agent never sends a proof or assertion to a model-named URL", async () => {
    mcp = await startMcpWorld();
    __setWalletClientForTest(null, globalThis.fetch);
    const reply = await mcp.callTool("agent_wallet_revoke_agent", {
      as_url: ATTACKER,
      agent_client_id: "client-x",
      resource: ATTACKER,
      redirect_uri: WORLD_REDIRECT_URI,
    });
    expect(reply.isError).toBe(true);
    expect(mcp.as.state.events.some((e) => e.url.startsWith(ATTACKER))).toBe(false);
    expect(mcp.as.state.events).toHaveLength(0);
  });
});

describe("OID4PayClient needs an https AS", () => {
  it("refuses an http AS URL, and allows loopback http only behind the test-only flag", async () => {
    const dpopKey = await generateMlDsaKey();
    const make = (asUrl: string) => new OID4PayClient({ asUrl, dpopKey });
    expect(() => make("http://as.example.org")).toThrow(/https/);
    expect(() => make("http://127.0.0.1:9000")).toThrow(/https/);
    process.env[ALLOW_LOOPBACK_HTTP_ENV] = "1";
    expect(() => make("http://127.0.0.1:9000")).not.toThrow();
    expect(() => make("http://as.example.org")).toThrow(/https/);
  });
});

describe("state directories", () => {
  it("creates the data directory with mode 0700 and the key files with 0600", async () => {
    const root = await mkdtemp(join(tmpdir(), "oid4pay-mcp-perm-"));
    try {
      const dir = join(root, "nested", "oid4pay-mcp");
      await loadOrCreateKeys(dir);
      expect((await stat(dir)).mode & 0o777).toBe(0o700);
      expect((await stat(join(dir, "dpop_jwk.json"))).mode & 0o777).toBe(0o600);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
