// Tests for the machine-readable tool spec artefact.
//
// The artefact at `docs/tool-spec.json` is the external integrator's
// validation surface; it mirrors the published MCP tool reference. The
// generator script lives at `scripts/dump-tool-spec.ts`. This test
// file guards five invariants:
//
//   1. `test_tool_spec_lists_every_tool`: the committed snapshot lists
//      every tool the server registers (count + name match).
//   2. `test_tool_spec_input_schemas_are_jsonschema_2020_12`: every
//      tool's `input_schema` declares the 2020-12 dialect URL and is
//      structurally a JSON Schema object.
//   3. `test_tool_spec_descriptions_match_server_registrations`: no
//      drift between the spec descriptions and the live server's
//      `registerTool` description blocks.
//   4. `test_tool_spec_auth_field_per_tool`: every tool documents its
//      auth requirement, drawn from
//      {setup_token, agent_at, wallet_at}.
//   5. `test_tool_spec_byte_stable`: two invocations of the generator
//      produce identical output once the `generated_at_iso` and
//      `issuer_version` fields are masked (the `content_hash`
//      excludes both, so it stays stable across runs).
//
// We rely on the generator's exported `buildToolSpecArtefact()` for
// fresh-generation comparisons; the file at `docs/tool-spec.json`
// supplies the committed snapshot.

import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";

import { buildServer } from "../src/server/index.js";
import {
  buildToolSpecArtefact,
  serialiseToolSpecArtefact,
} from "../scripts/dump-tool-spec.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const SNAPSHOT_PATH = join(__dirname, "..", "docs", "tool-spec.json");

const JSON_SCHEMA_2020_12 = "https://json-schema.org/draft/2020-12/schema";
const EXPECTED_TOOL_COUNT = 13;
const AUTH_VALUES = new Set(["none", "setup_token", "agent_at", "wallet_at"]);

interface ToolSpecEntry {
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
  output_shape: Record<string, unknown>;
  auth: string;
  annotations: Record<string, unknown>;
}

interface ToolSpec {
  schema_version: string;
  generated_at_iso: string;
  issuer: string;
  issuer_version: string;
  content_hash: string;
  tools: ToolSpecEntry[];
}

async function readSnapshot(): Promise<ToolSpec> {
  const raw = await readFile(SNAPSHOT_PATH, "utf8");
  return JSON.parse(raw) as ToolSpec;
}

interface ServerToolView {
  description?: string;
}

interface ServerInternal {
  _registeredTools: Record<string, ServerToolView>;
}

function readServerTools(): Map<string, string> {
  const server = buildServer();
  const internal = server as unknown as ServerInternal;
  const out = new Map<string, string>();
  for (const [name, tool] of Object.entries(internal._registeredTools)) {
    out.set(name, tool.description ?? "");
  }
  return out;
}

describe("MCP tool-spec artefact", () => {
  it("test_tool_spec_lists_every_tool", async () => {
    const snapshot = await readSnapshot();
    const serverTools = readServerTools();

    expect(snapshot.tools).toHaveLength(EXPECTED_TOOL_COUNT);
    expect(serverTools.size).toBe(EXPECTED_TOOL_COUNT);

    const snapshotNames = snapshot.tools.map((t) => t.name).sort();
    const serverNames = Array.from(serverTools.keys()).sort();
    expect(snapshotNames).toEqual(serverNames);

    // Spot check the headline tools that form the core surface.
    expect(snapshotNames).toContain("agent_register");
    expect(snapshotNames).toContain("agent_payment_initiate");
    expect(snapshotNames).not.toContain("agent_verify_mandate");
    expect(snapshotNames).toContain("agent_payment_history");
    expect(snapshotNames).toContain("agent_payment_resume");
    expect(snapshotNames).toContain("agent_budget_request");
  });

  it("test_tool_spec_budget_request_documents_its_result_and_rules", async () => {
    const snapshot = await readSnapshot();
    const tool = snapshot.tools.find((t) => t.name === "agent_budget_request");
    expect(tool?.auth).toBe("agent_at");
    expect(String(tool!.output_shape.status)).toBe(
      "string (approval_pending | granted | failed)",
    );
    for (const member of [
      "approve_url",
      "resume_token",
      "grant_id",
      "max_total_minor",
      "max_per_payment_minor",
      "valid_until",
      "failure_code",
    ]) {
      expect(tool!.output_shape).toHaveProperty(member);
    }
    const schema = tool!.input_schema;
    expect(schema.required).toEqual([
      "currency",
      "max_total_minor",
      "max_per_payment_minor",
    ]);
    const props = schema.properties as Record<string, Record<string, unknown>>;
    expect(props.valid_days).toMatchObject({ minimum: 1, maximum: 30 });
    expect(props.payees).toMatchObject({ minItems: 1, maxItems: 20 });
    const resume = snapshot.tools.find((t) => t.name === "agent_payment_resume");
    expect(String(resume!.output_shape.status)).toMatch(/granted/);
    expect(resume!.output_shape).toHaveProperty("grant_id");
  });

  it("test_tool_spec_payment_tools_document_the_result_statuses", async () => {
    const snapshot = await readSnapshot();
    for (const name of [
      "agent_payment_initiate",
      "agent_pay_uri",
      "agent_buy_cheapest_from_store",
      "agent_payment_resume",
    ]) {
      const tool = snapshot.tools.find((t) => t.name === name);
      expect(tool, `${name} must be in the spec`).toBeDefined();
      const shape = tool!.output_shape;
      expect(String(shape.status)).toMatch(
        /approval_pending \| paid \| processing \| action_required \| failed/,
      );
      for (const member of [
        "approve_url",
        "resume_token",
        "expires_in",
        "order_id",
        "settlement_id",
        "receipt",
        "error",
        "failure_code",
      ]) {
        expect(shape, `${name}.output_shape.${member}`).toHaveProperty(member);
      }
      // No pre-contract member survives.
      for (const gone of ["step_up_url", "receipt_jws", "payment_provider_ref"]) {
        expect(shape).not.toHaveProperty(gone);
      }
      expect(tool!.description).not.toMatch(/step_up_required|declined/);
    }
    // The order-bound tools never take the verify-only path.
    for (const name of ["agent_pay_uri", "agent_buy_cheapest_from_store"]) {
      const shape = snapshot.tools.find((t) => t.name === name)!.output_shape;
      expect(shape).not.toHaveProperty("mandate_id");
      expect(String(shape.status)).not.toMatch(/verified/);
    }
    const buy = snapshot.tools.find(
      (t) => t.name === "agent_buy_cheapest_from_store",
    )!;
    const props = buy.input_schema.properties as Record<string, unknown>;
    expect(props).not.toHaveProperty("merchant_verify_url");
  });

  it("test_tool_spec_no_tool_takes_an_as_url_or_a_verify_only_input", async () => {
    const snapshot = await readSnapshot();
    for (const tool of snapshot.tools) {
      const props = Object.keys(
        (tool.input_schema.properties ?? {}) as Record<string, unknown>,
      );
      for (const gone of [
        "as_url",
        "merchant_base_api",
        "merchant_verify_url",
        "merchant_url",
        "merchant_domain",
        "offer_digest",
      ]) {
        expect(props, `${tool.name} must not take ${gone}`).not.toContain(gone);
      }
    }
    const initiate = snapshot.tools.find(
      (t) => t.name === "agent_payment_initiate",
    )!;
    expect(initiate.input_schema.required).toContain("offer_url");
    expect(JSON.stringify(snapshot)).not.toMatch(/verify-only|legacy/i);
  });

  it("test_tool_spec_annotations_mark_state_changing_and_read_only_tools", async () => {
    const snapshot = await readSnapshot();
    const readOnly = new Set([
      "discovery_list_merchants",
      "agent_browse_merchant",
      "agent_wallet_list_agents",
      "agent_payment_history",
    ]);
    for (const tool of snapshot.tools) {
      if (readOnly.has(tool.name)) {
        expect(tool.annotations, tool.name).toMatchObject({
          readOnlyHint: true,
          openWorldHint: true,
        });
      } else {
        expect(tool.annotations, tool.name).toMatchObject({
          readOnlyHint: false,
          destructiveHint: true,
          openWorldHint: true,
        });
      }
    }
  });

  it("test_tool_spec_wallet_token_warning_and_signed_catalog_claims_are_truthful", async () => {
    const snapshot = await readSnapshot();
    const dsar = snapshot.tools.find((t) => t.name === "agent_dsar_initiate")!;
    expect(dsar.description).toMatch(/bearer/);
    expect(dsar.description).toMatch(/model context/);
    expect(dsar.description).not.toMatch(/presents its mandate/);
    const browse = snapshot.tools.find(
      (t) => t.name === "agent_browse_merchant",
    )!;
    expect(browse.description).toMatch(/verifies/);
    expect(browse.description).toMatch(/ML-DSA-65/);
  });

  it("test_tool_spec_input_schemas_are_jsonschema_2020_12", async () => {
    const snapshot = await readSnapshot();
    for (const tool of snapshot.tools) {
      const schema = tool.input_schema;
      expect(
        schema,
        `${tool.name}.input_schema must be an object`,
      ).toBeTypeOf("object");
      expect(
        schema.$schema,
        `${tool.name}.input_schema.$schema must declare the 2020-12 dialect`,
      ).toBe(JSON_SCHEMA_2020_12);
      expect(
        schema.type,
        `${tool.name}.input_schema.type must be "object"`,
      ).toBe("object");
      expect(
        schema,
        `${tool.name}.input_schema must declare a properties bag`,
      ).toHaveProperty("properties");
      const props = schema.properties as Record<string, unknown>;
      expect(
        Object.keys(props).length,
        `${tool.name} must declare at least one input property`,
      ).toBeGreaterThan(0);
    }
  });

  it("test_tool_spec_descriptions_match_server_registrations", async () => {
    const snapshot = await readSnapshot();
    const serverTools = readServerTools();
    for (const tool of snapshot.tools) {
      const serverDesc = serverTools.get(tool.name);
      expect(
        serverDesc,
        `${tool.name} must be registered on the live server`,
      ).toBeDefined();
      expect(
        tool.description,
        `${tool.name} snapshot description must match the live server registration verbatim (run "npm run build:tool-spec" if you intentionally changed the server-side description)`,
      ).toBe(serverDesc);
      expect(tool.description.length).toBeGreaterThan(0);
    }
  });

  it("test_tool_spec_auth_field_per_tool", async () => {
    const snapshot = await readSnapshot();
    for (const tool of snapshot.tools) {
      expect(
        tool.auth,
        `${tool.name}.auth must be one of ${Array.from(AUTH_VALUES).join(", ")}`,
      ).toMatch(/^(none|setup_token|agent_at|wallet_at)$/);
      expect(AUTH_VALUES.has(tool.auth)).toBe(true);
    }
    // Tools that mint a fresh client_id MUST require a setup_token
    // (the one-shot QR code from the Wallet Portal).
    const agentRegister = snapshot.tools.find(
      (t) => t.name === "agent_register",
    );
    const walletRegister = snapshot.tools.find(
      (t) => t.name === "agent_wallet_register",
    );
    expect(agentRegister?.auth).toBe("setup_token");
    expect(walletRegister?.auth).toBe("setup_token");
    // Wallet-management, DSAR, and payment history read the
    // principal's own records, so each MUST require a wallet-session
    // JWT-AT rather than an agent-only token.
    for (const name of [
      "agent_wallet_list_agents",
      "agent_wallet_revoke_agent",
      "agent_dsar_initiate",
      "agent_payment_history",
    ]) {
      const tool = snapshot.tools.find((t) => t.name === name);
      expect(tool?.auth, `${name} must require wallet_at`).toBe(
        "wallet_at",
      );
    }
  });

  it("test_tool_spec_byte_stable", () => {
    // Two consecutive generator runs produce identical output once
    // the only non-deterministic fields (`generated_at_iso` and
    // `issuer_version`) are masked. The `content_hash` field is the
    // primary stability witness: it is computed from a canonicalised
    // body that excludes those two fields, so it MUST be identical
    // across runs even if the wall clock advances between calls.
    const a = buildToolSpecArtefact();
    const b = buildToolSpecArtefact();

    expect(a.content_hash).toBe(b.content_hash);
    expect(a.content_hash).toMatch(/^sha256:[0-9a-f]{64}$/);

    const stripVolatile = (artefact: typeof a): string => {
      const clone = JSON.parse(serialiseToolSpecArtefact(artefact)) as Record<
        string,
        unknown
      >;
      delete clone.generated_at_iso;
      delete clone.issuer_version;
      return JSON.stringify(clone);
    };
    expect(stripVolatile(a)).toBe(stripVolatile(b));

    // The serialiser MUST sort keys at every level. Re-parse the
    // output and walk the resulting object tree: every record at
    // every level must already be in sorted key order. JSON.parse
    // preserves insertion order for string keys (ECMA-262), so a
    // sorted-on-write serialiser yields a sorted-on-read tree.
    const serialised = serialiseToolSpecArtefact(a);
    const reparsed = JSON.parse(serialised) as Record<string, unknown>;
    const walkKeysSorted = (node: unknown, path: string): void => {
      if (Array.isArray(node)) {
        node.forEach((child, i) =>
          walkKeysSorted(child, `${path}[${i}]`),
        );
        return;
      }
      if (node !== null && typeof node === "object") {
        const keys = Object.keys(node as Record<string, unknown>);
        expect(
          keys,
          `keys at ${path} must be sorted`,
        ).toEqual([...keys].sort());
        for (const key of keys) {
          walkKeysSorted(
            (node as Record<string, unknown>)[key],
            `${path}.${key}`,
          );
        }
      }
    };
    walkKeysSorted(reparsed, "$");
  });
});
