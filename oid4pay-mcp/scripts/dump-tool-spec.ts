// Machine-readable mirror of the published MCP tool reference.
//
// Iterates every tool registered on `buildServer()` and emits a
// single JSON Schema 2020-12 artefact under
// `oid4pay-mcp/docs/tool-spec.json`. External integrators validate
// agent inputs against this artefact; CI guards against drift via
// `npm run check:tool-spec` (the generator regenerates and `git diff
// --exit-code` flags any divergence from the committed snapshot).
//
// The artefact is deterministic by design:
//
//   - Tools are sorted by name.
//   - Object keys at every level are sorted (a small recursive
//     pre-serialisation walker; JSON.stringify with sorted keys).
//   - The `content_hash` field is the SHA-256 of the canonical body
//     with `generated_at_iso` and `issuer_version` excluded (those
//     are the only non-deterministic fields; the hash captures the
//     wire shape itself). Two runs of the generator produce
//     identical `content_hash` values even if they straddle a clock
//     tick.
//
// Output:
//   {
//     "schema_version": "1.0",
//     "generated_at_iso": "<ISO 8601>",
//     "issuer": "oid4pay-mcp",
//     "issuer_version": "<git SHA>",
//     "content_hash": "sha256:<hex>",
//     "tools": [ { name, description, input_schema, output_shape, auth }, ... ]
//   }
//
// The script writes to stdout; the build script redirects to
// `docs/tool-spec.json`.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { z } from "zod";

type ZodRawShape = Record<string, z.ZodType>;

import { buildServer } from "../src/server/index.js";

const JSON_SCHEMA_DIALECT_2020_12 =
  "https://json-schema.org/draft/2020-12/schema";

const SCHEMA_VERSION = "1.0";
const ISSUER = "oid4pay-mcp";

// Per-tool auth requirement and a best-effort `output_shape`
// description derived from the tool implementation in
// `src/server/index.ts`. The fields here are CURATED (not generated)
// because the MCP tool wrappers do not declare a zod outputSchema;
// the wire shape is encoded inside the tool's try/catch. This table
// is the single source of truth for documentation drift and is
// guarded by `tests/tool_spec.test.ts`.
type AuthRequirement = "none" | "setup_token" | "agent_at" | "wallet_at";

interface ToolMeta {
  auth: AuthRequirement;
  output_shape: Record<string, unknown>;
}

// The payment result every payment tool answers with: exactly one
// status, with the members that status carries.
const PAY_RESULT_SHAPE: Record<string, string> = {
  status:
    "string (approval_pending | paid | processing | action_required | failed)",
  approve_url: "string (approval_pending: the wallet approve URL to show the human)",
  approval_code: "string (approval_pending, optional)",
  request_uri: "string (approval_pending)",
  expires_in:
    "integer seconds left on the pending approval (approval_pending: the AS value, 900 when the AS gives none)",
  resume_token: "string (approval_pending: pass to agent_payment_resume)",
  order_id: "string (paid | processing | action_required)",
  settlement_id: "string (paid | processing | action_required)",
  receipt: "string or null (paid: compact JWS)",
  error: "{ code: string, description?: string } (failed)",
  failure_code:
    "string (failed, optional: the code the refusing party named in its 402 or other 4xx body)",
};

// What a budget request answers once the human approved it.
const GRANTED_SHAPE: Record<string, string> = {
  grant_id: "string (granted)",
  currency: "string (granted: ISO 4217)",
  max_total_minor: "integer (granted)",
  max_per_payment_minor: "integer (granted)",
  valid_until: "integer Unix time (granted)",
  payees: "array of https origins (granted, optional: absent means any payee)",
  max_payments: "integer (granted, optional)",
  label: "string (granted, optional)",
};

// Every payment tool pays a signed per-order offer and answers this shape.
const ORDER_PAY_RESULT_SHAPE: Record<string, string> = PAY_RESULT_SHAPE;

const TOOL_META: Record<string, ToolMeta> = {
  agent_register: {
    auth: "setup_token",
    output_shape: {
      ok: "boolean",
      client_id: "string",
      as_url: "string (URL)",
    },
  },
  agent_payment_initiate: {
    auth: "agent_at",
    output_shape: {
      ...PAY_RESULT_SHAPE,
      offer_id: "string (optional, order-bound payments)",
      offer_digest: "string (optional, order-bound payments)",
    },
  },
  agent_pay_uri: {
    auth: "agent_at",
    output_shape: {
      ...ORDER_PAY_RESULT_SHAPE,
      offer_id: "string",
      offer_digest: "string",
    },
  },
  agent_payment_resume: {
    auth: "agent_at",
    output_shape: {
      ...PAY_RESULT_SHAPE,
      status:
        "string (approval_pending | paid | processing | action_required | failed | granted)",
      ...GRANTED_SHAPE,
    },
  },
  agent_budget_request: {
    auth: "agent_at",
    output_shape: {
      status: "string (approval_pending | granted | failed)",
      approve_url: PAY_RESULT_SHAPE.approve_url!,
      approval_code: PAY_RESULT_SHAPE.approval_code!,
      request_uri: PAY_RESULT_SHAPE.request_uri!,
      expires_in: PAY_RESULT_SHAPE.expires_in!,
      resume_token: PAY_RESULT_SHAPE.resume_token!,
      error: PAY_RESULT_SHAPE.error!,
      failure_code: PAY_RESULT_SHAPE.failure_code!,
      ...GRANTED_SHAPE,
    },
  },
  discovery_list_merchants: {
    // The discovery service is a public directory; the client sends no
    // Authorization header.
    auth: "none",
    output_shape: {
      merchants: "array of DiscoveryMerchant",
      total: "integer",
      page: "integer",
      page_size: "integer",
    },
  },
  agent_browse_merchant: {
    // Public catalog preview; the client sends no Authorization header.
    auth: "none",
    output_shape: {
      "@context": "string",
      "@type": "string",
      merchant: "string",
      catalog_url: "string (URL)",
      signature: "string (RFC 9421)",
      signature_input: "string (RFC 9421)",
      content_digest: "string (RFC 9421)",
      items: "array of catalog item objects",
      signature_verified: "boolean (always true: an unverified catalog is refused)",
      verified_key_id: "string (the merchant JWKS key id that verified the signature)",
    },
  },
  agent_wallet_register: {
    auth: "setup_token",
    output_shape: {
      ok: "boolean",
      client_id: "string",
      principal_id: "string",
      client_name: "string",
      purpose: "string",
      scope: "string (space-delimited)",
      as_url: "string (URL)",
    },
  },
  agent_wallet_list_agents: {
    auth: "wallet_at",
    output_shape: {
      agents:
        "array of { id, client_id, label, purpose, created_at, last_used_at, revoked, scopes }",
    },
  },
  agent_wallet_revoke_agent: {
    auth: "wallet_at",
    output_shape: {
      ok: "boolean",
      client_id: "string",
      revoked_at: "string (RFC 3339)",
      families_revoked: "integer",
    },
  },
  agent_dsar_initiate: {
    auth: "wallet_at",
    output_shape: {
      access_response:
        "{ status: 'queued', request_id: string, estimated_delivery: string }",
      portability_response:
        "{ schema_version: string, principal: { principal_id: string, ... }, mandates: [...], payments: [...], ... }",
    },
  },
  agent_payment_history: {
    auth: "wallet_at",
    output_shape: {
      payments:
        "array of { payment_intent_id: string, merchant_audience: string, amount_minor: integer, currency: string, processed_at_iso: string, status: string, mandate_id: string, agent_client_id: string, receipt_url?: string }",
      total_count: "integer",
      has_more: "boolean",
    },
  },
  agent_buy_cheapest_from_store: {
    auth: "agent_at",
    output_shape: {
      ...ORDER_PAY_RESULT_SHAPE,
      chosen:
        "{ sku: string, amount_minor: integer, currency: string, offer_url: string, ... } (the catalog item)",
      offer_id: "string",
      offer_digest: "string",
    },
  },
};

interface RegisteredToolInternal {
  title?: string;
  description?: string;
  inputSchema?: unknown;
  annotations?: Record<string, unknown>;
  enabled?: boolean;
}

interface ServerWithRegisteredTools {
  _registeredTools: Record<string, RegisteredToolInternal>;
}

function recursivelySortKeys(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((v) => recursivelySortKeys(v));
  }
  if (value !== null && typeof value === "object") {
    const sorted: Record<string, unknown> = {};
    const keys = Object.keys(value as Record<string, unknown>).sort();
    for (const key of keys) {
      sorted[key] = recursivelySortKeys(
        (value as Record<string, unknown>)[key],
      );
    }
    return sorted;
  }
  return value;
}

function readToolSpecVersion(): string {
  // Stamp the spec with the published package version. Stable across regens
  // (unlike a git SHA) and meaningful to a public consumer. issuer_version is
  // excluded from content_hash, so the check:tool-spec drift check is unaffected.
  try {
    const pkg = JSON.parse(
      readFileSync(new URL("../package.json", import.meta.url), "utf8"),
    ) as { version?: string };
    return pkg.version ?? "0.0.0";
  } catch {
    return "0.0.0";
  }
}

function isZodShape(
  candidate: unknown,
): candidate is ZodRawShape {
  if (candidate === null || typeof candidate !== "object") {
    return false;
  }
  // A ZodRawShape is a record of zod schemas (each has `_zod`).
  const values = Object.values(candidate as Record<string, unknown>);
  return (
    values.length === 0 ||
    values.every(
      (v) =>
        v !== null &&
        typeof v === "object" &&
        "_zod" in (v as Record<string, unknown>),
    )
  );
}

// The server stores each tool's input as a zod object schema.
function isZodSchema(candidate: unknown): candidate is z.ZodType {
  return (
    candidate !== null &&
    typeof candidate === "object" &&
    "_zod" in (candidate as Record<string, unknown>)
  );
}

function convertInputSchema(rawShape: unknown): Record<string, unknown> {
  const objectSchema =
    isZodSchema(rawShape)
      ? rawShape
      : isZodShape(rawShape)
        ? z.object(rawShape).strict()
        : null;
  if (objectSchema === null) {
    // Fallback: empty object schema. Should not be reached for any
    // registered tool because every tool declares a ZodRawShape; the
    // generator is strict on this and the test
    // `test_tool_spec_input_schemas_are_jsonschema_2020_12` will trip.
    return {
      $schema: JSON_SCHEMA_DIALECT_2020_12,
      type: "object",
      properties: {},
      additionalProperties: false,
    };
  }
  // Zod emits the 2020-12 dialect natively; io "input" describes what a
  // caller sends (a defaulted member is optional).
  const result = z.toJSONSchema(objectSchema, {
    target: "draft-2020-12",
    io: "input",
  }) as Record<string, unknown>;
  result.$schema = JSON_SCHEMA_DIALECT_2020_12;
  // Documented as closed: a call carries the members listed here.
  result.additionalProperties = false;
  return result;
}

interface ToolEntry {
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
  output_shape: Record<string, unknown>;
  auth: AuthRequirement;
  annotations: Record<string, unknown>;
}

function collectTools(): ToolEntry[] {
  const server = buildServer();
  const internal = server as unknown as ServerWithRegisteredTools;
  const registered = internal._registeredTools;
  const names = Object.keys(registered).sort();
  const tools: ToolEntry[] = [];
  for (const name of names) {
    const tool = registered[name];
    if (tool === undefined) {
      continue;
    }
    const meta = TOOL_META[name];
    if (meta === undefined) {
      throw new Error(
        `dump-tool-spec: tool "${name}" is registered on the server but has no TOOL_META entry; add it to scripts/dump-tool-spec.ts before publishing.`,
      );
    }
    tools.push({
      name,
      description: tool.description ?? "",
      input_schema: convertInputSchema(tool.inputSchema),
      output_shape: meta.output_shape,
      auth: meta.auth,
      annotations: tool.annotations ?? {},
    });
  }
  return tools;
}

interface ToolSpecArtefact {
  schema_version: string;
  generated_at_iso: string;
  issuer: string;
  issuer_version: string;
  content_hash: string;
  tools: ToolEntry[];
}

/**
 * Compute the deterministic content hash. Excludes `generated_at_iso`
 * and `issuer_version` so two runs (even straddling a clock tick or
 * a git commit) produce the same hash for the same wire shapes.
 */
function computeContentHash(tools: ToolEntry[]): string {
  const body = {
    schema_version: SCHEMA_VERSION,
    issuer: ISSUER,
    tools,
  };
  const canonical = JSON.stringify(recursivelySortKeys(body));
  const hash = createHash("sha256").update(canonical).digest("hex");
  return `sha256:${hash}`;
}

function buildArtefact(): ToolSpecArtefact {
  const tools = collectTools();
  return {
    schema_version: SCHEMA_VERSION,
    generated_at_iso: new Date().toISOString(),
    issuer: ISSUER,
    issuer_version: readToolSpecVersion(),
    content_hash: computeContentHash(tools),
    tools,
  };
}

/**
 * Stringify with sorted keys at every level. JSON.stringify's
 * replacer hook only sorts at the top level, so we pre-walk the
 * artefact with `recursivelySortKeys` to enforce ordering.
 */
function serialiseArtefact(artefact: ToolSpecArtefact): string {
  const sorted = recursivelySortKeys(artefact);
  return `${JSON.stringify(sorted, null, 2)}\n`;
}

/**
 * Public entrypoint. Importers (the tool_spec test suite) call this
 * to obtain the artefact in-process without spawning the CLI.
 */
export function buildToolSpecArtefact(): ToolSpecArtefact {
  return buildArtefact();
}

export function serialiseToolSpecArtefact(
  artefact: ToolSpecArtefact,
): string {
  return serialiseArtefact(artefact);
}

// Vite-node calls the module top-level; emit to stdout.
const artefact = buildArtefact();
process.stdout.write(serialiseArtefact(artefact));
