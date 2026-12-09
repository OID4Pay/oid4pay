// The package, the registry description and the running server agree.

import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";

import { buildServer } from "../src/server/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const readJson = (name: string): Record<string, unknown> =>
  JSON.parse(readFileSync(join(root, name), "utf8")) as Record<string, unknown>;

describe("package metadata", () => {
  it("the server reports the version in package.json", async () => {
    const pkg = readJson("package.json");
    const server = buildServer();
    const [a, b] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "t", version: "0" });
    await Promise.all([server.connect(b), client.connect(a)]);
    try {
      expect(client.getServerVersion()).toMatchObject({
        name: "oid4pay-mcp",
        version: pkg.version,
      });
    } finally {
      await client.close();
      await server.close();
    }
  });

  it("package.json, server.json and the changelog name one version and the com.oid4pay namespace", () => {
    const pkg = readJson("package.json");
    const reg = readJson("server.json") as {
      name: string;
      version: string;
      packages: Array<{ identifier: string; version: string }>;
    };
    expect(pkg.mcpName).toBe("com.oid4pay/oid4pay-mcp");
    expect(reg.name).toBe(pkg.mcpName);
    expect(reg.version).toBe(pkg.version);
    expect(reg.packages[0]).toMatchObject({
      identifier: pkg.name,
      version: pkg.version,
    });
    expect(readFileSync(join(root, "CHANGELOG.md"), "utf8")).toContain(
      `## ${String(pkg.version)} `,
    );
  });

  it("lists types before import in every export", () => {
    const exportsField = readJson("package.json").exports as Record<
      string,
      Record<string, string>
    >;
    for (const [entry, conditions] of Object.entries(exportsField)) {
      expect(Object.keys(conditions), entry).toEqual(["types", "import"]);
    }
  });

  it("ships no source maps", () => {
    const pkg = readJson("package.json") as { files: string[] };
    expect(pkg.files).toContain("!dist/**/*.map");
    const tsconfig = readFileSync(join(root, "tsconfig.json"), "utf8");
    expect(tsconfig).toMatch(/"sourceMap": false/);
    expect(tsconfig).toMatch(/"declarationMap": false/);
  });

  // The internal CI file is not part of the public repository; the check
  // runs only where it exists.
  it.skipIf(!existsSync(join(root, ".woodpecker.yml")))(
    "the CI pack step globs the scoped tarball name",
    () => {
      expect(readFileSync(join(root, ".woodpecker.yml"), "utf8")).toContain(
        "oid4pay-oid4pay-mcp-*.tgz",
      );
    },
  );
});
