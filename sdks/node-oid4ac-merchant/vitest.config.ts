import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: {
      // The examples import the package by its published name; under test that
      // resolves to the source, so no build is needed to run them.
      "@oid4pay/oid4ac-merchant": fileURLToPath(new URL("./src/index.ts", import.meta.url)),
    },
  },
  test: {
    include: ["tests/**/*.test.ts"],
    testTimeout: 10000,
  },
});
