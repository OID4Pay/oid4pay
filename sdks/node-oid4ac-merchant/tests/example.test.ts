import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";

// The example prints what a merchant accepts and refuses. This test pins its
// output so the README and the example cannot drift from the SDK: if a verifier
// error code or the amount rule changes, this fails until the golden file is
// updated.
describe("examples/try-the-verifier", () => {
  it("prints exactly the golden output", async () => {
    const lines: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((line: unknown) => {
      lines.push(String(line));
    });
    try {
      await import("../examples/try-the-verifier.mjs");
    } finally {
      spy.mockRestore();
    }
    const golden = readFileSync(
      fileURLToPath(new URL("../examples/try-the-verifier.golden.txt", import.meta.url)),
      "utf-8",
    );
    expect(lines.join("\n") + "\n").toBe(golden);
  });
});
