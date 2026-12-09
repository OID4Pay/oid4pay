import { afterEach, describe, expect, it, vi } from "vitest";

// OpenTelemetry is an optional peer dependency. The package root re-exports the
// adapter, so importing the package must work when the peers are not installed.
describe("optional OpenTelemetry peers", () => {
  afterEach(() => {
    vi.doUnmock("@opentelemetry/api");
    vi.doUnmock("@opentelemetry/core");
    vi.resetModules();
  });

  it("loads the package root and verifies without the peers", async () => {
    vi.resetModules();
    vi.doMock("@opentelemetry/api", () => {
      throw new Error("Cannot find package '@opentelemetry/api'");
    });
    vi.doMock("@opentelemetry/core", () => {
      throw new Error("Cannot find package '@opentelemetry/core'");
    });
    const sdk = await import("../src/index.js");
    expect(typeof sdk.verifyMandate).toBe("function");
    expect(typeof sdk.OTelAdapter).toBe("function");
  });

  it("tells the caller what to install when an OTelAdapter is built without the peers", async () => {
    vi.resetModules();
    vi.doMock("@opentelemetry/api", () => {
      throw new Error("Cannot find package '@opentelemetry/api'");
    });
    const sdk = await import("../src/index.js");
    expect(
      () => new sdk.OTelAdapter({ tracerProvider: {}, meterProvider: {} } as never),
    ).toThrow(/optional peer dependencies @opentelemetry\/api/);
  });

  it("still builds an adapter when the peers are present", async () => {
    vi.resetModules();
    const sdk = await import("../src/index.js");
    const { trace, metrics } = await import("@opentelemetry/api");
    const adapter = new sdk.OTelAdapter({
      tracerProvider: trace.getTracerProvider(),
      meterProvider: metrics.getMeterProvider(),
    });
    expect(adapter).toBeInstanceOf(sdk.OTelAdapter);
  });
});
