import { describe, expect, it } from "vitest";
import { loadConfig, resolveSince } from "../src/config.js";

describe("configuration and scan time", () => {
  it("uses 78 hours when the environment does not provide a loopback", () => {
    expect(
      loadConfig({
        ELASTIC_URL: "http://localhost:9200",
        ELASTIC_API_KEY: "test-key",
      }).DEFAULT_LOOPBACK_HOURS,
    ).toBe(78);
  });

  it("uses an explicit timestamp or computes a lookback timestamp", () => {
    expect(resolveSince("2026-01-01T00:00:00Z", 78)).toBe("2026-01-01T00:00:00.000Z");
    expect(resolveSince(undefined, 2, new Date("2026-01-01T02:00:00Z"))).toBe(
      "2026-01-01T00:00:00.000Z",
    );
  });

  it("rejects malformed timestamps and invalid configuration", () => {
    expect(() => resolveSince("not-a-date", 78)).toThrow("--since");
    expect(() => loadConfig({})).toThrow("Invalid configuration");
  });
});
