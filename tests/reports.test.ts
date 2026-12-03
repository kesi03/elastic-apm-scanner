import { describe, expect, it } from "vitest";
import { createJunitReport } from "../src/junit.js";
import { createSarifReport } from "../src/sarif.js";
import type { Finding } from "../src/types.js";

const finding: Finding = {
  detector: "password",
  severity: "CRITICAL",
  fieldPath: "request.password",
  index: "traces-apm-default",
  documentId: "event-1",
  timestamp: "2026-01-01T00:00:00.000Z",
  serviceName: "checkout",
};

describe("scan report formats", () => {
  it("creates SARIF 2.1.0 results without secret values", () => {
    const report = createSarifReport([finding]);
    expect(report.version).toBe("2.1.0");
    expect(report.runs[0]?.results[0]).toMatchObject({
      ruleId: "password",
      level: "error",
      properties: {
        severity: "CRITICAL",
        "elastic-index": "traces-apm-default",
        "elastic-document-id": "event-1",
      },
    });
    expect(JSON.stringify(report)).not.toContain("actual-secret-value");
  });

  it("creates JUnit failures and a passing case for clean scans", () => {
    const report = createJunitReport([finding]);
    expect(report).toContain('<testsuites name="Elastic APM Scanner" tests="1" failures="1"');
    expect(report).toContain('type="CRITICAL"');
    expect(report).toContain("request.password");
    expect(report).not.toContain("actual-secret-value");

    const cleanReport = createJunitReport([]);
    expect(cleanReport).toContain('tests="1" failures="0"');
    expect(cleanReport).toContain('name="scan"');
  });

  it("escapes report metadata for XML", () => {
    const report = createJunitReport([
      { ...finding, fieldPath: "request.body<&>" },
    ]);
    expect(report).toContain("request.body&lt;&amp;&gt;");
  });
});
