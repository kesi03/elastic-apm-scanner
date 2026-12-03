import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createExcelWorkbook } from "../src/excel.js";
import { writePdfReport } from "../src/pdf.js";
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

describe("Excel and PDF exports", () => {
  it("creates an Excel workbook containing finding metadata", () => {
    const worksheet = createExcelWorkbook([finding]).getWorksheet("Scan findings");
    expect(worksheet?.getRow(1).getCell(1).value).toBe("Severity");
    expect(worksheet?.getRow(2).values).toContain("request.password");
    expect(worksheet?.getRow(2).values).not.toContain("actual-secret-value");
  });

  it("writes a valid PDF report", async () => {
    const directory = await mkdtemp(join(tmpdir(), "elastic-apm-scanner-"));
    const path = join(directory, "scan.pdf");
    try {
      await writePdfReport(path, [finding]);
      const report = await readFile(path);
      expect(report.subarray(0, 5).toString("ascii")).toBe("%PDF-");
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});
