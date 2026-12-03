import ExcelJS from "exceljs";
import type { Finding } from "./types.js";

export function createExcelWorkbook(findings: Finding[]): ExcelJS.Workbook {
  const workbook = new ExcelJS.Workbook();
  workbook.creator = "Elastic APM Scanner";
  workbook.created = new Date();

  const worksheet = workbook.addWorksheet("Scan findings");
  worksheet.columns = [
    { header: "Severity", key: "severity", width: 18 },
    { header: "Detector", key: "detector", width: 24 },
    { header: "Service", key: "service", width: 24 },
    { header: "Timestamp", key: "timestamp", width: 28 },
    { header: "Field", key: "field", width: 42 },
    { header: "Index", key: "index", width: 32 },
    { header: "Document ID", key: "documentId", width: 30 },
  ];
  worksheet.views = [{ state: "frozen", ySplit: 1 }];
  worksheet.autoFilter = { from: "A1", to: "G1" };

  const header = worksheet.getRow(1);
  header.height = 24;
  header.font = { bold: true, color: { argb: "FFFFFFFF" } };
  header.fill = {
    type: "pattern",
    pattern: "solid",
    fgColor: { argb: "FF1F4E78" },
  };

  for (const finding of findings) {
    const row = worksheet.addRow({
      severity: finding.severity,
      detector: finding.detector,
      service: finding.serviceName ?? "",
      timestamp: finding.timestamp ?? "",
      field: finding.fieldPath,
      index: finding.index,
      documentId: finding.documentId,
    });
    row.alignment = { vertical: "top", wrapText: true };
  }

  return workbook;
}

export async function writeExcelReport(
  path: string,
  findings: Finding[],
): Promise<void> {
  await createExcelWorkbook(findings).xlsx.writeFile(path);
}
