import { createWriteStream } from "node:fs";
import PDFDocument from "pdfkit";
import type { Finding } from "./types.js";

const columns = [
  { title: "Severity", width: 64 },
  { title: "Detector", width: 90 },
  { title: "Service", width: 94 },
  { title: "Timestamp", width: 130 },
  { title: "Field", width: 165 },
  { title: "Index", width: 130 },
  { title: "Document", width: 95 },
];
const rowFontSize = 8;
const cellPadding = 5;

export async function writePdfReport(
  path: string,
  findings: Finding[],
): Promise<void> {
  const document = new PDFDocument({
    size: "A4",
    layout: "landscape",
    margins: { top: 36, right: 36, bottom: 36, left: 36 },
    bufferPages: true,
  });
  const output = createWriteStream(path);

  await new Promise<void>((resolve, reject) => {
    output.once("finish", resolve);
    output.once("error", reject);
    document.once("error", reject);
    document.pipe(output);

    document.font("Helvetica-Bold").fontSize(18).text("Elastic APM Scan Report");
    document
      .font("Helvetica")
      .fontSize(9)
      .fillColor("#444444")
      .text(`Generated ${new Date().toISOString()} | Findings: ${findings.length}`);
    document.moveDown(1.5);

    let y = document.y;
    const pageBottom = document.page.height - document.page.margins.bottom;

    const drawHeader = (): number => {
      const height = 22;
      let x = document.page.margins.left;
      for (const column of columns) {
        document
          .rect(x, y, column.width, height)
          .fillAndStroke("#1F4E78", "#FFFFFF");
        document
          .font("Helvetica-Bold")
          .fontSize(rowFontSize)
          .fillColor("#FFFFFF")
          .text(column.title, x + cellPadding, y + 6, {
            width: column.width - cellPadding * 2,
            height: height - 8,
          });
        x += column.width;
      }
      return y + height;
    };

    const drawRow = (finding: Finding): number => {
      const values = rowValues(finding);
      const height = measureRow(values);
      let x = document.page.margins.left;
      values.forEach((value, index) => {
        const width = columns[index]!.width;
        document
          .rect(x, y, width, height)
          .fillAndStroke("#FFFFFF", "#C9D2DC");
        document
          .font("Helvetica")
          .fontSize(rowFontSize)
          .fillColor("#111111")
          .text(value, x + cellPadding, y + cellPadding, {
            width: width - cellPadding * 2,
            height: height - cellPadding * 2,
          });
        x += width;
      });
      return y + height;
    };

    const rowValues = (finding: Finding): string[] => [
        finding.severity,
        finding.detector,
        finding.serviceName ?? "-",
        finding.timestamp ?? "-",
        finding.fieldPath,
        finding.index,
        finding.documentId,
      ];

    const measureRow = (values: string[]): number => {
      document.font("Helvetica").fontSize(rowFontSize);
      return Math.max(
        24,
        ...values.map((value, index) =>
          document.heightOfString(value, {
            width: columns[index]!.width - cellPadding * 2,
          }) + cellPadding * 2,
        ),
      );
    };

    y = drawHeader();
    if (findings.length === 0) {
      document
        .font("Helvetica")
        .fontSize(10)
        .fillColor("#444444")
        .text("No findings.", document.page.margins.left, y + 12);
    } else {
      for (const finding of findings) {
        if (y + measureRow(rowValues(finding)) > pageBottom) {
          document.addPage();
          y = document.page.margins.top;
          y = drawHeader();
        }
        y = drawRow(finding);
      }
    }

    document.end();
  });
}
