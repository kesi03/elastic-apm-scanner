import { Client } from "@elastic/elasticsearch";
import chalk from "chalk";
import Table from "cli-table3";
import { writeFile } from "node:fs/promises";
import ora from "ora";
import pino from "pino";
import yargs from "yargs";
import { hideBin } from "yargs/helpers";
import { loadConfig, resolveSince } from "./config.js";
import { writeExcelReport } from "./excel.js";
import { createJunitReport } from "./junit.js";
import { writePdfReport } from "./pdf.js";
import { scanApm } from "./scanner.js";
import { createSarifReport } from "./sarif.js";
import type { Finding, Severity } from "./types.js";

const logger = pino({ level: process.env.LOG_LEVEL ?? "info" });

const severityColor: Record<Severity, (text: string) => string> = {
  CRITICAL: chalk.bgRed.white,
  HIGH: chalk.red,
  MEDIUM: chalk.yellow,
  LOW: chalk.blue,
  INFORMATIONAL: chalk.gray,
};

function printFindings(findings: Finding[]): void {
  const table = new Table({
    head: ["Severity", "Detector", "Service", "Timestamp", "Field", "Index", "Document"],
    wordWrap: true,
    colWidths: [15, 16, 20, 26, 34, 24, 22],
  });

  for (const finding of findings) {
    table.push([
      severityColor[finding.severity](finding.severity),
      finding.detector,
      finding.serviceName ?? "-",
      finding.timestamp ?? "-",
      finding.fieldPath,
      finding.index,
      finding.documentId,
    ]);
  }
  console.log(table.toString());

  const counts = findings.reduce<Record<Severity, number>>(
    (result, finding) => {
      result[finding.severity] += 1;
      return result;
    },
    { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFORMATIONAL: 0 },
  );
  console.log(
    `Findings: ${findings.length} | ` +
      Object.entries(counts)
        .filter(([, count]) => count > 0)
        .map(([severity, count]) => `${severity}: ${count}`)
        .join(" | "),
  );
}

async function main(): Promise<void> {
  const argv = hideBin(process.argv).filter(
    (argument, index) => !(index === 0 && argument === "--"),
  );
  const args = await yargs(argv)
    .scriptName("elastic-apm-scanner")
    .option("since", {
      type: "string",
      description: "Scan events at or after this ISO-8601 timestamp",
    })
    .option("hours", {
      type: "number",
      description: "Look back this many hours (default from .env)",
    })
    .option("index", {
      type: "string",
      description: "Elasticsearch APM index pattern",
      default: "traces-apm*,logs-apm*",
    })
    .option("max-docs", {
      type: "number",
      description: "Maximum number of documents to scan",
    })
    .option("attribute", {
      type: "array",
      string: true,
      description: "Dotted APM field path to report when present (repeatable)",
    })
    .option("sarif", {
      type: "string",
      description: "Write findings as a SARIF 2.1.0 report to this file",
    })
    .option("junit", {
      type: "string",
      description: "Write findings as JUnit XML to this file",
    })
    .option("excel", {
      type: "string",
      description: "Write findings as an Excel workbook to this file",
    })
    .option("pdf", {
      type: "string",
      description: "Write findings as a PDF report to this file",
    })
    .strict()
    .help()
    .parse();

  const config = loadConfig();
  if (args["max-docs"] !== undefined && (!Number.isInteger(args["max-docs"]) || args["max-docs"] <= 0)) {
    throw new Error("--max-docs must be a positive integer");
  }
  const since = resolveSince(args.since, args.hours ?? config.DEFAULT_LOOPBACK_HOURS);
  const client = new Client({
    node: config.ELASTIC_URL,
    auth: { apiKey: config.ELASTIC_API_KEY },
  });
  const spinner = ora(`Scanning APM events since ${since}`).start();

  try {
    const result = await scanApm({
      client,
      index: args.index,
      since,
      maxDocs: args["max-docs"],
      payloadAttributes: (args.attribute ?? []).flatMap((attribute) =>
        attribute.split(",").map((item) => item.trim()).filter(Boolean),
      ),
      onProgress: (count) => {
        spinner.text = `Scanned ${count} APM events`;
      },
    });
    if (args.sarif) {
      await writeFile(
        args.sarif,
        `${JSON.stringify(createSarifReport(result.findings), null, 2)}\n`,
        "utf8",
      );
    }
    if (args.junit) {
      await writeFile(args.junit, createJunitReport(result.findings), "utf8");
    }
    if (args.excel) {
      await writeExcelReport(args.excel, result.findings);
    }
    if (args.pdf) {
      await writePdfReport(args.pdf, result.findings);
    }
    spinner.succeed(`Scanned ${result.documentsScanned} APM events`);
    printFindings(result.findings);
    logger.info(
      { documentsScanned: result.documentsScanned, findings: result.findings.length },
      "APM scan complete",
    );
  } catch (error) {
    spinner.fail("APM scan or report writing failed");
    logger.error({ err: error }, "Unable to complete scan or write report");
    process.exitCode = 1;
  } finally {
    await client.close();
  }
}

main().catch((error: unknown) => {
  logger.error({ err: error }, "Unable to start scanner");
  process.exitCode = 1;
});
