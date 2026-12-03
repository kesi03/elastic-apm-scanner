import type { Finding } from "./types.js";

function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export function createJunitReport(findings: Finding[]): string {
  const testCount = Math.max(findings.length, 1);
  const cases =
    findings.length === 0
      ? '    <testcase classname="ElasticApmScanner" name="scan" time="0" />'
      : findings
          .map((finding) => {
            const details = [
              `Severity: ${finding.severity}`,
              `Index: ${finding.index}`,
              `Document: ${finding.documentId}`,
              ...(finding.timestamp ? [`Timestamp: ${finding.timestamp}`] : []),
              ...(finding.serviceName ? [`Service: ${finding.serviceName}`] : []),
            ].join("\n");
            const message = `${finding.severity}: ${finding.detector} detected in ${finding.fieldPath}`;
            return [
              `    <testcase classname="ElasticApmScanner.${escapeXml(finding.detector)}"`,
              ` name="${escapeXml(`${finding.fieldPath} (${finding.documentId})`)}" time="0">`,
              `      <failure type="${escapeXml(finding.severity)}" message="${escapeXml(message)}">${escapeXml(details)}</failure>`,
              "    </testcase>",
            ].join("");
          })
          .join("\n");

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuites name="Elastic APM Scanner" tests="${testCount}" failures="${findings.length}" errors="0" time="0">`,
    `  <testsuite name="APM scan" tests="${testCount}" failures="${findings.length}" errors="0" time="0">`,
    cases,
    "  </testsuite>",
    "</testsuites>",
    "",
  ].join("\n");
}
