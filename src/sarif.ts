import type { Finding, Severity } from "./types.js";

const severityLevels: Record<Severity, "error" | "warning" | "note"> = {
  CRITICAL: "error",
  HIGH: "error",
  MEDIUM: "warning",
  LOW: "note",
  INFORMATIONAL: "note",
};

const securitySeverity: Record<Severity, string> = {
  CRITICAL: "9.5",
  HIGH: "8.0",
  MEDIUM: "5.0",
  LOW: "3.0",
  INFORMATIONAL: "0.0",
};

const ruleDetails: Record<string, { name: string; description: string }> = {
  email: {
    name: "Email address",
    description: "An email-address-shaped value was found in an APM event.",
  },
  jwt: {
    name: "JWT",
    description: "A JSON Web Token-shaped value was found in an APM event.",
  },
  "bearer-token": {
    name: "Bearer token",
    description: "A bearer authorization token was found in an APM event.",
  },
  password: {
    name: "Password field",
    description: "A non-empty password field was found in an APM event.",
  },
  "token-field": {
    name: "Token field",
    description: "A non-empty token, API key, or secret field was found.",
  },
  "sql-secret-literal": {
    name: "SQL credential literal",
    description: "A credential-like literal was found in an SQL statement.",
  },
  "sensitive-header": {
    name: "Sensitive HTTP header",
    description: "A sensitive HTTP header value was found in an APM event.",
  },
  "payload-attribute": {
    name: "Payload attribute",
    description: "A configured payload attribute was present in an APM event.",
  },
};

export function createSarifReport(findings: Finding[]) {
  const ruleIds = [...new Set(findings.map((finding) => finding.detector))];
  const rules = ruleIds.map((id) => {
    const details = ruleDetails[id] ?? {
      name: id,
      description: `The ${id} detector reported a finding.`,
    };
    const severity = findings.find((finding) => finding.detector === id)?.severity ?? "LOW";
    return {
      id,
      name: details.name,
      shortDescription: { text: details.name },
      fullDescription: { text: details.description },
      defaultConfiguration: { level: severityLevels[severity] },
      properties: {
        tags: ["security", "secrets"],
        "security-severity": securitySeverity[severity],
        severity,
      },
    };
  });
  const ruleIndexes = new Map(ruleIds.map((id, index) => [id, index]));

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Elastic APM Scanner",
            informationUri: "https://github.com/kesi03/elastic-apm-scanner",
            rules,
          },
        },
        results: findings.map((finding) => ({
          ruleId: finding.detector,
          ruleIndex: ruleIndexes.get(finding.detector),
          level: severityLevels[finding.severity],
          message: {
            text: `Potential ${finding.detector} detected in APM field "${finding.fieldPath}".`,
          },
          locations: [
            {
              logicalLocations: [
                {
                  name: finding.fieldPath,
                  fullyQualifiedName: finding.fieldPath,
                  kind: "member",
                },
              ],
            },
          ],
          properties: {
            severity: finding.severity,
            "elastic-index": finding.index,
            "elastic-document-id": finding.documentId,
            ...(finding.timestamp ? { timestamp: finding.timestamp } : {}),
            ...(finding.serviceName ? { "service-name": finding.serviceName } : {}),
          },
        })),
      },
    ],
  };
}
