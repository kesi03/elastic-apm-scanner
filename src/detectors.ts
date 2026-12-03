import type { Detector, Finding } from "./types.js";

const EMAIL_PATTERN = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
const JWT_PATTERN =
  /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g;
const BEARER_PATTERN = /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi;
const PASSWORD_KEY_PATTERN = /(?:^|[._-])(?:password|passwd|pwd)(?:$|[._-])/i;
const TOKEN_FIELD_PATTERN =
  /(?:^|[._-])(?:access[_-]?token|refresh[_-]?token|api[_-]?key|token|secret)(?:$|[._-])/i;
const SQL_SECRET_PATTERN =
  /\b(?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?token)\b\s*(?:=|LIKE)\s*(['"])(.*?)\1/i;
const HEADER_PATH_PATTERN = /(?:^|\.)headers(?:\.|\[|$)/i;
const SENSITIVE_HEADER_NAMES = new Set([
  "authorization",
  "proxyauthorization",
  "cookie",
  "setcookie",
  "apikey",
  "xapikey",
  "xauthtoken",
  "xaccesstoken",
]);
const REDACTED_VALUE_PATTERN = /^(?:\[?redacted\]?|[*x•_-]+|null|undefined)$/i;

function isExposed(value: string): boolean {
  return value.trim().length > 0 && !REDACTED_VALUE_PATTERN.test(value.trim());
}

function isSensitiveHeader(name: string | undefined): boolean {
  return name !== undefined && SENSITIVE_HEADER_NAMES.has(name.toLowerCase().replace(/[-_]/g, ""));
}

export const detectors: Detector[] = [
  {
    id: "email",
    severity: "LOW",
    detect: (value) => {
      EMAIL_PATTERN.lastIndex = 0;
      return EMAIL_PATTERN.test(value);
    },
  },
  {
    id: "jwt",
    severity: "HIGH",
    detect: (value) => {
      JWT_PATTERN.lastIndex = 0;
      return JWT_PATTERN.test(value);
    },
  },
  {
    id: "bearer-token",
    severity: "CRITICAL",
    detect: (value) => {
      BEARER_PATTERN.lastIndex = 0;
      return BEARER_PATTERN.test(value);
    },
  },
  {
    id: "sql-secret-literal",
    severity: "CRITICAL",
    detect: (value, fieldPath) => {
      if (!/\b(?:sql|statement|query)\b/i.test(fieldPath)) return false;
      const match = SQL_SECRET_PATTERN.exec(value);
      return match !== null && isExposed(match[2] ?? "");
    },
  },
  {
    id: "sensitive-header",
    severity: "CRITICAL",
    detect: (value, fieldPath, headerName) =>
      isExposed(value) &&
      isSensitiveHeader(headerName ?? getHeaderName(fieldPath)),
  },
];

function getHeaderName(fieldPath: string): string | undefined {
  if (!HEADER_PATH_PATTERN.test(fieldPath)) return undefined;
  return fieldPath.split(".").at(-1)?.replace(/\[\d+\]$/, "");
}

export function detectFindings(
  document: Record<string, unknown>,
  metadata: Pick<Finding, "index" | "documentId">,
  payloadAttributes: string[] = [],
): Finding[] {
  const findings: Finding[] = [];
  const timestamp = getString(document, "@timestamp");
  const serviceName = getString(document, "service.name");
  const configuredAttributes = new Set(payloadAttributes);

  const visit = (
    value: unknown,
    path: string,
    headerName?: string,
  ): void => {
    if (configuredAttributes.has(path) && isPresent(value)) {
      findings.push({
        ...metadata,
        detector: "payload-attribute",
        severity: "INFORMATIONAL",
        fieldPath: path,
        ...(timestamp ? { timestamp } : {}),
        ...(serviceName ? { serviceName } : {}),
      });
    }

    if (typeof value === "string") {
      if (PASSWORD_KEY_PATTERN.test(path) && isExposed(value)) {
        findings.push({
          ...metadata,
          detector: "password",
          severity: "CRITICAL",
          fieldPath: path,
          ...(timestamp ? { timestamp } : {}),
          ...(serviceName ? { serviceName } : {}),
        });
      }

      if (TOKEN_FIELD_PATTERN.test(path) && isExposed(value)) {
        findings.push({
          ...metadata,
          detector: "token-field",
          severity: "CRITICAL",
          fieldPath: path,
          ...(timestamp ? { timestamp } : {}),
          ...(serviceName ? { serviceName } : {}),
        });
      }

      for (const detector of detectors) {
        if (detector.detect(value, path, headerName)) {
          findings.push({
            ...metadata,
            detector: detector.id,
            severity: detector.severity,
            fieldPath: path,
            ...(timestamp ? { timestamp } : {}),
            ...(serviceName ? { serviceName } : {}),
          });
        }
      }
      return;
    }

    if (Array.isArray(value)) {
      value.forEach((item, index) => visit(item, `${path}[${index}]`));
      return;
    }

    if (value && typeof value === "object") {
      const headerRecordName =
        HEADER_PATH_PATTERN.test(path) &&
        "name" in value &&
        typeof value.name === "string"
          ? value.name
          : undefined;
      for (const [key, nestedValue] of Object.entries(value)) {
        const nestedHeaderName =
          key.toLowerCase() === "value" && headerRecordName
            ? headerRecordName
            : isSensitiveHeader(key)
              ? key
              : headerName;
        visit(
          nestedValue,
          path ? `${path}.${key}` : key,
          nestedHeaderName,
        );
      }
    }
  };

  visit(document, "");
  return findings;
}

function isPresent(value: unknown): boolean {
  if (value === null || value === undefined) return false;
  if (typeof value === "string") return value.trim().length > 0;
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === "object") return Object.keys(value).length > 0;
  return true;
}

function getString(document: Record<string, unknown>, path: string): string | undefined {
  const value = path.split(".").reduce<unknown>((current, key) => {
    if (!current || typeof current !== "object") return undefined;
    return (current as Record<string, unknown>)[key];
  }, document);
  return typeof value === "string" ? value : undefined;
}
