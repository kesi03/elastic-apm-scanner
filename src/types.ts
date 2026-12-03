export const SEVERITIES = [
  "CRITICAL",
  "HIGH",
  "MEDIUM",
  "LOW",
  "INFORMATIONAL",
] as const;

export type Severity = (typeof SEVERITIES)[number];

export interface Finding {
  detector: string;
  severity: Severity;
  fieldPath: string;
  index: string;
  documentId: string;
  timestamp?: string;
  serviceName?: string;
}

export interface Detector {
  id: string;
  severity: Severity;
  detect(value: string, fieldPath: string, headerName?: string): boolean;
}
