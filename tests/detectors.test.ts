import { describe, expect, it } from "vitest";
import { detectFindings } from "../src/detectors.js";

describe("detectFindings", () => {
  it("detects email, JWT, bearer tokens, and passwords in nested APM fields", () => {
    const findings = detectFindings(
      {
        "@timestamp": "2026-01-01T00:00:00.000Z",
        service: { name: "checkout" },
        user: { email: "person@example.com" },
        labels: {
          auth: "Bearer abc.def-123",
          jwt: "eyJabcdefgh.eyJabcdefgh.eyJabcdefgh",
          password: "very-secret-value",
          access_token: "opaque-token-value",
        },
      },
      { index: "traces-apm-default", documentId: "event-1" },
    );

    expect(findings.map(({ detector, severity, fieldPath }) => ({
      detector,
      severity,
      fieldPath,
    }))).toEqual([
      { detector: "email", severity: "LOW", fieldPath: "user.email" },
      { detector: "bearer-token", severity: "CRITICAL", fieldPath: "labels.auth" },
      { detector: "jwt", severity: "HIGH", fieldPath: "labels.jwt" },
      { detector: "password", severity: "CRITICAL", fieldPath: "labels.password" },
      { detector: "token-field", severity: "CRITICAL", fieldPath: "labels.access_token" },
    ]);
    expect(findings[0]).toMatchObject({
      timestamp: "2026-01-01T00:00:00.000Z",
      serviceName: "checkout",
      index: "traces-apm-default",
      documentId: "event-1",
    });
    expect(JSON.stringify(findings)).not.toContain("very-secret-value");
    expect(JSON.stringify(findings)).not.toContain("opaque-token-value");
  });

  it("does not report empty password fields or ordinary text as credentials", () => {
    expect(
      detectFindings(
        { password: "", message: "no credentials in this message" },
        { index: "traces-apm-default", documentId: "event-2" },
      ),
    ).toEqual([]);
  });

  it("finds credential literals in SQL and secret-bearing header values", () => {
    const findings = detectFindings(
      {
        span: {
          db: {
            statement: "UPDATE users SET password = 'sql-secret-value'",
          },
        },
        http: {
          request: {
            headers: [
              { name: "Authorization", value: "Bearer header-secret-value" },
              { name: "Accept", value: "application/json" },
            ],
          },
        },
      },
      { index: "traces-apm-default", documentId: "event-3" },
    );

    expect(findings.map(({ detector, fieldPath }) => ({ detector, fieldPath }))).toEqual([
      {
        detector: "sql-secret-literal",
        fieldPath: "span.db.statement",
      },
      {
        detector: "bearer-token",
        fieldPath: "http.request.headers[0].value",
      },
      {
        detector: "sensitive-header",
        fieldPath: "http.request.headers[0].value",
      },
    ]);
    expect(JSON.stringify(findings)).not.toContain("sql-secret-value");
    expect(JSON.stringify(findings)).not.toContain("header-secret-value");
  });

  it("reports configured non-empty payload attributes without exposing values", () => {
    const findings = detectFindings(
      {
        context: {
          request: {
            body: { message: "private payload content" },
            empty: "",
          },
        },
      },
      { index: "traces-apm-default", documentId: "event-4" },
      ["context.request.body", "context.request.empty"],
    );

    expect(findings).toEqual([
      expect.objectContaining({
        detector: "payload-attribute",
        severity: "INFORMATIONAL",
        fieldPath: "context.request.body",
      }),
    ]);
    expect(JSON.stringify(findings)).not.toContain("private payload content");
  });
});
