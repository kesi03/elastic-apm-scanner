# Elastic APM Scanner

A read-only TypeScript CLI that searches Elastic APM events from a chosen time
and reports email addresses and credential-like values with severity labels.
Matched values are never included in the output; findings contain only the
detector, field path, APM index/document identifiers, timestamp, and service.

## Requirements

- Node.js 20 or newer
- pnpm
- An Elasticsearch/Elastic APM endpoint and an API key with read access to the
  selected APM indices

## Setup

```powershell
pnpm install
Copy-Item .env.example .env
```

Set the endpoint and API key in `.env`:

```dotenv
ELASTIC_URL=https://your-elasticsearch.example:9200
ELASTIC_API_KEY=your-api-key
DEFAULT_LOOPBACK_HOURS=78
```

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `ELASTIC_URL` | Yes | — | Elasticsearch URL |
| `ELASTIC_API_KEY` | Yes | — | Elasticsearch API key |
| `DEFAULT_LOOPBACK_HOURS` | No | `78` | Lookback window when no time option is provided |

`.env` is ignored by git. Do not commit credentials.

## Run

Scan using the configured 78-hour default:

```powershell
pnpm dev
```

Choose a start time or relative window:

```powershell
pnpm dev -- --since 2026-01-01T00:00:00Z
pnpm dev -- --hours 24
```

`--since` accepts an ISO-8601 timestamp and takes precedence over `--hours`.
Without either option, `DEFAULT_LOOPBACK_HOURS` is used. The range is inclusive
(`@timestamp >= since`).

Select indices or cap the scan:

```powershell
pnpm dev -- --index "traces-apm*,logs-apm*"
pnpm dev -- --max-docs 10000
pnpm dev -- --index "traces-apm*,logs-apm*" --hours 12 --max-docs 5000
pnpm dev -- --attribute context.request.body --attribute http.request.body
pnpm dev -- --sarif apm-results.sarif --junit apm-results.xml
pnpm dev -- --excel apm-results.xlsx --pdf apm-results.pdf
pnpm dev -- --sarif apm.sarif --junit apm.xml --excel apm.xlsx --pdf apm.pdf
```

The default index pattern is `traces-apm*,logs-apm*`. `--max-docs` is optional;
without it, matching events are paged through until exhausted. Run the compiled
version with `pnpm build` followed by `pnpm start -- --hours 24`.
Repeat `--attribute` for each dotted APM field path to report when it contains
a non-empty payload. Comma-separated paths are also accepted. Attribute findings
are informational and contain the field path only, not the payload.
Use `--sarif <file>` to write a SARIF 2.1.0 report and `--junit <file>` to write
JUnit XML; `--excel <file>` and `--pdf <file>` write Excel workbooks and PDF
reports. The Excel report has a filterable header and frozen first row; the PDF
report uses a paginated findings table. All output options can be combined in
one scan, and are written only when their corresponding option is provided.
JUnit reports represent each finding as a failed test case (including
informational findings), or emit one passing test case when the scan has no
findings. All formats omit matched values.

## Detectors and severity

| Detector | Severity | What it checks |
| --- | --- | --- |
| Email | LOW | Email-address-shaped strings in APM event fields |
| JWT | HIGH | JWT-shaped strings |
| Bearer token | CRITICAL | Values following a `Bearer` authorization scheme |
| Password | CRITICAL | Non-empty values under `password`, `passwd`, or `pwd` fields |
| Token field | CRITICAL | Non-empty values under token, access/refresh-token, API-key, or secret fields |
| SQL secret literal | CRITICAL | Quoted values assigned to password/token/secret/API-key columns in SQL statement fields |
| Sensitive header | CRITICAL | Non-empty Authorization, Cookie, API-key, and related HTTP header values |
| Payload attribute | INFORMATIONAL | Presence of each configured non-empty `--attribute` field |

SQL detection looks for credential-like assignments in statement/query fields;
it is not a SQL injection analyzer. The detector registry is in
`src/detectors.ts`, so additional detectors can be added there. Supported
severity levels are `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, and `INFORMATIONAL`.

## Development

```powershell
pnpm test
pnpm build
```

The scanner does not modify Elasticsearch data. Review findings in accordance
with your organization’s data-handling policy; identifiers and field paths may
still be sensitive even though matched values are redacted.
