import { Client } from "@elastic/elasticsearch";
import { detectFindings } from "./detectors.js";
import type { Finding } from "./types.js";

const SCROLL_DURATION = "1m";
const PAGE_SIZE = 500;

interface ScanOptions {
  client: Client;
  index: string;
  since: string;
  maxDocs?: number;
  payloadAttributes?: string[];
  onProgress?: (documentsScanned: number) => void;
}

export async function scanApm({
  client,
  index,
  since,
  maxDocs,
  payloadAttributes = [],
  onProgress,
}: ScanOptions): Promise<{ findings: Finding[]; documentsScanned: number }> {
  const findings: Finding[] = [];
  let documentsScanned = 0;
  let scrollId: string | undefined;

  try {
    const initialResponse = await client.search<Record<string, unknown>>({
      index,
      scroll: SCROLL_DURATION,
      size: PAGE_SIZE,
      sort: ["_doc"],
      query: {
        range: {
          "@timestamp": { gte: since },
        },
      },
    });
    scrollId = initialResponse._scroll_id;
    let hits = initialResponse.hits.hits;

    while (true) {
      for (const hit of hits) {
        if (maxDocs !== undefined && documentsScanned >= maxDocs) break;
        documentsScanned += 1;
        if (hit._source) {
          findings.push(
            ...detectFindings(hit._source, {
              index: hit._index ?? index,
              documentId: hit._id ?? "(unknown)",
            }, payloadAttributes),
          );
        }
      }
      onProgress?.(documentsScanned);

      if (
        hits.length === 0 ||
        (maxDocs !== undefined && documentsScanned >= maxDocs)
      ) {
        break;
      }

      if (!scrollId) {
        throw new Error("Elasticsearch did not return a scroll ID");
      }
      const next = await client.scroll<Record<string, unknown>>({
        scroll_id: scrollId,
        scroll: SCROLL_DURATION,
      });
      hits = next.hits.hits;
      scrollId = next._scroll_id ?? scrollId;
    }
  } finally {
    if (scrollId) {
      await client.clearScroll({ scroll_id: scrollId });
    }
  }

  return { findings, documentsScanned };
}
