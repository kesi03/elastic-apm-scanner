import "dotenv/config";
import { z } from "zod";

const configSchema = z.object({
  ELASTIC_URL: z.string().url(),
  ELASTIC_API_KEY: z.string().min(1),
  DEFAULT_LOOPBACK_HOURS: z.coerce.number().int().positive().default(78),
});

export type Config = z.infer<typeof configSchema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const parsed = configSchema.safeParse(env);
  if (!parsed.success) {
    const details = parsed.error.issues
      .map((issue) => `${issue.path.join(".")}: ${issue.message}`)
      .join("; ");
    throw new Error(`Invalid configuration: ${details}`);
  }
  return parsed.data;
}

export function resolveSince(
  since: string | undefined,
  hours: number,
  now = new Date(),
): string {
  if (since) {
    const timestamp = new Date(since);
    if (Number.isNaN(timestamp.getTime())) {
      throw new Error(`Invalid --since timestamp: ${since}`);
    }
    return timestamp.toISOString();
  }
  if (!Number.isFinite(hours) || hours <= 0) {
    throw new Error("--hours must be a positive number");
  }
  return new Date(now.getTime() - hours * 60 * 60 * 1000).toISOString();
}
