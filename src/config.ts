import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

export function loadDotEnv(cwd = process.cwd()): void {
  const envPath = resolve(cwd, ".env");
  if (!existsSync(envPath)) return;
  const raw = readFileSync(envPath, "utf8");
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    let val = trimmed.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env)) process.env[key] = val;
  }
}

export interface AppConfig {
  port: number;
  archilApiKey: string | undefined;
  archilRegion: string;
  openrouterApiKey: string | undefined;
  anthropicApiKey: string | undefined;
  openaiApiKey: string | undefined;
  llmBaseUrl: string | undefined;
  llmApiKey: string | undefined;
  defaultWestModel: string;
  defaultEastModel: string;
}

export function getConfig(): AppConfig {
  loadDotEnv();
  return {
    port: Number(process.env.PORT || 8383),
    archilApiKey: process.env.ARCHIL_API_KEY || undefined,
    archilRegion: process.env.ARCHIL_REGION || "aws-us-east-1",
    openrouterApiKey: process.env.OPENROUTER_API_KEY || undefined,
    anthropicApiKey: process.env.ANTHROPIC_API_KEY || undefined,
    openaiApiKey: process.env.OPENAI_API_KEY || undefined,
    llmBaseUrl: process.env.LLM_BASE_URL || undefined,
    llmApiKey: process.env.LLM_API_KEY || undefined,
    defaultWestModel: process.env.WEST_MODEL || "anthropic/claude-sonnet-4.6",
    defaultEastModel: process.env.EAST_MODEL || "openai/gpt-5.2",
  };
}
