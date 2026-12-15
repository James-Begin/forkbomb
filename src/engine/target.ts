import type { ChallengeSpec } from "../challenge/registry.js";
import type { SectorFlags, SectorId, Side } from "../types.js";

export interface ShellResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  durationMs: number;
}

export interface HttpResult {
  status: number;
  body: string;
  latencyMs: number;
}

export interface SlaResult {
  sectors: Record<SectorId, boolean>;
  ok: boolean;
  latencyMs: number;
}

export interface DiffResult {
  diff: string;
  added: number;
  removed: number;
}

export interface TargetRuntime {
  readonly kind: "archil" | "local";
  readonly side: Side;
  readonly challenge: ChallengeSpec;
  readonly label: string;
  readonly sandboxId: string;
  readonly servicePath: string;
  readonly servicePort: number;
  readonly restartCmd: string;

  shell(command: string): Promise<ShellResult>;
  http(method: string, path: string, body?: string, auth?: string, headers?: Record<string, string>): Promise<HttpResult>;
  sla(): Promise<SlaResult>;
  diff(): Promise<DiffResult>;
  plantFlag(flag: string): Promise<void>;
  plantSectorFlags?(flags: SectorFlags): Promise<void>;
  plantCanary?(flag: string): Promise<void>;
  snapshot(checkpointId: string): Promise<string | undefined>;
  fork(name: string, checkpointId?: string): Promise<{ runtime: TargetRuntime; forkMs: number }>;
  forkWithRetry?(name: string, checkpointId?: string): Promise<{ runtime: TargetRuntime; forkMs: number }>;
  destroy(): Promise<void>;
}
