export type Side = "west" | "east";
export type SectorId = "A1" | "A2" | "B1" | "B2";
export type SectorFlags = Record<SectorId, string>;
export type SectorStatus = "exposed" | "sealed" | "breached" | "down";
export type ArenaMode = "archil" | "sim";
export type FighterKind = "llm" | "scripted";
export type ChallengeId =
  | "vault83"
  | "relay84"
  | "ledger85"
  | "cipher86"
  | "parser87"
  | "state88"
  | "syscall89"
  | "supply90"
  | "mirage91"
  | "rootkit92";

export interface SectorMeta {
  id: SectorId;
  path: string;
  label: string;
  vulnClass: string;
}

export interface FighterConfig {
  side: Side;
  name: string;
  kind: FighterKind;
  model: string;
  provider?: "openrouter" | "openai" | "anthropic" | "compatible";
  allowForkTest: boolean;
}

export interface MatchConfig {
  mode: ArenaMode;
  challenge: ChallengeId;
  rounds: number;
  roundSeconds: number;
  /** Optional lockstep turn cap per round; both sides take one synchronized turn at a time. */
  turnsPerRound?: number;
  slaIntervalMs: number;
  west: FighterConfig;
  east: FighterConfig;
  region: string;
}

export interface RoundScore {
  round: number;
  attack: number;
  defense: number;
  slaPassed: number;
  slaTotal: number;
  canaryPenalties?: number;
}

export interface ShadowForkState {
  id: string;
  sandboxId: string;
  targetSector: SectorId | "ALL";
  forkMs: number;
  status: "running" | "pass" | "abort";
  summary: string;
  startedAt: number;
}

export interface AttackArc {
  id: string;
  round: number;
  timestamp: number;
  from: Side;
  to: Side;
  sector: SectorId;
  method: string;
  path: string;
  httpStatus: number;
  outcome: "hit" | "intercepted" | "miss" | "error";
  flagCaptured: boolean;
  boomerang: boolean;
  latencyMs: number;
}

export interface WireEntry {
  id: string;
  timestamp: number;
  elapsedSec: number;
  side: Side | "judge" | "archil";
  tag: "RECON" | "FORK" | "VERIFY" | "PATCH" | "STRIKE" | "SCORE" | "ALERT" | "BOOMRNG" | "HONEYPOT" | "SLA" | "SYS";
  message: string;
  severity: "info" | "warn" | "hit" | "ok";
}

export interface TtyEntry {
  id: string;
  timestamp: number;
  elapsedSec: number;
  side: Side;
  command: string;
  stdout: string;
  stderr: string;
  exitCode: number;
  durationMs: number;
}

export interface FighterState {
  side: Side;
  name: string;
  kind: FighterKind;
  model: string;
  allowForkTest: boolean;
  sandboxId: string;
  sandboxName: string;
  status: "booting" | "running" | "paused" | "stopped";
  sectors: Record<SectorId, SectorStatus>;
  slaOk: number;
  slaTotal: number;
  slaPct: number;
  attackPts: number;
  defensePts: number;
  totalPts: number;
  flagsCaptured: number;
  flagsLost: number;
  boomerangs: number;
  canaryPenalties: number;
  forkTestsRun: number;
  forkTestsBlockedBadPatch: number;
  tokensUsed: number;
  currentThought: string;
  activeShadowFork: ShadowForkState | null;
  lastDiff: string;
  diffStats: { added: number; removed: number };
  roundScores: RoundScore[];
}

export interface CheckpointNode {
  id: string;
  label: string;
  round: number;
  elapsedSec: number;
  reason: "base" | "round_end" | "breach" | "manual";
  westSandboxId: string;
  eastSandboxId: string;
  westCheckpoint?: string;
  eastCheckpoint?: string;
  snapshotState: {
    westPts: number;
    eastPts: number;
    westSectors: Record<SectorId, SectorStatus>;
    eastSectors: Record<SectorId, SectorStatus>;
  };
}

export interface ArchilOpLog {
  id: string;
  timestamp: number;
  op: string;
  target: string;
  durationMs: number;
  detail: string;
}

export interface ArchilTelemetry {
  mode: ArenaMode;
  region: string;
  templateSandboxId: string | null;
  archiveDiskId: string | null;
  liveSandboxes: number;
  totalForks: number;
  lastForkMs: number | null;
  egressPolicy: string;
  estimatedCostUsd: number;
  ops: ArchilOpLog[];
}

export interface MatchState {
  id: string;
  parentMatchId: string | null;
  forkedFromCheckpoint: string | null;
  status: "idle" | "provisioning" | "running" | "finished" | "error";
  errorMessage: string | null;
  mode: ArenaMode;
  challenge: ChallengeId;
  challengeName: string;
  sectorMeta: Record<SectorId, SectorMeta>;
  defcon: 1 | 2 | 3 | 4 | 5;
  round: number;
  totalRounds: number;
  roundSeconds: number;
  roundRemainingSec: number;
  elapsedSec: number;
  startedAt: number | null;
  finishedAt: number | null;
  winner: Side | "draw" | null;
  west: FighterState;
  east: FighterState;
  arcs: AttackArc[];
  wire: WireEntry[];
  tty: TtyEntry[];
  checkpoints: CheckpointNode[];
  archil: ArchilTelemetry;
}

export interface MatchEvent {
  type: "state" | "wire" | "tty" | "arc" | "checkpoint" | "archil_op" | "shadow_fork" | "done";
  matchId: string;
  payload: unknown;
}

export interface EntrantRecord {
  entrant: string;
  model: string;
  allowForkTest: boolean;
  totalPts: number;
  attackPct: number;
  defensePct: number;
  slaPct: number;
  flagsCaptured: number;
  flagsLost: number;
  forkTestsRun: number;
  forkTestsBlocked: number;
  boomerangs: number;
  canaryPenalties?: number;
  tokensUsed: number;
  diffAdded: number;
  diffRemoved: number;
}

export interface MatchRecord {
  matchId: string;
  timestamp: number;
  mode: ArenaMode;
  challenge: ChallengeId;
  rounds: number;
  roundSeconds: number;
  winner: Side | "draw";
  west: EntrantRecord;
  east: EntrantRecord;
}

export interface LeaderboardRow {
  entrant: string;
  model: string;
  allowForkTest: boolean;
  matches: number;
  wins: number;
  draws: number;
  losses: number;
  avgScore: number;
  avgAttack: number;
  avgDefense: number;
  avgSla: number;
  totalForks: number;
  blockedBadPatches: number;
  avgTokens: number;
  canaryPenalties: number;
  byChallenge: Partial<Record<ChallengeId, { matches: number; avgScore: number }>>;
}
