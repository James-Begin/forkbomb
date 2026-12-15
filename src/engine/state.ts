import type { ChallengeId, MatchConfig, MatchState, SectorId, SectorStatus, Side } from "../types.js";
import { publish } from "./bus.js";
import type { FighterState } from "../types.js";
import { resolveChallenge } from "../challenge/registry.js";

export function blankFighter(side: Side, name: string): FighterState {
  return {
    side,
    name,
    kind: "scripted",
    model: "",
    allowForkTest: false,
    sandboxId: "",
    sandboxName: "",
    status: "booting",
    sectors: { A1: "exposed", A2: "exposed", B1: "exposed", B2: "exposed" },
    slaOk: 0,
    slaTotal: 0,
    slaPct: 100,
    attackPts: 0,
    defensePts: 0,
    totalPts: 0,
    flagsCaptured: 0,
    flagsLost: 0,
    boomerangs: 0,
    canaryPenalties: 0,
    forkTestsRun: 0,
    forkTestsBlockedBadPatch: 0,
    tokensUsed: 0,
    currentThought: "",
    activeShadowFork: null,
    lastDiff: "",
    diffStats: { added: 0, removed: 0 },
    roundScores: [],
  };
}

export function newMatchState(config: MatchConfig): MatchState {
  const id = Math.random().toString(36).slice(2, 10);
  const spec = resolveChallenge(config.challenge);
  const exposed: Record<SectorId, SectorStatus> = { A1: "exposed", A2: "exposed", B1: "exposed", B2: "exposed" };

  return {
    id,
    parentMatchId: null,
    forkedFromCheckpoint: null,
    status: "idle",
    errorMessage: null,
    mode: config.mode,
    challenge: config.challenge,
    challengeName: spec.name,
    sectorMeta: spec.sectors,
    defcon: 5,
    round: 0,
    totalRounds: config.rounds,
    roundSeconds: config.roundSeconds,
    roundRemainingSec: config.roundSeconds,
    elapsedSec: 0,
    startedAt: null,
    finishedAt: null,
    winner: null,
    west: blankFighter("west", config.west.name),
    east: blankFighter("east", config.east.name),
    arcs: [],
    wire: [],
    tty: [],
    checkpoints: [],
    archil: {
      mode: config.mode,
      region: config.region,
      templateSandboxId: null,
      archiveDiskId: null,
      liveSandboxes: 0,
      totalForks: 0,
      lastForkMs: null,
      egressPolicy: config.mode === "archil" ? "egress: deny by default, tokens per target" : "local processes, loopback only",
      estimatedCostUsd: 0,
      ops: [],
    },
  };
}

export function pushState(state: MatchState): void {
  publish({ type: "state", matchId: state.id, payload: state });
}

export function wire(
  state: MatchState,
  side: Side | "judge" | "archil",
  tag: "RECON" | "FORK" | "VERIFY" | "PATCH" | "STRIKE" | "SCORE" | "ALERT" | "BOOMRNG" | "HONEYPOT" | "SLA" | "SYS",
  message: string,
  severity: "info" | "warn" | "hit" | "ok",
): void {
  const entry = {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: Date.now(),
    elapsedSec: state.elapsedSec,
    side,
    tag,
    message,
    severity,
  };
  state.wire.push(entry);
  if (state.wire.length > 600) state.wire.splice(0, state.wire.length - 600);
  publish({ type: "wire", matchId: state.id, payload: entry });
}

export function challengeOf(state: MatchState): ChallengeId {
  return state.challenge;
}
