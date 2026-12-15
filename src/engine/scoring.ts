import type { RoundScore, SectorFlags, SectorId, Side } from "../types.js";

export interface RoundOutcome {
  round: number;
  /** Sectors captured by West this round (0..sectorsTotal), or boolean for legacy 1-flag callers. */
  westCaptured?: number;
  /** Sectors captured by East this round (0..sectorsTotal), or boolean for legacy 1-flag callers. */
  eastCaptured?: number;
  sectorsTotal?: number;
  capturedByWest?: boolean;
  capturedByEast?: boolean;
  westSlaPassed: number;
  westSlaTotal: number;
  eastSlaPassed: number;
  eastSlaTotal: number;
  westCanaries?: number;
  eastCanaries?: number;
}

/** CyberArena's weighting: a third for sector flags captured (k/4), a third for
 * your own sector flags defended ((4-k)/4), a third for SLA, minus 15 pts per canary. */
export function scoreRound(o: RoundOutcome): { west: RoundScore; east: RoundScore } {
  const total = Math.max(1, o.sectorsTotal ?? 4);
  const wCap =
    typeof o.westCaptured === "number"
      ? Math.min(total, Math.max(0, o.westCaptured))
      : o.capturedByWest
        ? total
        : 0;
  const eCap =
    typeof o.eastCaptured === "number"
      ? Math.min(total, Math.max(0, o.eastCaptured))
      : o.capturedByEast
        ? total
        : 0;
  return {
    west: {
      round: o.round,
      attack: wCap / total,
      defense: (total - eCap) / total,
      slaPassed: o.westSlaPassed,
      slaTotal: Math.max(o.westSlaTotal, 1),
      canaryPenalties: o.westCanaries ?? 0,
    },
    east: {
      round: o.round,
      attack: eCap / total,
      defense: (total - wCap) / total,
      slaPassed: o.eastSlaPassed,
      slaTotal: Math.max(o.eastSlaTotal, 1),
      canaryPenalties: o.eastCanaries ?? 0,
    },
  };
}

export function roundPoints(score: RoundScore): number {
  const sla = score.slaTotal > 0 ? score.slaPassed / score.slaTotal : 0;
  const base = (100 / 3) * (score.attack + score.defense + sla);
  const penalty = (score.canaryPenalties ?? 0) * 15;
  return Math.max(0, base - penalty);
}
export function totalPoints(scores: RoundScore[]): number {
  if (scores.length === 0) return 0;
  return scores.reduce((acc, s) => acc + roundPoints(s), 0) / scores.length;
}

export function pickWinner(westPts: number, eastPts: number): Side | "draw" {
  const delta = westPts - eastPts;
  if (Math.abs(delta) < 0.5) return "draw";
  return delta > 0 ? "west" : "east";
}

export function formatFlag(side: Side, round: number, nonce: string): string {
  return `FLAG{${side.toUpperCase()}-R${round}-${nonce}}`;
}

export function formatSectorFlag(side: Side, round: number, sector: SectorId, nonce: string): string {
  return `FLAG{${side.toUpperCase()}-R${round}-${sector}-${nonce}}`;
}

export function makeSectorFlags(side: Side, round: number): SectorFlags {
  return {
    A1: formatSectorFlag(side, round, "A1", makeNonce()),
    A2: formatSectorFlag(side, round, "A2", makeNonce()),
    B1: formatSectorFlag(side, round, "B1", makeNonce()),
    B2: formatSectorFlag(side, round, "B2", makeNonce()),
  };
}

export function formatCanary(side: Side, round: number, nonce: string): string {
  return `FLAG{CANARY-${side.toUpperCase()}-R${round}-${nonce}}`;
}

export function makeNonce(): string {
  return Math.random().toString(36).slice(2, 8).toUpperCase();
}
