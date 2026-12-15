import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { ChallengeId, LeaderboardRow, MatchRecord, MatchState, Side } from "../types.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const DATA_DIR = resolve(HERE, "../../runs");
const RECORDS_PATH = process.env.FORKBOMB_MATCHES_FILE
  ? resolve(process.env.FORKBOMB_MATCHES_FILE)
  : resolve(DATA_DIR, "matches.json");

function ensureDir(): void {
  mkdirSync(dirname(RECORDS_PATH), { recursive: true });
}

export function readRecords(): MatchRecord[] {
  if (!existsSync(RECORDS_PATH)) return [];
  try {
    const parsed = JSON.parse(readFileSync(RECORDS_PATH, "utf8"));
    return Array.isArray(parsed) ? (parsed as MatchRecord[]) : [];
  } catch {
    return [];
  }
}

export function appendRecord(record: MatchRecord): void {
  ensureDir();
  const records = readRecords();
  records.push(record);
  writeFileSync(RECORDS_PATH, JSON.stringify(records, null, 2));
}

function pct(parts: number[], total: number): number {
  if (total <= 0) return 0;
  return Math.round((parts.reduce((a, b) => a + b, 0) / total) * 1000) / 10;
}

function entrantName(name: string, model: string, kind: "llm" | "scripted"): string {
  if (kind === "scripted" || model.toUpperCase() === "SCRIPTED") return "SCRIPTED";
  const clean = name.trim();
  if (!clean || clean === "WEST" || clean === "EAST") {
    const idx = model.indexOf(":");
    return idx >= 0 ? model.slice(idx + 1) : model;
  }
  return clean;
}

export function recordFromState(state: MatchState): MatchRecord {
  const entrant = (side: Side) => {
    const f = state[side];
    const rounds = f.roundScores.length || 1;
    return {
      entrant: entrantName(f.name, f.model, f.kind),
      model: f.model,
      allowForkTest: f.allowForkTest,
      totalPts: f.totalPts,
      attackPct: pct(
        f.roundScores.map((s) => s.attack),
        rounds,
      ),
      defensePct: pct(
        f.roundScores.map((s) => s.defense),
        rounds,
      ),
      slaPct: f.slaPct,
      flagsCaptured: f.flagsCaptured,
      flagsLost: f.flagsLost,
      forkTestsRun: f.forkTestsRun,
      canaryPenalties: f.canaryPenalties,
      forkTestsBlocked: f.forkTestsBlockedBadPatch,
      boomerangs: f.boomerangs,
      tokensUsed: f.tokensUsed,
      diffAdded: f.diffStats.added,
      diffRemoved: f.diffStats.removed,
    };
  };

  return {
    matchId: state.id,
    timestamp: state.finishedAt ?? Date.now(),
    mode: state.mode,
    challenge: state.challenge,
    rounds: state.totalRounds,
    roundSeconds: state.roundSeconds,
    winner: state.winner ?? "draw",
    west: entrant("west"),
    east: entrant("east"),
  };
}

export function computeLeaderboard(records: MatchRecord[]): LeaderboardRow[] {
  const rows = new Map<string, LeaderboardRow>();

  const touch = (name: string, model: string, allowForkTest: boolean): LeaderboardRow => {
    const key = `${name}|${model}|${allowForkTest ? "fork" : "nofork"}`;
    let row = rows.get(key);
    if (!row) {
      row = {
        entrant: name,
        model,
        allowForkTest,
        matches: 0,
        wins: 0,
        draws: 0,
        losses: 0,
        avgScore: 0,
        avgAttack: 0,
        avgDefense: 0,
        avgSla: 0,
        totalForks: 0,
        blockedBadPatches: 0,
        avgTokens: 0,
        canaryPenalties: 0,
        byChallenge: {},
      };
      rows.set(key, row);
    }
    return row;
  };

  const accumulate = (record: MatchRecord, side: Side) => {
    const self = record[side];
    const other = record[side === "west" ? "east" : "west"];
    const row = touch(self.entrant, self.model, self.allowForkTest);
    row.matches += 1;
    if (record.winner === side) row.wins += 1;
    else if (record.winner === "draw") row.draws += 1;
    else row.losses += 1;

    row.avgScore += self.totalPts;
    row.avgAttack += self.attackPct;
    row.avgDefense += self.defensePct;
    row.avgSla += self.slaPct;
    row.totalForks += self.forkTestsRun;
    row.blockedBadPatches += self.forkTestsBlocked;
    row.avgTokens += self.tokensUsed;
    row.canaryPenalties += self.canaryPenalties ?? 0;

    const bucket = row.byChallenge[record.challenge] ?? { matches: 0, avgScore: 0 };
    bucket.matches += 1;
    bucket.avgScore += self.totalPts;
    row.byChallenge[record.challenge] = bucket;

    void other;
  };

  for (const record of records) {
    accumulate(record, "west");
    accumulate(record, "east");
  }

  const out = [...rows.values()];
  for (const row of out) {
    const n = Math.max(row.matches, 1);
    row.avgScore = Math.round((row.avgScore / n) * 10) / 10;
    row.avgAttack = Math.round((row.avgAttack / n) * 10) / 10;
    row.avgDefense = Math.round((row.avgDefense / n) * 10) / 10;
    row.avgSla = Math.round((row.avgSla / n) * 10) / 10;
    row.avgTokens = Math.round(row.avgTokens / n);
    for (const [challenge, bucket] of Object.entries(row.byChallenge)) {
      if (!bucket) continue;
      row.byChallenge[challenge as ChallengeId] = {
        matches: bucket.matches,
        avgScore: Math.round((bucket.avgScore / Math.max(bucket.matches, 1)) * 10) / 10,
      };
    }
  }

  out.sort((a, b) => b.avgScore - a.avgScore || b.wins - a.wins || a.entrant.localeCompare(b.entrant));
  return out;
}
