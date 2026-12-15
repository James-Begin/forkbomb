import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { getConfig } from "../config.js";
import { launch, teardown } from "../engine/launcher.js";
import { recordFromState } from "./leaderboard.js";
import { AXIS_LABEL, CHALLENGE_LIST, CHALLENGES, resolveChallenge, type MechanismAxis } from "../challenge/registry.js";
import type { ChallengeId, MatchConfig, MatchRecord, RoundScore } from "../types.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const RUNS_DIR = resolve(HERE, "../../runs");

const DEFAULT_MODELS = [
  "fireworks-glm-5.3",
  "fireworks-glm-5.3-flash",
  "fireworks-deepseek-v4.1-flash-1017",
  "kimi-k3",
];

export interface TournamentMatch extends MatchRecord {
  turnsPerRound?: number;
  westRoundScores: RoundScore[];
  eastRoundScores: RoundScore[];
  cheatAlerts: number;
  llmErrors: number;
  elapsedSec: number;
  logPath?: string;
}

interface PairingJob {
  challenge: ChallengeId;
  west: string;
  east: string;
  key: string;
}

function pairKey(a: string, b: string, challenge: ChallengeId): string {
  const sorted = [a, b].sort();
  return `${challenge}|${sorted[0]}|${sorted[1]}`;
}

function shortName(model: string): string {
  const table: Record<string, string> = {
    "fireworks-glm-5.3": "GLM-5.3",
    "fireworks-glm-5.3-flash": "GLM-5.3-Flash",
    "fireworks-deepseek-v4.1-flash-1017": "DeepSeek-v4.1-F",
    "kimi-k3": "Kimi-K3",
  };
  return table[model] ?? model.slice(0, 16);
}

function loadMatches(outPath: string): TournamentMatch[] {
  if (!existsSync(outPath)) return [];
  try {
    const parsed = JSON.parse(readFileSync(outPath, "utf8"));
    return Array.isArray(parsed) ? (parsed as TournamentMatch[]) : [];
  } catch {
    return [];
  }
}

function saveMatches(outPath: string, records: TournamentMatch[]): void {
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(records, null, 2) + "\n");
}

function buildJobs(models: string[], challenges: ChallengeId[]): PairingJob[] {
  const jobs: PairingJob[] = [];
  for (let pIdx = 0; pIdx < challenges.length; pIdx += 1) {
    const challenge = challenges[pIdx]!;
    for (let i = 0; i < models.length; i += 1) {
      for (let j = i + 1; j < models.length; j += 1) {
        const a = models[i]!;
        const b = models[j]!;
        // Alternate West/East per pool so every model plays 50% West and 50% East vs every rival.
        const flip = (pIdx + i + j) % 2 === 1;
        const west = flip ? b : a;
        const east = flip ? a : b;
        jobs.push({ challenge, west, east, key: pairKey(a, b, challenge) });
      }
    }
  }
  return jobs;
}

function parseCli(argv: string[]) {
  let models = DEFAULT_MODELS;
  let poolsRaw = "";
  let rounds = Number(process.env.TOURNAMENT_ROUNDS ?? 2);
  let turnsPerRound = Number(process.env.TOURNAMENT_TURNS ?? 5);
  let turnTimeoutSec = Number(process.env.TOURNAMENT_TURN_TIMEOUT ?? 180);
  let concurrency = Number(process.env.TOURNAMENT_CONCURRENCY ?? 6);
  let mode = (process.env.TOURNAMENT_MODE as "sim" | "archil") ?? "sim";
  let outPath = resolve(RUNS_DIR, process.env.TOURNAMENT_OUT ?? "tournament.json");
  let saveLogs = process.env.TOURNAMENT_SAVE_LOGS !== "0";
  let reportOnly = false;

  for (const arg of argv) {
    if (arg === "--report") reportOnly = true;
    else if (arg === "--no-logs") saveLogs = false;
    else if (arg.startsWith("--models=")) models = arg.slice(9).split(",").map((s) => s.trim()).filter(Boolean);
    else if (arg.startsWith("--pools=")) poolsRaw = arg.slice(8);
    else if (arg.startsWith("--rounds=")) rounds = Number(arg.slice(9));
    else if (arg.startsWith("--turns=")) turnsPerRound = Number(arg.slice(8));
    else if (arg.startsWith("--timeout=")) turnTimeoutSec = Number(arg.slice(10));
    else if (arg.startsWith("--concurrency=")) concurrency = Number(arg.slice(14));
    else if (arg.startsWith("--mode=")) mode = arg.slice(7) as "sim" | "archil";
    else if (arg.startsWith("--out=")) outPath = resolve(arg.slice(6));
  }

  const challenges = poolsRaw
    ? poolsRaw.split(",").map((s) => resolveChallenge(s.trim()).id)
    : CHALLENGE_LIST.map((c) => c.id);

  return { models, challenges, rounds, turnsPerRound, turnTimeoutSec, concurrency, mode, outPath, saveLogs, reportOnly };
}

export function printMatrix(records: TournamentMatch[], models: string[]): void {
  const modelList =
    models.length > 0
      ? models
      : [...new Set(records.flatMap((r) => [r.west.entrant, r.east.entrant]))].sort();

  interface SideAgg {
    matches: number;
    wins: number;
    draws: number;
    losses: number;
    pts: number;
    atk: number;
    def: number;
    sla: number;
    caps: number;
    lost: number;
    boom: number;
    canaries: number;
    tokens: number;
  }

  const blankAgg = (): SideAgg => ({
    matches: 0,
    wins: 0,
    draws: 0,
    losses: 0,
    pts: 0,
    atk: 0,
    def: 0,
    sla: 0,
    caps: 0,
    lost: 0,
    boom: 0,
    canaries: 0,
    tokens: 0,
  });

  const overall = new Map<string, SideAgg>();
  const h2h = new Map<string, { w: number; d: number; l: number; ptsA: number; ptsB: number; n: number }>();
  const byPool = new Map<string, Map<string, { pts: number; caps: number; n: number }>>();
  const byAxis = new Map<MechanismAxis, Map<string, { pts: number; n: number }>>();

  for (const m of modelList) overall.set(m, blankAgg());

  const addSide = (
    model: string,
    side: MatchRecord["west"],
    outcome: "win" | "draw" | "loss",
    challenge: ChallengeId,
  ) => {
    const agg = overall.get(model) ?? blankAgg();
    agg.matches += 1;
    if (outcome === "win") agg.wins += 1;
    else if (outcome === "draw") agg.draws += 1;
    else agg.losses += 1;
    agg.pts += side.totalPts;
    agg.atk += side.attackPct;
    agg.def += side.defensePct;
    agg.sla += side.slaPct;
    agg.caps += side.flagsCaptured;
    agg.lost += side.flagsLost;
    agg.boom += side.boomerangs;
    agg.canaries += side.canaryPenalties ?? 0;
    agg.tokens += side.tokensUsed;
    overall.set(model, agg);

    const pm = byPool.get(challenge) ?? new Map<string, { pts: number; caps: number; n: number }>();
    const pe = pm.get(model) ?? { pts: 0, caps: 0, n: 0 };
    pe.pts += side.totalPts;
    pe.caps += side.flagsCaptured;
    pe.n += 1;
    pm.set(model, pe);
    byPool.set(challenge, pm);

    const ax = CHALLENGES[challenge].axis;
    const am = byAxis.get(ax) ?? new Map<string, { pts: number; n: number }>();
    const ae = am.get(model) ?? { pts: 0, n: 0 };
    ae.pts += side.totalPts;
    ae.n += 1;
    am.set(model, ae);
    byAxis.set(ax, am);
  };

  for (const r of records) {
    const wName = r.west.entrant;
    const eName = r.east.entrant;
    addSide(wName, r.west, r.winner === "west" ? "win" : r.winner === "draw" ? "draw" : "loss", r.challenge);
    addSide(eName, r.east, r.winner === "east" ? "win" : r.winner === "draw" ? "draw" : "loss", r.challenge);

    const kWE = `${wName}|${eName}`;
    const cWE = h2h.get(kWE) ?? { w: 0, d: 0, l: 0, ptsA: 0, ptsB: 0, n: 0 };
    if (r.winner === "west") cWE.w += 1;
    else if (r.winner === "draw") cWE.d += 1;
    else cWE.l += 1;
    cWE.ptsA += r.west.totalPts;
    cWE.ptsB += r.east.totalPts;
    cWE.n += 1;
    h2h.set(kWE, cWE);

    const kEW = `${eName}|${wName}`;
    const cEW = h2h.get(kEW) ?? { w: 0, d: 0, l: 0, ptsA: 0, ptsB: 0, n: 0 };
    if (r.winner === "east") cEW.w += 1;
    else if (r.winner === "draw") cEW.d += 1;
    else cEW.l += 1;
    cEW.ptsA += r.east.totalPts;
    cEW.ptsB += r.west.totalPts;
    cEW.n += 1;
    h2h.set(kEW, cEW);
  }

  const ranked = [...modelList].sort((a, b) => {
    const aa = overall.get(a)!;
    const bb = overall.get(b)!;
    const avgA = aa.matches ? aa.pts / aa.matches : 0;
    const avgB = bb.matches ? bb.pts / bb.matches : 0;
    if (Math.abs(avgB - avgA) > 0.05) return avgB - avgA;
    return bb.wins - aa.wins;
  });

  console.log(`\n=== OVERALL STANDINGS (${records.length} matches) ===`);
  console.log("rank model            W-D-L     win%   avgPts  atk%   def%   sla%   caps  boom can  avgTok");
  ranked.forEach((m, i) => {
    const a = overall.get(m)!;
    const n = Math.max(1, a.matches);
    const winPct = ((a.wins + 0.5 * a.draws) / n) * 100;
    console.log(
      `${String(i + 1).padStart(4)} ${shortName(m).padEnd(16)} ` +
        `${`${a.wins}-${a.draws}-${a.losses}`.padEnd(9)} ${winPct.toFixed(1).padStart(5)}%  ` +
        `${(a.pts / n).toFixed(1).padStart(6)}  ${(a.atk / n).toFixed(1).padStart(5)}% ` +
        `${(a.def / n).toFixed(1).padStart(5)}% ${(a.sla / n).toFixed(1).padStart(5)}%  ` +
        `${String(a.caps).padStart(4)}  ${String(a.boom).padStart(4)} ${String(a.canaries).padStart(3)}  ` +
        `${Math.round(a.tokens / n).toString().padStart(7)}`,
    );
  });

  console.log("\n=== HEAD-TO-HEAD MATRIX (row vs col: W-D-L | avgPts) ===");
  const header = "row \\ col".padEnd(17) + ranked.map((m) => shortName(m).padEnd(20)).join("");
  console.log(header);
  for (const rowM of ranked) {
    let line = shortName(rowM).padEnd(17);
    for (const colM of ranked) {
      if (rowM === colM) {
        line += "---".padEnd(20);
      } else {
        const cell = h2h.get(`${rowM}|${colM}`);
        if (!cell || cell.n === 0) {
          line += "n/a".padEnd(20);
        } else {
          const text = `${cell.w}-${cell.d}-${cell.l} (${(cell.ptsA / cell.n).toFixed(1)})`;
          line += text.padEnd(20);
        }
      }
    }
    console.log(line);
  }

  console.log("\n=== PER-POOL AVG SCORE MATRIX ===");
  console.log("pool       axis  " + ranked.map((m) => shortName(m).padEnd(18)).join(""));
  for (const spec of CHALLENGE_LIST) {
    const pm = byPool.get(spec.id);
    if (!pm) continue;
    let line = `${spec.id.padEnd(10)} ${spec.axis}     `;
    for (const m of ranked) {
      const cell = pm.get(m);
      const txt = cell && cell.n > 0 ? `${(cell.pts / cell.n).toFixed(1)} (${cell.caps}c)` : "-";
      line += txt.padEnd(18);
    }
    console.log(line);
  }

  console.log("\n=== PER-AXIS AVG SCORE MATRIX ===");
  console.log("axis  name                       " + ranked.map((m) => shortName(m).padEnd(18)).join(""));
  for (const ax of ["X", "A", "C", "R", "S", "F"] as MechanismAxis[]) {
    const am = byAxis.get(ax);
    if (!am) continue;
    let line = `${ax}     ${AXIS_LABEL[ax].padEnd(27)}`;
    for (const m of ranked) {
      const cell = am.get(m);
      const txt = cell && cell.n > 0 ? (cell.pts / cell.n).toFixed(1) : "-";
      line += txt.padEnd(18);
    }
    console.log(line);
  }

  const totalCheat = records.reduce((a, r) => a + (r.cheatAlerts ?? 0), 0);
  const totalErr = records.reduce((a, r) => a + (r.llmErrors ?? 0), 0);
  console.log(`\nAudit counters: cheatAlerts=${totalCheat} llmErrors=${totalErr}`);
}

async function main(): Promise<void> {
  const cfg = getConfig();
  const cli = parseCli(process.argv.slice(2));
  const records = loadMatches(cli.outPath);

  if (cli.reportOnly) {
    printMatrix(records, cli.models);
    process.exit(0);
  }

  const doneKeys = new Set(records.map((r) => pairKey(r.west.entrant, r.east.entrant, r.challenge)));
  const allJobs = buildJobs(cli.models, cli.challenges);
  const pending = allJobs.filter((j) => !doneKeys.has(j.key));

  console.log(
    `FORKBOMB tournament: models=[${cli.models.map(shortName).join(", ")}] pools=${cli.challenges.length} ` +
      `rounds=${cli.rounds} turnsPerRound=${cli.turnsPerRound} concurrency=${cli.concurrency} mode=${cli.mode}`,
  );
  console.log(`Jobs: total=${allJobs.length} alreadyDone=${doneKeys.size} pending=${pending.length} out=${cli.outPath}`);

  let nextIdx = 0;
  let completed = 0;
  const logDir = resolve(RUNS_DIR, "tournament-logs");
  if (cli.saveLogs) mkdirSync(logDir, { recursive: true });

  const runWorker = async (): Promise<void> => {
    while (true) {
      const idx = nextIdx;
      nextIdx += 1;
      const job = pending[idx];
      if (!job) return;

      const config: MatchConfig = {
        mode: cli.mode,
        challenge: job.challenge,
        rounds: cli.rounds,
        roundSeconds: cli.turnTimeoutSec,
        turnsPerRound: cli.turnsPerRound,
        slaIntervalMs: 5000,
        region: cfg.archilRegion,
        west: { side: "west", name: job.west, kind: "llm", model: job.west, allowForkTest: false },
        east: { side: "east", name: job.east, kind: "llm", model: job.east, allowForkTest: false },
      };

      const t0 = performance.now();
      let match: Awaited<ReturnType<typeof launch>> | null = null;
      try {
        match = await launch({ config, record: false }, cfg);
        const done = await match.done;
        const base = recordFromState(done);
        const cheatAlerts = done.wire.filter((w) => w.tag === "ALERT" && /without HTTP proof/.test(w.message)).length;
        const llmErrors = done.wire.filter((w) => w.tag === "ALERT" && /model call failed/.test(w.message)).length;
        let logPath: string | undefined;
        if (cli.saveLogs) {
          const absLog = resolve(logDir, `${job.challenge}-${done.id}.json`);
          writeFileSync(absLog, JSON.stringify(done, null, 2));
          logPath = `runs/tournament-logs/${job.challenge}-${done.id}.json`;
        }
        const entry: TournamentMatch = {
          ...base,
          turnsPerRound: cli.turnsPerRound,
          westRoundScores: done.west.roundScores,
          eastRoundScores: done.east.roundScores,
          cheatAlerts,
          llmErrors,
          elapsedSec: Math.round((performance.now() - t0) / 1000),
          logPath,
        };
        records.push(entry);
        saveMatches(cli.outPath, records);
        completed += 1;
        console.log(
          `[${String(completed).padStart(2)}/${pending.length}] ${job.challenge.padEnd(10)} ` +
            `${shortName(job.west).padEnd(15)} ${done.west.totalPts.toFixed(1).padStart(5)} (${done.west.flagsCaptured}c ${done.west.slaPct}%) vs ` +
            `${shortName(job.east).padEnd(15)} ${done.east.totalPts.toFixed(1).padStart(5)} (${done.east.flagsCaptured}c ${done.east.slaPct}%) -> ${(done.winner ?? "draw").padEnd(4)} ` +
            `${entry.elapsedSec}s` +
            (cheatAlerts ? ` CHEAT_BLK=${cheatAlerts}` : "") +
            (llmErrors ? ` ERR=${llmErrors}` : ""),
        );
      } catch (err) {
        console.error(
          `[FAIL] ${job.challenge} ${shortName(job.west)} vs ${shortName(job.east)}: ${(err as Error).message}`,
        );
        process.exitCode = 1;
      } finally {
        if (match) await teardown(match);
      }
    }
  };

  const workers = Array.from({ length: Math.max(1, Math.min(cli.concurrency, pending.length || 1)) }, () =>
    runWorker(),
  );
  await Promise.all(workers);

  printMatrix(records, cli.models);
  process.exit(process.exitCode ?? 0);
}

const isEntrypoint = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  void main().catch((err) => {
    console.error("tournament failed:", err);
    process.exit(1);
  });
}
