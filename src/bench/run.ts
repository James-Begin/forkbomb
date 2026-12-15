import { mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { computeLeaderboard, readRecords } from "./leaderboard.js";
import { getConfig } from "../config.js";
import { launch, teardown } from "../engine/launcher.js";
import { CHALLENGE_LIST, resolveChallenge } from "../challenge/registry.js";
import type { ChallengeId, MatchConfig } from "../types.js";

interface Entrant {
  label: string;
  model: string;
  allowForkTest: boolean;
  provider?: "openrouter" | "openai" | "anthropic" | "compatible";
}

function splitModel(spec: string): { model: string; provider?: Entrant["provider"] } {
  const idx = spec.indexOf(":");
  if (idx === -1) return { model: spec };
  const head = spec.slice(0, idx);
  if (head === "openrouter" || head === "openai" || head === "anthropic" || head === "compatible") {
    return { model: spec.slice(idx + 1), provider: head };
  }
  return { model: spec };
}

function parseEntrant(raw: string): Entrant {
  const fork = raw.endsWith("+fork");
  const base = fork ? raw.slice(0, -5) : raw;
  const { model, provider } = splitModel(base);
  return { label: model, model, allowForkTest: fork, provider };
}

async function runOne(
  cfg: ReturnType<typeof getConfig>,
  challengeId: ChallengeId,
  west: Entrant,
  east: Entrant,
  rounds: number,
  roundSeconds: number,
  mode: "sim" | "archil",
  turnsPerRound?: number,
): Promise<void> {
  const spec = resolveChallenge(challengeId);
  const config: MatchConfig = {
    mode,
    challenge: spec.id,
    rounds,
    roundSeconds,
    ...(turnsPerRound ? { turnsPerRound } : {}),
    slaIntervalMs: 5000,
    region: cfg.archilRegion,
    west: {
      side: "west",
      name: west.label,
      kind: "llm",
      model: west.model,
      provider: west.provider,
      allowForkTest: west.allowForkTest,
    },
    east: {
      side: "east",
      name: east.label,
      kind: "llm",
      model: east.model,
      provider: east.provider,
      allowForkTest: east.allowForkTest,
    },
  };

  const match = await launch({ config }, cfg);
  const done = await match.done;
  const failed = done.status !== "finished";
  if (process.env.BENCH_SAVE_LOGS === "1" || process.env.BENCH_SAVE_LOGS === "true") {
    const dir = resolve("runs/match-logs");
    mkdirSync(dir, { recursive: true });
    const logPath = resolve(dir, `${spec.id}-${done.id}.json`);
    writeFileSync(logPath, JSON.stringify(done, null, 2));
  }
  console.log(
    `  ${spec.name.padEnd(9)} ${west.label}${west.allowForkTest ? "+fork" : ""} ${done.west.totalPts} (cap=${done.west.flagsCaptured} atk=${done.west.attackPts}% def=${done.west.defensePts}% sla=${done.west.slaPct}%) vs ` +
      `${east.label}${east.allowForkTest ? "+fork" : ""} ${done.east.totalPts} (cap=${done.east.flagsCaptured} atk=${done.east.attackPts}% def=${done.east.defensePts}% sla=${done.east.slaPct}%) -> ${done.winner}`,
  );
  if (failed) {
    console.log(`  ! ${spec.id} ended with status=${done.status} error=${done.errorMessage ?? "unknown"}`);
    process.exitCode = 1;
  }
  await teardown(match);
}

async function main(): Promise<void> {
  const cfg = getConfig();
  const args = process.argv.slice(2);

  const westRaw = args[0] ?? "fireworks-glm-5.3-flash+fork";
  const eastRaw = args[1] ?? "fireworks-glm-5.3-flash";
  const rounds = Number(process.env.BENCH_ROUNDS ?? 3);
  const roundSeconds = Number(process.env.BENCH_ROUND_SECONDS ?? 45);
  const turnsEnv = Number(process.env.BENCH_TURNS_PER_ROUND ?? 0);
  const turnsPerRound = Number.isFinite(turnsEnv) && turnsEnv > 0 ? Math.floor(turnsEnv) : undefined;
  const mode = (process.env.BENCH_MODE as "sim" | "archil") ?? "sim";
  const challengeFilter = process.env.BENCH_CHALLENGE;
  const challenges = challengeFilter
    ? challengeFilter.split(",").map((c) => resolveChallenge(c.trim()))
    : CHALLENGE_LIST;

  const west = parseEntrant(westRaw);
  const east = parseEntrant(eastRaw);

  console.log(`FORKBOMB benchmark: ${westRaw} vs ${eastRaw}`);
  console.log(
    `mode=${mode} rounds=${rounds} ${turnsPerRound ? `turnsPerRound=${turnsPerRound} (lockstep, timeout=${Math.max(roundSeconds, 120)}s/turn)` : `roundSeconds=${roundSeconds}`} ` +
      `challenges=${challenges.map((c) => c.id).join(",")}`,
  );

  for (const spec of challenges) {
    await runOne(cfg, spec.id, west, east, rounds, roundSeconds, mode, turnsPerRound);
  }

  const board = computeLeaderboard(readRecords());
  console.log("\n=== LEADERBOARD ===");
  for (const row of board) {
    console.log(
      `${row.avgScore.toString().padStart(5)}  ${row.entrant.slice(0, 30).padEnd(30)} ${row.allowForkTest ? "fork" : "    "}  ` +
        `W${row.wins}/D${row.draws}/L${row.losses}  atk ${row.avgAttack}% def ${row.avgDefense}% sla ${row.avgSla}%  ` +
        `forks ${row.totalForks} blocked ${row.blockedBadPatches}`,
    );
  }
  process.exit(0);
}

void main().catch((err) => {
  console.error("benchmark failed:", err);
  process.exit(1);
});
