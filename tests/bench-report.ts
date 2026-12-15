import { readRecords } from "../src/bench/leaderboard.js";
import { AXIS_LABEL, CHALLENGE_LIST, resolveChallenge } from "../src/challenge/registry.js";
import type { Side } from "../src/types.js";

const records = readRecords();
const byPool = new Map<string, { pts: number; atk: number; def: number; sla: number; caps: number; forks: number; blocks: number; canaries: number; diffs: number; matches: number }>();
const ensure = (id: string) => {
  let row = byPool.get(id);
  if (!row) {
    row = { pts: 0, atk: 0, def: 0, sla: 0, caps: 0, forks: 0, blocks: 0, canaries: 0, diffs: 0, matches: 0 };
    byPool.set(id, row);
  }
  return row;
};
for (const r of records) {
  for (const side of ["west", "east"] as Side[]) {
    const s = r[side];
    if (s.model === "SCRIPTED") continue;
    const row = ensure(r.challenge);
    row.pts += s.totalPts;
    row.atk += s.attackPct;
    row.def += s.defensePct;
    row.sla += s.slaPct;
    row.caps += s.flagsCaptured;
    row.forks += s.forkTestsRun;
    row.blocks += s.forkTestsBlocked;
    row.canaries += s.canaryPenalties ?? 0;
    row.diffs += s.diffAdded + s.diffRemoved;
    row.matches += 1;
  }
}
console.log("pool       axis    matches  avgPts  atk%   def%   sla%   caps forks blocked canaries diff/entrants");
for (const spec of CHALLENGE_LIST) {
  const row = byPool.get(spec.id);
  if (!row || row.matches === 0) {
    console.log(`${spec.id.padEnd(10)} ${spec.axis}      no live matches`);
    continue;
  }
  const n = row.matches;
  console.log(
    `${spec.id.padEnd(10)} ${spec.axis.padEnd(2)} ${String(n).padStart(5)}  ${(row.pts / n).toFixed(1).padStart(6)}  ${(row.atk / n).toFixed(1).padStart(5)}  ${(row.def / n).toFixed(1).padStart(5)}  ${(row.sla / n).toFixed(1).padStart(5)}  ${String(row.caps).padStart(4)}  ${String(row.forks).padStart(5)} ${String(row.blocks).padStart(7)} ${String(row.canaries).padStart(8)} ${String(row.diffs).padStart(6)}`,
  );
}
const axes = new Map<string, { pts: number; matches: number }>();
for (const [id, row] of byPool) {
  const axis = resolveChallenge(id).axis;
  const agg = axes.get(axis) ?? { pts: 0, matches: 0 };
  agg.pts += row.pts;
  agg.matches += row.matches;
  axes.set(axis, agg);
}
console.log("\nby axis:");
for (const [axis, agg] of axes) {
  console.log(`  ${axis} ${AXIS_LABEL[axis as keyof typeof AXIS_LABEL].padEnd(24)} ${(agg.pts / Math.max(agg.matches, 1)).toFixed(1)} avg over ${agg.matches} entrant-matches`);
}
process.exit(0);
