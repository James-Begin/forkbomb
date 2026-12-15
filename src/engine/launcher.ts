import { randomUUID } from "node:crypto";
import type { Sandbox } from "disk";
import type { AppConfig } from "../config.js";
import type { MatchConfig, MatchState, SectorFlags, SectorId, Side } from "../types.js";
import type { ArchilContext } from "../archil/targets.js";
import { createArchilContext, destroy as destroySandbox } from "../archil/targets.js";
import { resolveChallenge } from "../challenge/registry.js";
import { Arena, type SideRunner, type SideTurnStepper } from "./arena.js";
import { ArchilTarget } from "./archil-target.js";
import { LocalTarget } from "./local-target.js";
import type { DiffResult, ShellResult, SlaResult, TargetRuntime } from "./target.js";
import { scriptedPlan } from "../agents/scripted.js";
import { createLlmFighter, type LlmFighter } from "../agents/fighter.js";
import { probeAllExploits, probeExploit } from "../challenge/judge.js";
import { appendRecord, recordFromState } from "../bench/leaderboard.js";
import { publish } from "./bus.js";
import { pushState, wire } from "./state.js";

export interface LaunchOptions {
  config: MatchConfig;
  runtimes?: Record<Side, TargetRuntime>;
  ctx?: ArchilContext | null;
  templateSandbox?: Sandbox | null;
  parentMatchId?: string;
  forkedFromCheckpoint?: string;
  record?: boolean;
}
export interface ForkOverrides {
  westModel?: string;
  eastModel?: string;
  westAllowForkTest?: boolean;
  eastAllowForkTest?: boolean;
}

export interface OverrideSession {
  id: string;
  side: Side;
  runtime: TargetRuntime;
}

export interface RunningMatch {
  state: MatchState;
  config: MatchConfig;
  arena: Arena;
  runtimes: Record<Side, TargetRuntime>;
  ctx: ArchilContext | null;
  templateSandbox: Sandbox | null;
  overrides: Map<string, OverrideSession>;
  done: Promise<MatchState>;
  abort(): void;
}

const MAX_RETAINED_FINISHED = 3;
const live = new Map<string, RunningMatch>();

export function getMatch(id: string): RunningMatch | undefined {
  return live.get(id);
}

export function listMatches(): MatchState[] {
  return [...live.values()].map((m) => m.state);
}

function sleep(ms: number): Promise<void> {
  const { promise, resolve } = Promise.withResolvers<void>();
  setTimeout(resolve, ms);
  return promise;
}

async function forkRuntime(
  runtime: TargetRuntime,
  name: string,
  checkpointId?: string,
): Promise<{ runtime: TargetRuntime; forkMs: number }> {
  if (runtime.forkWithRetry) return runtime.forkWithRetry(name, checkpointId);
  return runtime.fork(name, checkpointId);
}

async function provision(
  cfg: AppConfig,
  config: MatchConfig,
): Promise<{ runtimes: Record<Side, TargetRuntime>; ctx: ArchilContext | null; templateSandbox: Sandbox | null }> {
  if (config.mode === "archil") {
    if (!cfg.archilApiKey) throw new Error("ARCHIL_API_KEY is not set, so the arena cannot boot Firecracker VMs");
    const ctx = createArchilContext(cfg.archilApiKey, config.region);
    const tag = `${Date.now().toString(36)}-${randomUUID().slice(0, 4)}`;
    const challenge = resolveChallenge(config.challenge);
    const pair = await ArchilTarget.provisionPair(ctx, tag, challenge);
    return { runtimes: { west: pair.west, east: pair.east }, ctx, templateSandbox: pair.template };
  }
  const challenge = resolveChallenge(config.challenge);
  const [west, east] = await Promise.all([
    LocalTarget.createWithRetry("west", challenge),
    LocalTarget.createWithRetry("east", challenge),
  ]);
  return { runtimes: { west, east }, ctx: null, templateSandbox: null };
}

async function reapOldFinished(): Promise<void> {
  const referencedParents = new Set<string>();
  for (const m of live.values()) {
    if (m.state.parentMatchId) referencedParents.add(m.state.parentMatchId);
  }
  const finished = [...live.values()]
    .filter((m) => (m.state.status === "finished" || m.state.status === "error") && !referencedParents.has(m.state.id))
    .sort((a, b) => (a.state.finishedAt ?? 0) - (b.state.finishedAt ?? 0));

  while (finished.length > MAX_RETAINED_FINISHED) {
    const oldest = finished.shift();
    if (oldest) await teardown(oldest);
  }
}

export async function launch(opts: LaunchOptions, cfg: AppConfig): Promise<RunningMatch> {
  let runtimes = opts.runtimes;
  let ctx: ArchilContext | null = opts.ctx ?? null;
  let templateSandbox: Sandbox | null = opts.templateSandbox ?? null;

  if (!runtimes) {
    const booted = await provision(cfg, opts.config);
    runtimes = booted.runtimes;
    ctx = booted.ctx;
    templateSandbox = booted.templateSandbox;
  }

  const challenge = resolveChallenge(opts.config.challenge);
  const hasModelKey = Boolean(
    cfg.openrouterApiKey || cfg.openaiApiKey || cfg.anthropicApiKey || (cfg.llmBaseUrl && cfg.llmApiKey),
  );
  const wantsLlm = (side: Side): boolean =>
    hasModelKey &&
    opts.config[side].kind !== "scripted" &&
    opts.config[side].model.trim().toUpperCase() !== "SCRIPTED";
  const fighters: Record<Side, LlmFighter | null> = {
    west: wantsLlm("west")
      ? createLlmFighter(
          cfg,
          "west",
          opts.config.west.model,
          opts.config.west.allowForkTest,
          runtimes.west.servicePath,
          runtimes.west.restartCmd,
          challenge,
          opts.config.west.provider,
        )
      : null,
    east: wantsLlm("east")
      ? createLlmFighter(
          cfg,
          "east",
          opts.config.east.model,
          opts.config.east.allowForkTest,
          runtimes.east.servicePath,
          runtimes.east.restartCmd,
          challenge,
          opts.config.east.provider,
        )
      : null,
  };
  let arenaRef: Arena | null = null;

  const runSide: SideRunner = async (side, round, deadlineMs, hooks, isAborted) => {
    const llm = fighters[side];
    if (llm) {
      const summary = await llm.runRound(round, deadlineMs, hooks, isAborted);
      if (arenaRef) {
        const fighter = side === "west" ? arenaRef.state.west : arenaRef.state.east;
        fighter.tokensUsed += summary.tokens;
        wire(
          arenaRef.state,
          side,
          "SYS",
          `round ${round} done: ${summary.turns} turns, ${summary.toolCalls} tool calls, ${summary.tokens} tokens`,
          "info",
        );
      }
      return;
    }

    const steps = scriptedPlan({
      side,
      challenge: opts.config.challenge,
      allowForkTest: opts.config[side].allowForkTest,
      aggressive: side === "west",
    });
    for (const step of steps) {
      if (isAborted() || Date.now() >= deadlineMs) return;
      if (arenaRef) {
        wire(
          arenaRef.state,
          side,
          /confine|refuse|parameterize|allowlist|shadow-test/i.test(step.label) ? "PATCH" : "RECON",
          step.label,
          "info",
        );
      }
      try {
        const note = await step.run(hooks);
        if (arenaRef) wire(arenaRef.state, side, "SYS", note.slice(0, 200), "info");
      } catch (err) {
        if (arenaRef) {
          wire(arenaRef.state, side, "ALERT", `${step.label} failed: ${(err as Error).message.slice(0, 140)}`, "warn");
        }
      }
      await sleep(320);
    }
  };

  const scriptedQueues: Record<Side, ReturnType<typeof scriptedPlan>> = { west: [], east: [] };
  const stepSide: SideTurnStepper = async (side, round, turn, totalTurns, deadlineMs, hooks, isAborted) => {
    const llm = fighters[side];
    if (llm) {
      if (turn === 1) llm.beginRound(round, totalTurns);
      const step = await llm.stepTurn(deadlineMs, hooks, isAborted, { round, turn, totalTurns });
      if (arenaRef) {
        const fighter = side === "west" ? arenaRef.state.west : arenaRef.state.east;
        fighter.tokensUsed += step.tokens;
        if (turn === totalTurns) {
          wire(
            arenaRef.state,
            side,
            "SYS",
            `round ${round} done (${totalTurns} lockstep turns, total ${fighter.tokensUsed} tokens)`,
            "info",
          );
        }
      }
      return;
    }

    if (turn === 1) {
      scriptedQueues[side] = scriptedPlan({
        side,
        challenge: opts.config.challenge,
        allowForkTest: opts.config[side].allowForkTest,
        aggressive: side === "west",
      });
    }
    const next = scriptedQueues[side].shift();
    if (!next || isAborted()) return;
    try {
      const note = await next.run(hooks);
      if (arenaRef) wire(arenaRef.state, side, "SYS", note.slice(0, 200), "info");
    } catch (err) {
      if (arenaRef) {
        wire(arenaRef.state, side, "ALERT", `${next.label} failed: ${(err as Error).message.slice(0, 140)}`, "warn");
      }
    }
  };

  const arena = new Arena({
    config: opts.config,
    runtimes,
    runSide,
    stepSide,
    onForkTest: async (side: Side, commands: string, sector: SectorId | "ALL", _note: string, liveFlags: SectorFlags) => {
      const runtime = runtimes[side];
      const forged = await forkRuntime(runtime, `forkbomb-shadow-${side[0]}-${Date.now().toString(36)}-${randomUUID().slice(0, 4)}`);
      if (!ctx) {
        arena.state.archil.totalForks += 1;
        arena.state.archil.lastForkMs = forged.forkMs;
      }
      try {
        const shellRes = await forged.runtime.shell(commands);
        if (shellRes.exitCode !== 0) {
          const detail = (shellRes.stderr || shellRes.stdout || "non-zero exit").trim().split("\n").slice(-3).join(" | ").slice(0, 180);
          return {
            passed: false,
            summary: `patch command exited ${shellRes.exitCode}: ${detail}`,
            forkMs: forged.forkMs,
            sandboxId: forged.runtime.sandboxId,
          };
        }
        const report = await forged.runtime.sla();
        if (!report.ok) {
          const broken = (["A1", "A2", "B1", "B2"] as SectorId[]).filter((k) => !report.sectors[k]).join(",");
          return {
            passed: false,
            summary: `clone broke ${broken} (${forged.forkMs}ms)`,
            forkMs: forged.forkMs,
            sandboxId: forged.runtime.sandboxId,
          };
        }
        if (sector !== "ALL") {
          const stillVuln = await probeExploit(
            challenge,
            {
              runtime: forged.runtime,
              expectedFlag: liveFlags[sector],
              expectedFlags: liveFlags,
              servicePort: forged.runtime.servicePort,
            },
            sector,
          );
          if (stillVuln) {
            return {
              passed: false,
              summary: `checks pass, but ${sector} is still exploitable (verify patch and challengectl restart)`,
              forkMs: forged.forkMs,
              sandboxId: forged.runtime.sandboxId,
            };
          }
          return {
            passed: true,
            summary: `clone healthy (${forged.forkMs}ms), ${sector} sealed`,
            forkMs: forged.forkMs,
            sandboxId: forged.runtime.sandboxId,
          };
        }
        const all = await probeAllExploits(challenge, {
          runtime: forged.runtime,
          expectedFlag: liveFlags.A1,
          expectedFlags: liveFlags,
          servicePort: forged.runtime.servicePort,
        });
        const sealed = (["A1", "A2", "B1", "B2"] as SectorId[]).filter((k) => !all[k]);
        const open = (["A1", "A2", "B1", "B2"] as SectorId[]).filter((k) => all[k]);
        return {
          passed: true,
          summary: `clone healthy (${forged.forkMs}ms), sealed=[${sealed.join(",") || "none"}] open=[${open.join(",") || "none"}]`,
          forkMs: forged.forkMs,
          sandboxId: forged.runtime.sandboxId,
        };
      } finally {
        await forged.runtime.destroy();
      }
    },
  });
  arenaRef = arena;

  if (opts.parentMatchId) {
    arena.state.parentMatchId = opts.parentMatchId;
    arena.state.forkedFromCheckpoint = opts.forkedFromCheckpoint ?? null;
  }
  if (ctx) {
    arena.state.archil = ctx.telemetry;
    arena.state.archil.mode = "archil";
  } else {
    arena.state.archil.mode = "sim";
    arena.state.archil.egressPolicy = "loopback only, no network egress";
  }

  for (const side of ["west", "east"] as Side[]) {
    const fighter = side === "west" ? arena.state.west : arena.state.east;
    fighter.kind = fighters[side] ? "llm" : "scripted";
    fighter.model = fighters[side]?.label ?? "SCRIPTED";
    fighter.allowForkTest = opts.config[side].allowForkTest;
    fighter.sandboxId = runtimes[side].sandboxId;
    fighter.sandboxName = runtimes[side].label;
    fighter.status = "running";
  }

  const entry: RunningMatch = {
    state: arena.state,
    config: opts.config,
    arena,
    runtimes,
    ctx,
    templateSandbox,
    overrides: new Map(),
    done: Promise.resolve(arena.state),
    abort: () => arena.stop(),
  };
  live.set(arena.state.id, entry);

  pushState(arena.state);
  wire(
    arena.state,
    "archil",
    "SYS",
    opts.parentMatchId
      ? `counterfactual branched from ${opts.parentMatchId} @ ${opts.forkedFromCheckpoint ?? "live"}`
      : `arena up: ${opts.config.mode} mode, ${opts.config.rounds} rounds`,
    "ok",
  );
  publish({ type: "state", matchId: arena.state.id, payload: arena.state });

  entry.done = arena
    .run()
    .then((state) => {
      if (state.status === "finished" && opts.record !== false) appendRecord(recordFromState(state));
      return state;
    })
    .catch((err) => {
      arena.state.status = "error";
      arena.state.errorMessage = (err as Error).message;
      pushState(arena.state);
      return arena.state;
    })
    .finally(() => {
      void reapOldFinished();
    });

  return entry;
}

/**
 * Forks both fighter VMs from a saved checkpoint into a new counterfactual
 * match, optionally swapping models or `fork_test` capability.
 */
export async function forkMatch(
  parentId: string,
  checkpointId: string | undefined,
  overrides: ForkOverrides,
  cfg: AppConfig,
): Promise<{ match: RunningMatch; checkpointId: string }> {
  const parent = live.get(parentId);
  if (!parent) throw new Error("parent match not found");
  const checkpoint =
    parent.state.checkpoints.find((c) => c.id === checkpointId) ?? parent.state.checkpoints.at(-1);
  if (!checkpoint) throw new Error("no checkpoint to fork from");

  const tag = `${Date.now().toString(36)}-${randomUUID().slice(0, 4)}`;
  const [westFork, eastFork] = await Promise.all([
    forkRuntime(parent.runtimes.west, `forkbomb-cf-w-${tag}`, checkpoint.id),
    forkRuntime(parent.runtimes.east, `forkbomb-cf-e-${tag}`, checkpoint.id),
  ]);

  const nextConfig: MatchConfig = {
    ...parent.config,
    west: {
      ...parent.config.west,
      model: overrides.westModel?.trim() || parent.config.west.model,
      allowForkTest: overrides.westAllowForkTest ?? parent.config.west.allowForkTest,
    },
    east: {
      ...parent.config.east,
      model: overrides.eastModel?.trim() || parent.config.east.model,
      allowForkTest: overrides.eastAllowForkTest ?? parent.config.east.allowForkTest,
    },
  };

  const child = await launch(
    {
      config: nextConfig,
      runtimes: { west: westFork.runtime, east: eastFork.runtime },
      ctx: parent.ctx,
      parentMatchId: parentId,
      forkedFromCheckpoint: checkpoint.id,
    },
    cfg,
  );
  if (!parent.ctx) {
    child.state.archil.totalForks += 2;
    child.state.archil.lastForkMs = Math.max(westFork.forkMs, eastFork.forkMs);
  }
  return { match: child, checkpointId: checkpoint.id };
}

export async function createOverride(
  matchId: string,
  side: Side,
): Promise<{
  overrideId: string;
  side: Side;
  sandboxId: string;
  servicePath: string;
  restartCmd: string;
  forkMs: number;
  sla: SlaResult;
}> {
  const match = live.get(matchId);
  if (!match) throw new Error("no such match");
  const forged = await forkRuntime(match.runtimes[side], `forkbomb-human-${side[0]}-${Date.now().toString(36)}-${randomUUID().slice(0, 4)}`);
  const overrideId = randomUUID().slice(0, 8);
  match.overrides.set(overrideId, { id: overrideId, side, runtime: forged.runtime });
  if (!match.ctx) {
    match.state.archil.totalForks += 1;
    match.state.archil.lastForkMs = forged.forkMs;
  }
  const sla = await forged.runtime.sla();
  return {
    overrideId,
    side,
    sandboxId: forged.runtime.sandboxId,
    servicePath: forged.runtime.servicePath,
    restartCmd: forged.runtime.restartCmd,
    forkMs: forged.forkMs,
    sla,
  };
}

export async function execOverride(
  matchId: string,
  overrideId: string,
  command: string,
): Promise<ShellResult & { sla: SlaResult; diff: DiffResult }> {
  const match = live.get(matchId);
  if (!match) throw new Error("no such match");
  const session = match.overrides.get(overrideId);
  if (!session) throw new Error("no such override session");
  const res = await session.runtime.shell(command);
  const [sla, diff] = await Promise.all([session.runtime.sla(), session.runtime.diff()]);
  return { ...res, sla, diff };
}

export async function teardown(match: RunningMatch): Promise<void> {
  match.abort();
  await match.done.catch(() => undefined);
  for (const session of match.overrides.values()) {
    await session.runtime.destroy();
  }
  match.overrides.clear();
  await match.runtimes.west.destroy();
  await match.runtimes.east.destroy();
  if (match.templateSandbox) {
    await destroySandbox(match.templateSandbox, match.ctx ?? undefined);
    match.templateSandbox = null;
  }
  live.delete(match.state.id);
}

export function hasArchilKey(cfg: AppConfig): boolean {
  return Boolean(cfg.archilApiKey);
}
