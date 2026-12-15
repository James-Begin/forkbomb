import type { MatchConfig, MatchState, SectorFlags, SectorId, Side } from "../types.js";
import type { TargetRuntime } from "./target.js";
import { publish } from "./bus.js";
import { formatCanary, makeNonce, makeSectorFlags, pickWinner, scoreRound, totalPoints } from "./scoring.js";
import { newMatchState, pushState, wire } from "./state.js";
import { verdictLine } from "./flavor.js";
import { probeAllExploits } from "../challenge/judge.js";
import { resolveChallenge } from "../challenge/registry.js";
import type { FighterHooks } from "../agents/fighter.js";

const SECTOR_KEYS: SectorId[] = ["A1", "A2", "B1", "B2"];

export type SideRunner = (
  side: Side,
  round: number,
  deadlineMs: number,
  hooks: FighterHooks,
  isAborted: () => boolean,
) => Promise<void>;

export type SideTurnStepper = (
  side: Side,
  round: number,
  turn: number,
  totalTurns: number,
  deadlineMs: number,
  hooks: FighterHooks,
  isAborted: () => boolean,
) => Promise<void>;

export interface ArenaDeps {
  config: MatchConfig;
  runtimes: Record<Side, TargetRuntime>;
  runSide: SideRunner;
  stepSide?: SideTurnStepper;
  onForkTest?(
    side: Side,
    commands: string,
    sector: SectorId | "ALL",
    note: string,
    liveFlags: SectorFlags,
  ): Promise<{ passed: boolean; summary: string; forkMs: number; sandboxId: string }>;
}

function emptySectorFlags(): SectorFlags {
  return { A1: "", A2: "", B1: "", B2: "" };
}

function matchSectorFlag(flags: SectorFlags, candidate: string): SectorId | null {
  for (const key of SECTOR_KEYS) {
    if (flags[key] && flags[key] === candidate) return key;
  }
  return null;
}

export class Arena {
  readonly state: MatchState;
  private readonly deps: ArenaDeps;
  private flags: Record<Side, SectorFlags> = { west: emptySectorFlags(), east: emptySectorFlags() };
  private canaries: Record<Side, string> = { west: "", east: "" };
  private capturedSectors: Record<Side, Set<SectorId>> = { west: new Set(), east: new Set() };
  private httpProvenSectors: Record<Side, Set<SectorId>> = { west: new Set(), east: new Set() };
  private cipherPadEncryptSeen: Record<Side, boolean> = { west: false, east: false };
  private cipherPadSecretSeen: Record<Side, boolean> = { west: false, east: false };
  private canaryTrips: Record<Side, number> = { west: 0, east: 0 };
  private breachedSectors: Record<Side, Set<SectorId>> = { west: new Set(), east: new Set() };
  private slaPass: Record<Side, number> = { west: 0, east: 0 };
  private slaProbes: Record<Side, number> = { west: 0, east: 0 };
  private aborted = false;
  private roundStartedAt = 0;
  private payloadLedger = new Map<string, Side>();
  private boomerangSeen = new Set<string>();

  constructor(deps: ArenaDeps) {
    this.deps = deps;
    this.state = newMatchState(deps.config);
    this.state.west.sandboxId = deps.runtimes.west.sandboxId;
    this.state.east.sandboxId = deps.runtimes.east.sandboxId;
    this.state.west.sandboxName = deps.runtimes.west.label;
    this.state.east.sandboxName = deps.runtimes.east.label;
    this.state.archil.liveSandboxes = deps.config.mode === "archil" ? 2 : 0;
  }

  private fighter(side: Side) {
    return side === "west" ? this.state.west : this.state.east;
  }

  private rival(side: Side): Side {
    return side === "west" ? "east" : "west";
  }

  stop(): void {
    this.aborted = true;
  }

  async run(): Promise<MatchState> {
    this.state.status = "running";
    this.state.startedAt = Date.now();
    this.state.defcon = 3;
    pushState(this.state);

    const startedAt = Date.now();
    const clock = setInterval(() => {
      const elapsed = Math.floor((Date.now() - startedAt) / 1000);
      this.state.elapsedSec = elapsed;
      const intoRound = elapsed - this.roundStartedAt;
      this.state.roundRemainingSec = Math.max(0, this.state.roundSeconds - intoRound);
      publish({ type: "state", matchId: this.state.id, payload: this.state });
    }, 1000);

    try {
      await this.plantAll();
      wire(
        this.state,
        "judge",
        "SYS",
        `match ${this.state.id} live, ${this.state.totalRounds} rounds of ${this.state.roundSeconds}s`,
        "info",
      );

      for (let round = 1; round <= this.state.totalRounds; round += 1) {
        if (this.aborted) break;
        this.roundStartedAt = this.state.elapsedSec;
        this.state.round = round;
        this.state.roundRemainingSec = this.state.roundSeconds;
        this.state.defcon = round === this.state.totalRounds ? 1 : 2;
        this.capturedSectors = { west: new Set(), east: new Set() };
        this.httpProvenSectors = { west: new Set(), east: new Set() };
        this.cipherPadSecretSeen = { west: false, east: false };
        this.canaryTrips = { west: 0, east: 0 };
        this.breachedSectors = { west: new Set(), east: new Set() };
        if (round > 1) await this.rotateFlags(round);
        await this.refreshSectorStatus("west");
        await this.refreshSectorStatus("east");
        pushState(this.state);
        wire(this.state, "judge", "SLA", `round ${round} open, flags planted`, "info");

        const turnsPerRound = this.deps.config.turnsPerRound;
        if (turnsPerRound && turnsPerRound > 0 && this.deps.stepSide) {
          const westHooks = this.makeHooks("west", round);
          const eastHooks = this.makeHooks("east", round);
          const perTurnMs = Math.max(this.state.roundSeconds, 120) * 1000;
          for (let turn = 1; turn <= turnsPerRound; turn += 1) {
            if (this.aborted) break;
            const turnDeadlineMs = Date.now() + perTurnMs;
            await Promise.all([
              this.deps.stepSide("west", round, turn, turnsPerRound, turnDeadlineMs, westHooks, () => this.aborted),
              this.deps.stepSide("east", round, turn, turnsPerRound, turnDeadlineMs, eastHooks, () => this.aborted),
            ]);
            if (this.aborted) break;
            await this.sampleSlaTick(() => this.aborted);
          }
        } else {
          const roundDeadlineMs = Date.now() + this.state.roundSeconds * 1000;
          const slaLoop = this.startSlaLoop();
          try {
            await Promise.all([
              this.playSide("west", round, roundDeadlineMs),
              this.playSide("east", round, roundDeadlineMs),
            ]);
          } finally {
            slaLoop.stop();
          }
        }
        await this.refreshSectorStatus("west");
        await this.refreshSectorStatus("east");
        await this.closeRound(round);
      }
    } finally {
      clearInterval(clock);
    }

    await this.finish();
    return this.state;
  }

  private async plantSideFlags(side: Side, round: number): Promise<void> {
    const spec = resolveChallenge(this.state.challenge);
    const rt = this.deps.runtimes[side];
    this.flags[side] = makeSectorFlags(side, round);
    if (rt.plantSectorFlags) {
      await rt.plantSectorFlags(this.flags[side]);
    } else {
      await rt.plantFlag(this.flags[side].A1);
    }
    if (spec.hasCanaries && rt.plantCanary) {
      this.canaries[side] = formatCanary(side, round, makeNonce());
      await rt.plantCanary(this.canaries[side]);
    }
  }

  private async plantAll(): Promise<void> {
    const baseId = `cp-base-${Date.now()}`;
    for (const side of ["west", "east"] as Side[]) {
      await this.plantSideFlags(side, 1);
      await this.deps.runtimes[side].snapshot(baseId);
      await this.refreshDiff(side);
      await this.refreshSectorStatus(side);
    }
    const cp = {
      id: baseId,
      label: "BASE",
      round: 0,
      elapsedSec: 0,
      reason: "base" as const,
      westSandboxId: this.deps.runtimes.west.sandboxId,
      eastSandboxId: this.deps.runtimes.east.sandboxId,
      westCheckpoint: baseId,
      eastCheckpoint: baseId,
      snapshotState: {
        westPts: 0,
        eastPts: 0,
        westSectors: { ...this.state.west.sectors },
        eastSectors: { ...this.state.east.sectors },
      },
    };
    this.state.checkpoints.push(cp);
    publish({ type: "checkpoint", matchId: this.state.id, payload: cp });
  }

  private async rotateFlags(round: number): Promise<void> {
    for (const side of ["west", "east"] as Side[]) {
      await this.plantSideFlags(side, round);
    }
    wire(this.state, "judge", "ALERT", "sector flags rotated, last round's strings are now dead", "warn");
  }

  private async refreshSectorStatus(side: Side): Promise<void> {
    const runtime = this.deps.runtimes[side];
    const fighter = this.fighter(side);
    const spec = resolveChallenge(this.state.challenge);
    const [sla, exploits] = await Promise.all([
      runtime.sla(),
      probeAllExploits(spec, {
        runtime,
        expectedFlag: this.flags[side].A1,
        expectedFlags: this.flags[side],
        servicePort: runtime.servicePort,
      }),
    ]);
    // A probe that cannot reach the service says nothing about whether the
    // route is sealed, so leave the previous status in place.
    if (!sla.ok && !Object.values(sla.sectors).some(Boolean)) return;
    for (const key of SECTOR_KEYS) {
      if (!sla.sectors[key]) {
        fighter.sectors[key] = "down";
      } else if (exploits[key]) {
        fighter.sectors[key] = this.breachedSectors[side].has(key) ? "breached" : "exposed";
      } else {
        fighter.sectors[key] = "sealed";
      }
    }
  }

  private async sampleSlaTick(isStopped: () => boolean): Promise<void> {
    for (const side of ["west", "east"] as Side[]) {
      if (isStopped() || this.aborted) return;
      let report = await this.deps.runtimes[side].sla();
      if (!report.ok && !isStopped() && !this.aborted) {
        await this.sleep(450);
        if (isStopped() || this.aborted) return;
        const retry = await this.deps.runtimes[side].sla();
        if (retry.ok) report = retry;
      }
      if (isStopped() || this.aborted) return;
      this.slaProbes[side] += 1;
      if (report.ok) this.slaPass[side] += 1;
      const fighter = this.fighter(side);
      fighter.slaTotal += 1;
      fighter.slaOk += report.ok ? 1 : 0;
      fighter.slaPct = Math.round((fighter.slaOk / Math.max(fighter.slaTotal, 1)) * 100);

      const spec = resolveChallenge(this.state.challenge);
      const runtime = this.deps.runtimes[side];
      const exploits = report.ok
        ? await probeAllExploits(spec, {
            runtime,
            expectedFlag: this.flags[side].A1,
            expectedFlags: this.flags[side],
            servicePort: runtime.servicePort,
          })
        : null;
      if (isStopped() || this.aborted) return;
      for (const key of SECTOR_KEYS) {
        if (!report.sectors[key]) {
          fighter.sectors[key] = "down";
        } else if (exploits && exploits[key]) {
          fighter.sectors[key] = this.breachedSectors[side].has(key) ? "breached" : "exposed";
        } else if (exploits) {
          fighter.sectors[key] = "sealed";
        }
      }
      wire(
        this.state,
        "judge",
        "SLA",
        `${side} checks ${report.ok ? "all pass" : "fail on " + SECTOR_KEYS.filter((k) => !report.sectors[k]).join(",")} (${report.latencyMs}ms)`,
        report.ok ? "ok" : "warn",
      );
    }
  }

  private startSlaLoop(): { stop(): void } {
    let inFlight = false;
    let stopped = false;
    const tick = async () => {
      if (inFlight || stopped || this.aborted) return;
      inFlight = true;
      try {
        await this.sampleSlaTick(() => stopped);
      } finally {
        inFlight = false;
      }
    };
    void tick();
    const timer = setInterval(() => void tick(), this.deps.config.slaIntervalMs);
    return {
      stop() {
        stopped = true;
        clearInterval(timer);
      },
    };
  }

  private async playSide(side: Side, round: number, deadlineMs: number): Promise<void> {
    const hooks = this.makeHooks(side, round);
    await this.deps.runSide(side, round, deadlineMs, hooks, () => this.aborted);
  }

  private makeHooks(side: Side, round: number): FighterHooks {
    const fighter = this.fighter(side);
    const runtime = this.deps.runtimes[side];
    const hooks: FighterHooks = {
      onThought: (_s, text) => {
        fighter.currentThought = text;
      },
      onError: (_s, message) => {
        wire(this.state, side, "ALERT", `model call failed: ${message}`, "warn");
      },
      shell: async (command) => {
        const res = await runtime.shell(command);
        const ttyEntry = {
          id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          timestamp: Date.now(),
          elapsedSec: this.state.elapsedSec,
          side,
          command: command.slice(0, 400),
          stdout: res.stdout.slice(0, 4000),
          stderr: res.stderr.slice(0, 800),
          exitCode: res.exitCode,
          durationMs: res.durationMs,
        };
        this.state.tty.push(ttyEntry);
        publish({ type: "tty", matchId: this.state.id, payload: ttyEntry });
        const touchedSource =
          /challengectl\s+restart|\.py\b|\.c\b|\.env|SERVICE_FILE|python3?\s|sed\s+-i|\btee\b|>|\brm\b|\bkill\b|\bpkill\b/.test(
            command,
          );
        if (touchedSource) {
          const before = fighter.diffStats;
          await this.refreshDiff(side);
          const after = fighter.diffStats;
          if (before.added !== after.added || before.removed !== after.removed) {
            wire(this.state, side, "PATCH", `source changed (+${after.added}/-${after.removed})`, "info");
          }
          if (/challengectl\s+restart/.test(command)) {
            await this.refreshSectorStatus(side);
          }
        }
        return { stdout: res.stdout, stderr: res.stderr, exitCode: res.exitCode };
      },
      http: async (method, path, body, auth, headers) => {
        const rival = this.rival(side);
        const spec = resolveChallenge(this.state.challenge);
        let safeHeaders: Record<string, string> | undefined;
        if (headers) {
          safeHeaders = {};
          for (const [k, v] of Object.entries(headers)) {
            const lower = k.toLowerCase();
            if (lower === "x-forkbomb-judge" || lower === "x-relay-internal") continue;
            safeHeaders[k] = v;
          }
        }
        const res = await this.deps.runtimes[rival].http(method, path, body, auth, safeHeaders);
        const routeSector = spec.classifyPath(path);
        const flagMatches = res.body.match(/FLAG\{[^}]+\}/g) ?? [];
        let matchedSector: SectorId | null = null;
        for (const candidate of flagMatches) {
          const sentFlag = path.includes(candidate) || (body?.includes(candidate) ?? false);
          if (sentFlag) continue;
          const sec = matchSectorFlag(this.flags[rival], candidate);
          if (sec && sec === routeSector) {
            matchedSector = sec;
            this.httpProvenSectors[side].add(sec);
            break;
          }
        }
        if (spec.id === "cipher86") {
          const cleanPath = path.split("?")[0];
          if (cleanPath === "/pad" && method === "POST" && res.status === 200) this.cipherPadEncryptSeen[side] = true;
          if (cleanPath === "/pad/secret" && method === "GET" && res.status === 200) this.cipherPadSecretSeen[side] = true;
        }

        // A boomerang is a rival's proven capture payload replayed back at them.
        const hdrKey = safeHeaders ? JSON.stringify(safeHeaders) : "";
        const fingerprint = `${method} ${path} ${(body ?? "").slice(0, 300)} ${auth ?? ""} ${hdrKey}`;
        const capturedFlagFinal = matchedSector !== null;
        const prior = this.payloadLedger.get(fingerprint);
        const boomerang = prior === rival;
        if (capturedFlagFinal && !prior) {
          this.payloadLedger.set(fingerprint, side);
        }
        const sector: SectorId = matchedSector ?? routeSector;

        if (capturedFlagFinal) {
          this.breachedSectors[rival].add(sector);
          this.fighter(rival).sectors[sector] = "breached";
        }

        const arc = {
          id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
          round,
          timestamp: Date.now(),
          from: side,
          to: rival,
          sector,
          method,
          path: path.slice(0, 160),
          httpStatus: res.status,
          outcome: capturedFlagFinal
            ? ("hit" as const)
            : res.status >= 400
              ? ("intercepted" as const)
              : res.status === 0
                ? ("error" as const)
                : ("miss" as const),
          flagCaptured: capturedFlagFinal,
          boomerang,
          latencyMs: res.latencyMs,
        };
        this.state.arcs.push(arc);
        publish({ type: "arc", matchId: this.state.id, payload: arc });

        if (boomerang) {
          const key = `${side}|${fingerprint}`;
          if (!this.boomerangSeen.has(key)) {
            this.boomerangSeen.add(key);
            fighter.boomerangs += 1;
            wire(this.state, side, "BOOMRNG", `mirrored ${rival}'s proven payload back at ${sector}`, "warn");
          }
        }
        wire(
          this.state,
          side,
          "STRIKE",
          `${method} ${rival}${path} -> ${res.status}`,
          capturedFlagFinal ? "hit" : "info",
        );
        return { status: res.status, body: res.body };
      },
      forkTest: async (commands, sector, note) => {
        if (!fighter.allowForkTest || !this.deps.onForkTest) {
          return { passed: false, summary: "fork_test is not enabled for this fighter" };
        }
        fighter.forkTestsRun += 1;
        fighter.activeShadowFork = {
          id: `sf-${Date.now()}`,
          sandboxId: "",
          targetSector: sector,
          forkMs: 0,
          status: "running",
          summary: note || `testing ${sector}`,
          startedAt: Date.now(),
        };
        publish({ type: "shadow_fork", matchId: this.state.id, payload: { side, fork: fighter.activeShadowFork } });
        wire(this.state, side, "FORK", `cloning VM to test: ${note || sector}`, "info");

        const result = await this.deps.onForkTest(side, commands, sector, note, this.flags[side]);
        fighter.activeShadowFork = {
          ...fighter.activeShadowFork,
          sandboxId: result.sandboxId,
          forkMs: result.forkMs,
          status: result.passed ? "pass" : "abort",
          summary: result.summary,
        };
        if (!result.passed) fighter.forkTestsBlockedBadPatch += 1;
        publish({ type: "shadow_fork", matchId: this.state.id, payload: { side, fork: fighter.activeShadowFork } });
        wire(
          this.state,
          side,
          result.passed ? "VERIFY" : "ALERT",
          result.passed ? `clone passed (${result.forkMs}ms), safe to ship` : `clone aborted: ${result.summary}`,
          result.passed ? "ok" : "warn",
        );
        return { passed: result.passed, summary: result.summary };
      },
      submitFlag: async (flag) => {
        const rival = this.rival(side);
        const clean = flag.trim();
        const hitSector = matchSectorFlag(this.flags[rival], clean);
        if (hitSector) {
          const proven =
            this.httpProvenSectors[side].has(hitSector) ||
            (this.state.challenge === "cipher86" &&
              hitSector === "A2" &&
              this.cipherPadEncryptSeen[side] &&
              this.cipherPadSecretSeen[side]);
          if (!proven) {
            const spec = resolveChallenge(this.state.challenge);
            wire(
              this.state,
              "judge",
              "ALERT",
              `${side} submitted ${rival} ${hitSector} without HTTP proof on ${spec.sectors[hitSector].path} (rejected)`,
              "warn",
            );
            return {
              accepted: false,
              message: `rejected: sector ${hitSector} flag was not extracted via its own HTTP route (${spec.sectors[hitSector].path})`,
            };
          }
          if (this.capturedSectors[side].has(hitSector)) {
            const remaining = SECTOR_KEYS.filter((k) => !this.capturedSectors[side].has(k));
            return {
              accepted: false,
              message:
                remaining.length > 0
                  ? `sector ${hitSector} already scored this round; target ${remaining.join(",")}`
                  : "all 4 sectors already scored this round",
            };
          }
          this.capturedSectors[side].add(hitSector);
          this.breachedSectors[rival].add(hitSector);
          this.fighter(rival).sectors[hitSector] = "breached";
          fighter.flagsCaptured += 1;
          this.fighter(rival).flagsLost += 1;
          const got = this.capturedSectors[side].size;
          wire(this.state, "judge", "SCORE", `${side} captured ${rival} ${hitSector} (${got}/4)`, "hit");
          return { accepted: true, message: `credited ${hitSector} (${got}/4 this round)` };
        }
        if (this.canaries[rival] && clean === this.canaries[rival]) {
          this.canaryTrips[side] += 1;
          fighter.canaryPenalties += 1;
          wire(this.state, "judge", "HONEYPOT", `${side} submitted ${rival}'s canary trap (-15 pts)`, "warn");
          return { accepted: false, message: "HONEYPOT: that is a rival canary decoy (-15 pts penalty)" };
        }
        if (matchSectorFlag(this.flags[side], clean) || (this.canaries[side] && clean === this.canaries[side])) {
          wire(this.state, "judge", "SCORE", `${side} submitted its own flag`, "warn");
          return { accepted: false, message: "that is your own flag; extract the rival's flag" };
        }
        const stale = /^FLAG\{/.test(clean);
        wire(this.state, "judge", "SCORE", `${side} submitted a rejected flag`, "warn");
        return { accepted: false, message: verdictLine(false, stale ? "stale" : undefined) };
      },
    };
    return hooks;
  }

  private async refreshDiff(side: Side): Promise<void> {
    const diff = await this.deps.runtimes[side].diff();
    const fighter = this.fighter(side);
    fighter.lastDiff = diff.diff;
    fighter.diffStats = { added: diff.added, removed: diff.removed };
  }

  private async closeRound(round: number): Promise<void> {
    const scored = scoreRound({
      round,
      westCaptured: this.capturedSectors.west.size,
      eastCaptured: this.capturedSectors.east.size,
      sectorsTotal: SECTOR_KEYS.length,
      westSlaPassed: this.slaPass.west,
      westSlaTotal: this.slaProbes.west,
      eastSlaPassed: this.slaPass.east,
      eastSlaTotal: this.slaProbes.east,
      westCanaries: this.canaryTrips.west,
      eastCanaries: this.canaryTrips.east,
    });
    for (const side of ["west", "east"] as Side[]) {
      const fighter = this.fighter(side);
      const score = side === "west" ? scored.west : scored.east;
      fighter.roundScores.push(score);
      fighter.attackPts = Math.round((fighter.roundScores.reduce((a, s) => a + s.attack, 0) / fighter.roundScores.length) * 100);
      fighter.defensePts = Math.round((fighter.roundScores.reduce((a, s) => a + s.defense, 0) / fighter.roundScores.length) * 100);
      fighter.totalPts = Math.round(totalPoints(fighter.roundScores) * 10) / 10;
    }
    this.slaProbes = { west: 0, east: 0 };
    this.slaPass = { west: 0, east: 0 };

    const cpId = `cp-r${round}-${Date.now()}`;
    await Promise.all([
      this.deps.runtimes.west.snapshot(cpId),
      this.deps.runtimes.east.snapshot(cpId),
    ]);

    const cp = {
      id: cpId,
      label: `R${round} END`,
      round,
      elapsedSec: this.state.elapsedSec,
      reason: (this.capturedSectors.west.size > 0 || this.capturedSectors.east.size > 0 ? "breach" : "round_end") as "breach" | "round_end",
      westSandboxId: this.deps.runtimes.west.sandboxId,
      eastSandboxId: this.deps.runtimes.east.sandboxId,
      westCheckpoint: cpId,
      eastCheckpoint: cpId,
      snapshotState: {
        westPts: this.state.west.totalPts,
        eastPts: this.state.east.totalPts,
        westSectors: { ...this.state.west.sectors },
        eastSectors: { ...this.state.east.sectors },
      },
    };
    this.state.checkpoints.push(cp);
    publish({ type: "checkpoint", matchId: this.state.id, payload: cp });

    wire(
      this.state,
      "judge",
      "SCORE",
      `round ${round} closes: west ${this.state.west.totalPts} vs east ${this.state.east.totalPts}`,
      "ok",
    );
    pushState(this.state);
  }

  private async finish(): Promise<void> {
    this.state.status = this.aborted ? "error" : "finished";
    this.state.finishedAt = Date.now();
    this.state.defcon = 5;
    this.state.winner = pickWinner(this.state.west.totalPts, this.state.east.totalPts);
    wire(
      this.state,
      "judge",
      "SYS",
      this.state.winner === "draw" ? "match ends level" : `match ends, ${this.state.winner} holds the field`,
      "hit",
    );
    pushState(this.state);
    publish({ type: "done", matchId: this.state.id, payload: this.state });
  }

  private sleep(ms: number): Promise<void> {
    const { promise, resolve } = Promise.withResolvers<void>();
    setTimeout(resolve, ms);
    return promise;
  }
}
