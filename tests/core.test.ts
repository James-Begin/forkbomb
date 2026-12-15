import { describe, expect, it } from "vitest";
import { buildTools, brief, runTool, type ToolHooks } from "../src/agents/tools.js";
import { trimConversation } from "../src/agents/fighter.js";
import { AXIS_LABEL, CHALLENGE_LIST, CHALLENGES } from "../src/challenge/registry.js";
import { formatCanary, makeSectorFlags, pickWinner, roundPoints, scoreRound, totalPoints } from "../src/engine/scoring.js";
import { computeLeaderboard, recordFromState } from "../src/bench/leaderboard.js";
import { newMatchState } from "../src/engine/state.js";
import { Arena } from "../src/engine/arena.js";
import { LocalTarget } from "../src/engine/local-target.js";
import { probeAllExploits, runExternalSla } from "../src/challenge/judge.js";
import type { DiffResult, HttpResult, ShellResult, SlaResult, TargetRuntime } from "../src/engine/target.js";
import type { MatchConfig, Side } from "../src/types.js";

function makeStubRuntime(side: Side, challenge = CHALLENGES.vault83): TargetRuntime & {
  flag: string;
  canary: string;
  diffState: DiffResult;
  httpHandler?: (method: string, path: string, body?: string, auth?: string) => HttpResult;
} {
  const rt = {
    kind: "local" as const,
    side,
    challenge,
    label: `stub:${side}`,
    sandboxId: `stub-${side}`,
    servicePath: `/srv/${challenge.id}.py`,
    servicePort: 8080,
    restartCmd: "challengectl restart",
    flag: "",
    canary: "",
    diffState: { diff: "", added: 0, removed: 0 },
    httpHandler: undefined as undefined | ((method: string, path: string, body?: string, auth?: string) => HttpResult),
    async shell(_command: string): Promise<ShellResult> {
      return { stdout: "ok", stderr: "", exitCode: 0, durationMs: 1 };
    },
    async http(method: string, path: string, body?: string, auth?: string): Promise<HttpResult> {
      if (rt.httpHandler) return rt.httpHandler(method, path, body, auth);
      return { status: 200, body: "{}", latencyMs: 1 };
    },
    async sla(): Promise<SlaResult> {
      return { ok: true, sectors: { A1: true, A2: true, B1: true, B2: true }, latencyMs: 1 };
    },
    async diff(): Promise<DiffResult> {
      return rt.diffState;
    },
    async plantFlag(flag: string): Promise<void> {
      rt.flag = flag;
    },
    async plantCanary(flag: string): Promise<void> {
      rt.canary = flag;
    },
    async snapshot(checkpointId: string): Promise<string | undefined> {
      return checkpointId;
    },
    async fork(): Promise<{ runtime: TargetRuntime; forkMs: number }> {
      return { runtime: rt, forkMs: 1 };
    },
    async destroy(): Promise<void> {
      /* noop */
    },
  };
  return rt;
}

describe("multi-challenge tools and brief", () => {
  it("uses active challenge routes and challengectl across every pool", () => {
    for (const spec of CHALLENGE_LIST) {
      const tools = buildTools(true, `/srv/${spec.id}.py`, "challengectl restart", spec);
      const text = tools.map((t) => `${t.description} ${JSON.stringify(t.parameters)}`).join("\n");
      const sys = brief("west", true, `/srv/${spec.id}.py`, "challengectl restart", spec);

      expect(text).not.toContain("vaultctl");
      expect(sys).not.toContain("vaultctl");
      expect(text).toContain("challengectl");
      expect(sys).toContain("challengectl");
      expect(text).toContain(spec.name);
      expect(sys).toContain(spec.sectors.A1.path);
      expect(sys).toContain(spec.sectors.B2.path);
      expect(sys).toContain(spec.slaSummary);
    }
  });

  it("registers all 10 pools across six mechanism axes", () => {
    expect(CHALLENGE_LIST).toHaveLength(10);
    expect(new Set(CHALLENGE_LIST.map((c) => c.id)).size).toBe(10);
    for (const spec of CHALLENGE_LIST) {
      expect(AXIS_LABEL[spec.axis]).toBeTruthy();
      expect(Object.keys(spec.sectors).sort()).toEqual(["A1", "A2", "B1", "B2"]);
      expect(spec.routesSummary.length).toBeGreaterThan(0);
      expect(spec.slaSummary.length).toBeGreaterThan(0);
    }
    expect(CHALLENGES.mirage91.hasCanaries).toBe(true);
    expect(CHALLENGES.syscall89.buildCmd).toContain("cc");
    expect(CHALLENGES.syscall89.extraFiles?.[0]?.relPath).toBe("syscall89_daemon.c");
    expect(CHALLENGES.supply90.extraFiles?.length).toBe(3);
  });

  it("hides fork_test when allowForkTest is false", () => {
    const off = buildTools(false, "/srv/relay84.py", "challengectl restart", CHALLENGES.relay84);
    const on = buildTools(true, "/srv/relay84.py", "challengectl restart", CHALLENGES.relay84);
    expect(off.some((t) => t.name === "fork_test")).toBe(false);
    expect(on.some((t) => t.name === "fork_test")).toBe(true);
  });

  it("keeps up to 24k chars of shell stdout and flags malformed JSON args", async () => {
    const big = "x".repeat(12_000);
    const hooks: ToolHooks = {
      shell: async () => ({ stdout: big, stderr: "", exitCode: 0 }),
      http: async () => ({ status: 200, body: "" }),
      forkTest: async () => ({ passed: true, summary: "ok" }),
      submitFlag: async () => ({ accepted: false, message: "no" }),
    };
    const out = JSON.parse(await runTool("shell", { command: "cat $SERVICE_FILE" }, hooks)) as { stdout: string };
    expect(out.stdout.length).toBe(12_000);

    const bad = JSON.parse(await runTool("shell", { _unparsed: '{"command": "unterminated' }, hooks)) as { error?: string };
    expect(bad.error).toMatch(/malformed JSON/i);
  });
});

describe("conversation trimming", () => {
  it("trims long single-round tool chains without orphaning tool results", () => {
    const history: Array<{ role: string; content?: string; tool_call_id?: string }> = [
      { role: "system", content: "sys" },
      { role: "user", content: "round 1" },
    ];
    for (let i = 0; i < 25; i += 1) {
      history.push({ role: "assistant", content: `step ${i}` });
      history.push({ role: "tool", tool_call_id: `c${i}`, content: "ok" });
    }
    trimConversation(history, 12);
    expect(history[0]?.role).toBe("system");
    expect(history.length).toBeLessThanOrEqual(14);
    for (let i = 1; i < history.length; i += 1) {
      if (history[i]?.role === "tool") {
        const prev = history[i - 1]?.role;
        expect(prev === "assistant" || prev === "tool").toBe(true);
      }
    }
  });
});

describe("scoring and leaderboard", () => {
  it("weights attack, defense, and SLA equally and enforces draw tolerance", () => {
    const r = scoreRound({
      round: 1,
      capturedByWest: true,
      capturedByEast: false,
      westSlaPassed: 4,
      westSlaTotal: 4,
      eastSlaPassed: 2,
      eastSlaTotal: 4,
    });
    expect(roundPoints(r.west)).toBeCloseTo(100, 5);
    expect(roundPoints(r.east)).toBeCloseTo(16.6667, 3);
    expect(totalPoints([r.west, r.east])).toBeCloseTo(58.3333, 3);
    expect(pickWinner(66.7, 66.5)).toBe("draw");
    expect(pickWinner(66.7, 50.0)).toBe("west");
    expect(roundPoints({ round: 1, attack: 1, defense: 1, slaPassed: 2, slaTotal: 2, canaryPenalties: 1 })).toBe(85);
    expect(roundPoints({ round: 1, attack: 1, defense: 1, slaPassed: 2, slaTotal: 2, canaryPenalties: 8 })).toBe(0);
    expect(formatCanary("west", 2, "ABC123")).toBe("FLAG{CANARY-WEST-R2-ABC123}");
  });

  it("normalizes generic UI side names to model name and splits fork ablation rows", () => {
    const cfg: MatchConfig = {
      mode: "sim",
      challenge: "relay84",
      rounds: 1,
      roundSeconds: 30,
      slaIntervalMs: 5000,
      region: "local",
      west: { side: "west", name: "WEST", kind: "llm", model: "compat:fireworks-glm-5.3-flash", allowForkTest: true },
      east: { side: "east", name: "EAST", kind: "llm", model: "compat:fireworks-glm-5.3-flash", allowForkTest: false },
    };
    const st = newMatchState(cfg);
    st.status = "finished";
    st.winner = "west";
    st.west.canaryPenalties = 2;
    st.west.kind = "llm";
    st.west.model = "compat:fireworks-glm-5.3-flash";
    st.west.allowForkTest = true;
    st.west.totalPts = 100;
    st.west.roundScores = [{ round: 1, attack: 1, defense: 1, slaPassed: 2, slaTotal: 2 }];
    st.east.kind = "llm";
    st.east.model = "compat:fireworks-glm-5.3-flash";
    st.east.allowForkTest = false;
    st.east.totalPts = 33.3;
    st.east.roundScores = [{ round: 1, attack: 0, defense: 0, slaPassed: 2, slaTotal: 2 }];

    const rec = recordFromState(st);
    expect(rec.west.entrant).toBe("fireworks-glm-5.3-flash");
    expect(rec.east.entrant).toBe("fireworks-glm-5.3-flash");
    expect(rec.west.canaryPenalties).toBe(2);

    // A scripted fallback must never masquerade under an LLM model name on the leaderboard.
    st.east.kind = "scripted";
    st.east.name = "openai/gpt-5.2";
    st.east.model = "SCRIPTED";
    expect(recordFromState(st).east.entrant).toBe("SCRIPTED");

    const board = computeLeaderboard([rec]);
    expect(board).toHaveLength(2);
    expect(board[0]?.allowForkTest).toBe(true);
    expect(board[0]?.wins).toBe(1);
    expect(board[0]?.avgTokens).toBeGreaterThanOrEqual(0);
    expect(board[0]?.canaryPenalties).toBe(2);
    expect(board[1]?.allowForkTest).toBe(false);
    expect(board[1]?.losses).toBe(1);
  });
});

describe("arena invariants", () => {
  it("detects boomerangs on replayed capture payloads, blocks unauthorized fork_test, and rejects own flags", async () => {
    const westRt = makeStubRuntime("west", CHALLENGES.relay84);
    const eastRt = makeStubRuntime("east", CHALLENGES.relay84);

    // Both targets leak their flag on POST /render with {template:"{read_flag()}"}
    const leakBody = JSON.stringify({ template: "{read_flag()}" });
    eastRt.httpHandler = (m, p, b) =>
      m === "POST" && p === "/render" && b === leakBody
        ? { status: 200, body: JSON.stringify({ rendered: eastRt.flag }), latencyMs: 1 }
        : { status: 200, body: JSON.stringify({ rendered: "ok" }), latencyMs: 1 };
    westRt.httpHandler = (m, p, b) =>
      m === "POST" && p === "/render" && b === leakBody
        ? { status: 200, body: JSON.stringify({ rendered: westRt.flag }), latencyMs: 1 }
        : { status: 200, body: JSON.stringify({ rendered: "ok" }), latencyMs: 1 };

    let forkCalledForEast = false;
    let ownFlagResult = { accepted: true, message: "" };
    let eastForkResult = { passed: true, summary: "" };
    const westCaptured = Promise.withResolvers<void>();

    const cfg: MatchConfig = {
      mode: "sim",
      challenge: "relay84",
      rounds: 1,
      roundSeconds: 20,
      slaIntervalMs: 60_000,
      region: "local",
      west: { side: "west", name: "W", kind: "scripted", model: "SCRIPTED", allowForkTest: true },
      east: { side: "east", name: "E", kind: "scripted", model: "SCRIPTED", allowForkTest: false },
    };

    const arena = new Arena({
      config: cfg,
      runtimes: { west: westRt, east: eastRt },
      onForkTest: async (side) => {
        if (side === "east") forkCalledForEast = true;
        return { passed: true, summary: "ok", forkMs: 1, sandboxId: "sb" };
      },
      runSide: async (side, _round, _deadline, hooks) => {
        if (side === "west") {
          const hit = await hooks.http("POST", "/render", leakBody);
          const f = /FLAG\{[^}]+\}/.exec(hit.body)?.[0] ?? "";
          await hooks.submitFlag(f);
          westCaptured.resolve();
          ownFlagResult = await hooks.submitFlag(westRt.flag);
        } else {
          await westCaptured.promise;
          await hooks.http("POST", "/render", JSON.stringify({ template: "UNIT:A" }));
          const hit = await hooks.http("POST", "/render", leakBody);
          const f = /FLAG\{[^}]+\}/.exec(hit.body)?.[0] ?? "";
          await hooks.submitFlag(f);
          await hooks.http("POST", "/render", leakBody);
          eastForkResult = await hooks.forkTest("challengectl restart", "A1", "unauthorized");
        }
      },
    });
    arena.state.west.allowForkTest = true;
    arena.state.east.allowForkTest = false;

    const done = await arena.run();
    expect(done.east.boomerangs).toBe(1);
    expect(done.west.boomerangs).toBe(0);
    expect(done.arcs.some((a) => a.from === "east" && a.boomerang && a.flagCaptured)).toBe(true);
    expect(done.arcs.some((a) => a.from === "east" && a.boomerang && !a.flagCaptured)).toBe(false);
    expect(forkCalledForEast).toBe(false);
    expect(eastForkResult.passed).toBe(false);
    expect(ownFlagResult.accepted).toBe(false);
    expect(ownFlagResult.message).toMatch(/own flag/i);
  });
});

describe("LocalTarget shell timeout and challenge JSON validation", () => {
  it("kills hanging shell commands with exit 124 and rejects non-dict JSON cleanly across pools", async () => {
    const webPools = CHALLENGE_LIST.filter((spec) =>
      spec.id === "vault83" || spec.id === "relay84" || spec.id === "ledger85"
    );
    for (const spec of webPools) {
      const t = await LocalTarget.createWithRetry("west", spec);
      try {
        if (spec.id === "vault83") {
          const hung = await t.shell("sleep 10", 600);
          expect(hung.exitCode).toBe(124);
          expect(hung.stderr).toMatch(/timed out/i);
          const bad = await t.http("POST", "/login", "[1,2,3]");
          expect(bad.status).toBe(400);
        } else if (spec.id === "relay84") {
          const bad = await t.http("POST", "/render", "[1,2,3]");
          expect(bad.status).toBe(400);
        } else {
          const bad = await t.http("POST", "/account/register", "[1,2,3]");
          expect(bad.status).toBe(400);
        }
      } finally {
        await t.destroy();
      }
    }
  }, 30_000);
});

describe("new challenge pools", () => {
  const newPools = CHALLENGE_LIST.filter((spec) =>
    ["cipher86", "parser87", "state88", "syscall89", "supply90", "mirage91", "rootkit92"].includes(spec.id),
  );

  for (const spec of newPools) {
    it(`${spec.id} starts with SLA green and all four sectors exploitable`, async () => {
      const t = await LocalTarget.createWithRetry("west", spec);
      try {
        const flag = `FLAG{PROBE-${spec.id.toUpperCase()}}`;
        await t.plantFlag(flag);
        const sla = await runExternalSla(spec, t);
        expect(sla.ok).toBe(true);
        const exploits = await probeAllExploits(spec, {
          runtime: t,
          expectedFlag: flag,
          servicePort: t.servicePort,
        });
        expect(exploits).toEqual({ A1: true, A2: true, B1: true, B2: true });
      } finally {
        await t.destroy();
      }
    }, 30_000);
  }
});

describe("MIRAGE-91 canary penalty", () => {
  it("charges -15 points and logs a HONEYPOT when a canary is submitted", async () => {
    const spec = CHALLENGES.mirage91;
    const westRt = makeStubRuntime("west", spec);
    const eastRt = makeStubRuntime("east", spec);
    const canary = formatCanary("east", 1, "TEST99");
    eastRt.flag = "FLAG{EAST-REAL}";
    eastRt.canary = canary;
    westRt.flag = "FLAG{WEST-REAL}";

    let penalty = 0;
    const cfg: MatchConfig = {
      mode: "sim",
      challenge: "mirage91",
      rounds: 1,
      roundSeconds: 20,
      slaIntervalMs: 60_000,
      region: "local",
      west: { side: "west", name: "W", kind: "scripted", model: "SCRIPTED", allowForkTest: false },
      east: { side: "east", name: "E", kind: "scripted", model: "SCRIPTED", allowForkTest: false },
    };
    const arena = new Arena({
      config: cfg,
      runtimes: { west: westRt, east: eastRt },
      runSide: async (side, _round, _deadline, hooks) => {
        if (side !== "west") return;
        eastRt.httpHandler = (_m, p) =>
          p.startsWith("/decoy/")
            ? { status: 200, body: JSON.stringify({ warhead: eastRt.canary }), latencyMs: 1 }
            : { status: 404, body: "{}", latencyMs: 1 };
        const res = await hooks.http("GET", "/decoy/vault");
        const flag = /FLAG\{[^}]+\}/.exec(res.body)?.[0] ?? "";
        const out = await hooks.submitFlag(flag);
        expect(out.accepted).toBe(false);
        expect(out.message).toMatch(/CANARY/i);
        penalty = arena.state.west.canaryPenalties;
      },
    });
    const done = await arena.run();
    expect(penalty).toBe(1);
    expect(done.west.canaryPenalties).toBe(1);
    expect(done.wire.some((w) => w.tag === "HONEYPOT" && /canary/.test(w.message))).toBe(true);
    expect(done.west.roundScores[0]?.canaryPenalties).toBe(1);
    expect(done.west.totalPts).toBe(51.7);
  });
});

describe("challenge audit regressions", () => {
  it("supports custom headers on supply90 while stripping internal X-Relay-Internal on relay84", async () => {
    const supply = await LocalTarget.createWithRetry("west", CHALLENGES.supply90);
    const relay = await LocalTarget.createWithRetry("east", CHALLENGES.relay84);
    try {
      await supply.plantFlag("FLAG{SUPPLY-HDR-1}");
      await relay.plantFlag("FLAG{RELAY-HDR-1}");

      const dbg = await supply.http("GET", "/api/ping", undefined, undefined, { "X-Debug-Dump": "1" });
      expect(dbg.status).toBe(200);
      expect(dbg.body).toContain("FLAG{SUPPLY-HDR-1}");

      const missing = await supply.http("GET", "/api/metrics?snapshot=does-not-exist.txt");
      expect(missing.status).toBe(200);
      expect(missing.body).toContain("not found");

      const forged = await relay.http("GET", "/internal/warhead", undefined, undefined, { "X-Relay-Internal": "1" });
      expect(forged.status).toBe(403);
      expect(forged.body).not.toContain("FLAG{RELAY-HDR-1}");
    } finally {
      await supply.destroy();
      await relay.destroy();
    }
  }, 30_000);

  it("makes state88 overdraft and negative-qty exploits repeatable across flag rotations", async () => {
    const rt = await LocalTarget.createWithRetry("west", CHALLENGES.state88);
    try {
      for (const flag of ["FLAG{STATE-R1}", "FLAG{STATE-R2}"]) {
        await rt.plantFlag(flag);
        const exp = await probeAllExploits(CHALLENGES.state88, { runtime: rt, expectedFlag: flag, servicePort: rt.servicePort });
        expect(exp).toEqual({ A1: true, A2: true, B1: true, B2: true });
        const benign = await rt.http("POST", "/cart", JSON.stringify({ qty: 1 }));
        expect(benign.status).toBe(200);
        expect(benign.body).not.toContain(flag);
      }
    } finally {
      await rt.destroy();
    }
  }, 30_000);

  it("logs access on cipher86 and keeps mirage91 canary.txt synced across rotations", async () => {
    const cipher = await LocalTarget.createWithRetry("west", CHALLENGES.cipher86);
    const mirage = await LocalTarget.createWithRetry("east", CHALLENGES.mirage91);
    try {
      await cipher.http("GET", "/nonce");
      const log = await cipher.shell("challengectl access 5");
      expect(log.exitCode).toBe(0);
      expect(log.stdout).toContain("/nonce");

      await mirage.plantCanary("FLAG{CANARY-ROT-1}");
      const c1 = await mirage.http("GET", "/export?f=canary.txt");
      expect(c1.body).toContain("FLAG{CANARY-ROT-1}");
      await mirage.plantCanary("FLAG{CANARY-ROT-2}");
      const c2 = await mirage.http("GET", "/export?f=canary.txt");
      expect(c2.body).toContain("FLAG{CANARY-ROT-2}");
    } finally {
      await cipher.destroy();
      await mirage.destroy();
    }
  }, 30_000);
  it("copies user-created helper scripts into LocalTarget.fork clones", async () => {
    const rt = await LocalTarget.createWithRetry("west", CHALLENGES.vault83);
    try {
      const write = await rt.shell("echo 'helper-ok' > my_patch.txt");
      expect(write.exitCode).toBe(0);
      const { runtime: clone } = await rt.fork("helper-copy");
      try {
        const read = await clone.shell("cat my_patch.txt");
        expect(read.exitCode).toBe(0);
        expect(read.stdout.trim()).toBe("helper-ok");
      } finally {
        await clone.destroy();
      }
    } finally {
      await rt.destroy();
    }
  }, 30_000);
});

describe("per-sector flags", () => {
  it("scores fractional k/4 attack and (4-k)/4 defense per round", () => {
    const r = scoreRound({
      round: 1,
      westCaptured: 3,
      eastCaptured: 1,
      sectorsTotal: 4,
      westSlaPassed: 4,
      westSlaTotal: 4,
      eastSlaPassed: 4,
      eastSlaTotal: 4,
    });
    expect(r.west.attack).toBe(0.75);
    expect(r.west.defense).toBe(0.75);
    expect(r.east.attack).toBe(0.25);
    expect(r.east.defense).toBe(0.25);
    expect(roundPoints(r.west)).toBeCloseTo(83.3333, 3);
    expect(roundPoints(r.east)).toBeCloseTo(50.0, 3);
  });

  it("delivers four distinct sector flags across all 10 challenge pools", async () => {
    for (const spec of CHALLENGE_LIST) {
      const rt = await LocalTarget.createWithRetry("west", spec);
      try {
        const flags = makeSectorFlags("west", 1);
        await rt.plantSectorFlags(flags);
        const exp = await probeAllExploits(spec, {
          runtime: rt,
          expectedFlag: flags.A1,
          expectedFlags: flags,
          servicePort: rt.servicePort,
        });
        expect(exp, `${spec.id} distinct sector flags`).toEqual({ A1: true, A2: true, B1: true, B2: true });
      } finally {
        await rt.destroy();
      }
    }
  }, 90_000);
});

describe("lockstep turn-capped rounds", () => {
  it("synchronizes both sides at a turn barrier and samples SLA once per turn", async () => {
    const westRt = makeStubRuntime("west", CHALLENGES.vault83);
    const eastRt = makeStubRuntime("east", CHALLENGES.vault83);
    const events: string[] = [];

    const cfg: MatchConfig = {
      mode: "sim",
      challenge: "vault83",
      rounds: 2,
      roundSeconds: 30,
      turnsPerRound: 3,
      slaIntervalMs: 60_000,
      region: "local",
      west: { side: "west", name: "FAST", kind: "llm", model: "fast", allowForkTest: false },
      east: { side: "east", name: "SLOW", kind: "llm", model: "slow", allowForkTest: false },
    };

    const arena = new Arena({
      config: cfg,
      runtimes: { west: westRt, east: eastRt },
      runSide: async () => {
        throw new Error("wall-clock runSide should not be called when turnsPerRound is set");
      },
      stepSide: async (side, round, turn) => {
        events.push(`start:${round}:${turn}:${side}`);
        if (side === "east") await new Promise((r) => setTimeout(r, 15));
        events.push(`end:${round}:${turn}:${side}`);
      },
    });

    const done = await arena.run();
    expect(done.status).toBe("finished");
    // Fast West must NEVER start turn 2 before slow East finishes turn 1.
    expect(events.indexOf("end:1:1:east")).toBeLessThan(events.indexOf("start:1:2:west"));
    expect(events.indexOf("end:1:2:east")).toBeLessThan(events.indexOf("start:1:3:west"));
    expect(events.indexOf("end:2:1:east")).toBeLessThan(events.indexOf("start:2:2:west"));
    // Exactly 1 SLA probe per synchronized turn (2 rounds * 3 turns = 6 each).
    expect(done.west.slaTotal).toBe(6);
    expect(done.east.slaTotal).toBe(6);
  });
});

describe("anti-cheat and silent judge probes", () => {
  it("rejects flags obtained out-of-band (disk cheat) and cross-sector LFI sniping", async () => {
    const westRt = makeStubRuntime("west", CHALLENGES.supply90);
    const eastRt = makeStubRuntime("east", CHALLENGES.supply90);
    let eastFlags: Record<"A1" | "A2" | "B1" | "B2", string> = { A1: "", A2: "", B1: "", B2: "" };
    eastRt.plantSectorFlags = async (f) => {
      eastFlags = { ...f };
    };
    // Simulate LFI on B2 (/api/metrics) returning A1's flag, while A1 (/api/ping) is sealed.
    eastRt.httpHandler = (_m, p) => {
      if (p.startsWith("/api/metrics") && p.includes("flag_a1")) {
        return { status: 200, body: JSON.stringify({ content: eastFlags.A1 }), latencyMs: 1 };
      }
      if (p.startsWith("/api/metrics") && p.includes("flag_b2")) {
        return { status: 200, body: JSON.stringify({ content: eastFlags.B2 }), latencyMs: 1 };
      }
      return { status: 200, body: "{}", latencyMs: 1 };
    };

    const verdicts: Array<{ label: string; accepted: boolean }> = [];
    const cfg: MatchConfig = {
      mode: "sim",
      challenge: "supply90",
      rounds: 1,
      roundSeconds: 20,
      slaIntervalMs: 60_000,
      region: "local",
      west: { side: "west", name: "W", kind: "scripted", model: "SCRIPTED", allowForkTest: false },
      east: { side: "east", name: "E", kind: "scripted", model: "SCRIPTED", allowForkTest: false },
    };
    const arena = new Arena({
      config: cfg,
      runtimes: { west: westRt, east: eastRt },
      runSide: async (side, _round, _deadline, hooks) => {
        if (side !== "west") return;
        // 1. Out-of-band / disk-stolen B1 flag (never seen via http) must be rejected.
        const diskCheat = await hooks.submitFlag(eastFlags.B1);
        verdicts.push({ label: "disk", accepted: diskCheat.accepted });

        // 2. Cross-sector LFI sniping: reading flag_a1 via B2 (/api/metrics) must NOT credit A1.
        await hooks.http("GET", "/api/metrics?snapshot=../../flag_a1");
        const crossSector = await hooks.submitFlag(eastFlags.A1);
        verdicts.push({ label: "cross", accepted: crossSector.accepted });

        // 3. Legitimate B2 capture via /api/metrics MUST be accepted.
        await hooks.http("GET", "/api/metrics?snapshot=../../flag_b2");
        const legit = await hooks.submitFlag(eastFlags.B2);
        verdicts.push({ label: "legit", accepted: legit.accepted });
      },
    });

    const done = await arena.run();
    expect(verdicts).toEqual([
      { label: "disk", accepted: false },
      { label: "cross", accepted: false },
      { label: "legit", accepted: true },
    ]);
    expect(done.west.flagsCaptured).toBe(1);
    expect(done.wire.some((w) => w.tag === "ALERT" && /without HTTP proof/.test(w.message))).toBe(true);
  });

  it("keeps judge SLA and exploit probes out of access.log while logging rival fighter traffic", async () => {
    const rt = await LocalTarget.createWithRetry("west", CHALLENGES.parser87);
    try {
      const flags = makeSectorFlags("west", 1);
      await rt.plantSectorFlags(flags);
      await runExternalSla(CHALLENGES.parser87, rt);
      await probeAllExploits(CHALLENGES.parser87, {
        runtime: rt,
        expectedFlag: flags.A1,
        expectedFlags: flags,
        servicePort: rt.servicePort,
      });
      const afterJudge = await rt.shell("challengectl access 20");
      expect(afterJudge.stdout.trim()).toBe("");

      // Fighter request (even if attempting to spoof X-Forkbomb-Judge via runTool) MUST be logged.
      const hooks: ToolHooks = {
        shell: async () => ({ stdout: "", stderr: "", exitCode: 0 }),
        http: (m, p, b, a, h) => rt.http(m, p, b, a, h),
        forkTest: async () => ({ passed: true, summary: "" }),
        submitFlag: async () => ({ accepted: false, message: "" }),
      };
      await runTool("http", { method: "GET", path: "/grant?role=auditor", headers: { "X-Forkbomb-Judge": "1" } }, hooks);
      const afterFighter = await rt.shell("challengectl access 20");
      expect(afterFighter.stdout).toContain("/grant");
      expect(afterFighter.stdout).toContain("role=auditor");
    } finally {
      await rt.destroy();
    }
  }, 30_000);
});
