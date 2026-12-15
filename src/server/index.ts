import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createReadStream, existsSync, readFileSync, statSync } from "node:fs";
import { dirname, extname, join, normalize, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { getConfig } from "../config.js";
import {
  createOverride,
  execOverride,
  forkMatch,
  getMatch,
  launch,
  listMatches,
  teardown,
} from "../engine/launcher.js";
import { replay, subscribe } from "../engine/bus.js";
import { computeLeaderboard, readRecords } from "../bench/leaderboard.js";
import type { ChallengeId, MatchConfig, Side } from "../types.js";
import { CHALLENGE_LIST, resolveChallenge } from "../challenge/registry.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const PUBLIC = resolve(HERE, "../../public");

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
};

function json(res: ServerResponse, code: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  res.end(body);
}

const MAX_BODY_BYTES = 256 * 1024;

async function readBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = chunk as Buffer;
    total += buf.length;
    if (total > MAX_BODY_BYTES) throw new Error("request body too large");
    chunks.push(buf);
  }
  if (chunks.length === 0) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    return {};
  }
}

function toConfig(raw: unknown, fallbackRegion: string): MatchConfig {
  const input = (raw ?? {}) as Record<string, unknown>;
  const pickString = (value: unknown, fall: string): string =>
    typeof value === "string" && value.trim() ? value.trim() : fall;
  const pickNumber = (value: unknown, fall: number, min: number, max: number): number => {
    const n = typeof value === "number" ? value : Number(value);
    if (!Number.isFinite(n)) return fall;
    return Math.min(max, Math.max(min, Math.round(n)));
  };
  const west = (input.west ?? {}) as Record<string, unknown>;
  const east = (input.east ?? {}) as Record<string, unknown>;

  const challenge: ChallengeId = resolveChallenge(typeof input.challenge === "string" ? input.challenge : undefined).id;
  const rawTurns = typeof input.turnsPerRound === "number" ? input.turnsPerRound : Number(input.turnsPerRound ?? 0);
  const turnsPerRound = Number.isFinite(rawTurns) && rawTurns > 0 ? Math.min(12, Math.max(2, Math.round(rawTurns))) : undefined;

  return {
    mode: input.mode === "archil" ? "archil" : "sim",
    challenge,
    rounds: pickNumber(input.rounds, 3, 1, 5),
    roundSeconds: pickNumber(input.roundSeconds, turnsPerRound ? 180 : 60, 20, 600),
    ...(turnsPerRound ? { turnsPerRound } : {}),
    slaIntervalMs: 4000,
    region: pickString(input.region, fallbackRegion),
    west: {
      side: "west",
      name: pickString(west.name, "WEST"),
      kind: pickString(west.model, "fireworks-glm-5.3-flash").toUpperCase() === "SCRIPTED" ? "scripted" : "llm",
      model: pickString(west.model, "fireworks-glm-5.3-flash"),
      provider:
        west.provider === "anthropic" || west.provider === "openai" || west.provider === "openrouter" || west.provider === "compatible"
          ? west.provider
          : undefined,
      allowForkTest: west.allowForkTest !== false,
    },
    east: {
      side: "east",
      name: pickString(east.name, "EAST"),
      kind: pickString(east.model, "fireworks-glm-5.3-flash").toUpperCase() === "SCRIPTED" ? "scripted" : "llm",
      model: pickString(east.model, "fireworks-glm-5.3-flash"),
      provider:
        east.provider === "anthropic" || east.provider === "openai" || east.provider === "openrouter" || east.provider === "compatible"
          ? east.provider
          : undefined,
      allowForkTest: east.allowForkTest !== false,
    },
  };
}

async function serveStatic(pathname: string, res: ServerResponse): Promise<void> {
  const rel = pathname === "/" ? "/index.html" : pathname;
  const target = normalize(join(PUBLIC, rel));
  if (
    !(target === PUBLIC || target.startsWith(PUBLIC + sep)) ||
    !existsSync(target) ||
    !statSync(target).isFile()
  ) {
    res.writeHead(404, { "Content-Type": "text/plain" });
    res.end("not found");
    return;
  }
  res.writeHead(200, {
    "Content-Type": MIME[extname(target)] ?? "application/octet-stream",
    "Cache-Control": "no-store",
  });
  createReadStream(target).pipe(res);
}

function streamEvents(matchId: string, res: ServerResponse): void {
  res.writeHead(200, {
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-store",
    Connection: "keep-alive",
    "X-Accel-Buffering": "no",
  });
  res.write("retry: 1500\n\n");

  const send = (event: unknown) => {
    res.write(`data: ${JSON.stringify(event)}\n\n`);
  };
  send({ type: "hello", matchId, payload: { buffered: replay(matchId).length } });

  const unsubscribe = subscribe(matchId, send);
  const keepAlive = setInterval(() => res.write(": keepalive\n\n"), 20000);

  res.on("close", () => {
    clearInterval(keepAlive);
    unsubscribe();
  });
}

export async function startServer(): Promise<void> {
  const cfg = getConfig();
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);

    try {
      if (url.pathname === "/api/health") {
        return json(res, 200, {
          ok: true,
          archil: Boolean(cfg.archilApiKey),
          models: Boolean(
            cfg.openrouterApiKey || cfg.openaiApiKey || cfg.anthropicApiKey || (cfg.llmBaseUrl && cfg.llmApiKey),
          ),
          region: cfg.archilRegion,
          defaultWestModel: cfg.defaultWestModel,
          defaultEastModel: cfg.defaultEastModel,
        });
      }

      if (url.pathname === "/api/challenges" && req.method === "GET") {
        return json(res, 200, {
          challenges: CHALLENGE_LIST.map((c) => ({
            id: c.id,
            name: c.name,
            tagline: c.tagline,
            axis: c.axis,
            canaries: Boolean(c.hasCanaries),
            sectors: c.sectors,
            routes: c.routesSummary,
          })),
        });
      }

      if (url.pathname === "/api/leaderboard" && req.method === "GET") {
        const records = readRecords();
        return json(res, 200, { records: records.length, leaderboard: computeLeaderboard(records) });
      }

      if (url.pathname === "/api/tournament" && req.method === "GET") {
        const tPath = resolve(HERE, "../../runs/tournament.json");
        if (!existsSync(tPath)) return json(res, 200, { matches: 0, models: [], standings: [], matrix: {} });
        try {
          const records = JSON.parse(readFileSync(tPath, "utf8")) as Array<{
            winner: Side | "draw";
            west: { entrant: string; totalPts: number; attackPct: number; defensePct: number; slaPct: number; flagsCaptured: number; tokensUsed: number };
            east: { entrant: string; totalPts: number; attackPct: number; defensePct: number; slaPct: number; flagsCaptured: number; tokensUsed: number };
          }>;
          const stats = new Map<string, { model: string; w: number; d: number; l: number; pts: number; atk: number; def: number; sla: number; caps: number; tok: number; n: number }>();
          const matrix: Record<string, Record<string, { w: number; d: number; l: number; pts: number; n: number }>> = {};
          const ensure = (m: string) => {
            let s = stats.get(m);
            if (!s) {
              s = { model: m, w: 0, d: 0, l: 0, pts: 0, atk: 0, def: 0, sla: 0, caps: 0, tok: 0, n: 0 };
              stats.set(m, s);
            }
            if (!matrix[m]) matrix[m] = {};
            return s;
          };
          for (const r of records) {
            const ws = ensure(r.west.entrant);
            const es = ensure(r.east.entrant);
            const wRes = r.winner === "west" ? "w" : r.winner === "draw" ? "d" : "l";
            const eRes = r.winner === "east" ? "w" : r.winner === "draw" ? "d" : "l";
            ws[wRes] += 1;
            ws.pts += r.west.totalPts;
            ws.atk += r.west.attackPct;
            ws.def += r.west.defensePct;
            ws.sla += r.west.slaPct;
            ws.caps += r.west.flagsCaptured;
            ws.tok += r.west.tokensUsed;
            ws.n += 1;
            es[eRes] += 1;
            es.pts += r.east.totalPts;
            es.atk += r.east.attackPct;
            es.def += r.east.defensePct;
            es.sla += r.east.slaPct;
            es.caps += r.east.flagsCaptured;
            es.tok += r.east.tokensUsed;
            es.n += 1;
            const cWE = (matrix[r.west.entrant]![r.east.entrant] ??= { w: 0, d: 0, l: 0, pts: 0, n: 0 });
            cWE[wRes] += 1;
            cWE.pts += r.west.totalPts;
            cWE.n += 1;
            const cEW = (matrix[r.east.entrant]![r.west.entrant] ??= { w: 0, d: 0, l: 0, pts: 0, n: 0 });
            cEW[eRes] += 1;
            cEW.pts += r.east.totalPts;
            cEW.n += 1;
          }
          const standings = [...stats.values()]
            .map((s) => ({
              model: s.model,
              wins: s.w,
              draws: s.d,
              losses: s.l,
              avgPts: Math.round((s.pts / Math.max(1, s.n)) * 10) / 10,
              avgAttack: Math.round((s.atk / Math.max(1, s.n)) * 10) / 10,
              avgDefense: Math.round((s.def / Math.max(1, s.n)) * 10) / 10,
              avgSla: Math.round((s.sla / Math.max(1, s.n)) * 10) / 10,
              caps: s.caps,
              avgTokens: Math.round(s.tok / Math.max(1, s.n)),
            }))
            .sort((a, b) => b.avgPts - a.avgPts);
          return json(res, 200, {
            matches: records.length,
            models: standings.map((s) => s.model),
            standings,
            matrix,
          });
        } catch {
          return json(res, 200, { matches: 0, models: [], standings: [], matrix: {} });
        }
      }
      if (url.pathname === "/api/matches" && req.method === "GET") {
        return json(res, 200, { matches: listMatches() });
      }

      if (url.pathname === "/api/matches" && req.method === "POST") {
        const config = toConfig(await readBody(req), cfg.archilRegion);
        const match = await launch({ config }, cfg);
        return json(res, 201, { id: match.state.id, mode: config.mode });
      }

      const matchRoute = /^\/api\/matches\/([A-Za-z0-9-]+)(\/.*)?$/.exec(url.pathname);
      const matchId = matchRoute?.[1];
      if (matchRoute && matchId) {
        const id = matchId;
        const rest = matchRoute[2] ?? "";
        const match = getMatch(id);
        if (!match) return json(res, 404, { error: "no such match" });

        if (rest === "" && req.method === "GET") return json(res, 200, match.state);
        if (rest === "/events") return streamEvents(id, res);
        if (rest === "/abort" && req.method === "POST") {
          match.abort();
          return json(res, 202, { ok: true });
        }
        if (rest === "/teardown" && req.method === "POST") {
          await teardown(match);
          return json(res, 200, { ok: true });
        }
        if (rest === "/fork" && req.method === "POST") {
          const body = (await readBody(req)) as {
            checkpoint?: string;
            westModel?: string;
            eastModel?: string;
            westAllowForkTest?: boolean;
            eastAllowForkTest?: boolean;
          };
          const forked = await forkMatch(
            id,
            body.checkpoint,
            {
              westModel: body.westModel,
              eastModel: body.eastModel,
              westAllowForkTest: body.westAllowForkTest,
              eastAllowForkTest: body.eastAllowForkTest,
            },
            cfg,
          );
          return json(res, 201, { id: forked.match.state.id, from: forked.checkpointId });
        }
        if (rest === "/override" && req.method === "POST") {
          const body = (await readBody(req)) as { side?: string };
          const side: Side = body.side === "east" ? "east" : "west";
          const session = await createOverride(id, side);
          return json(res, 201, session);
        }
        const overrideExec = /^\/override\/([A-Za-z0-9-]+)\/exec$/.exec(rest);
        if (overrideExec?.[1] && req.method === "POST") {
          const body = (await readBody(req)) as { command?: string };
          const command = typeof body.command === "string" ? body.command.trim() : "";
          if (!command) return json(res, 400, { error: "command required" });
          const result = await execOverride(id, overrideExec[1], command);
          return json(res, 200, result);
        }
        return json(res, 404, { error: "unknown match route" });
      }

      if (req.method === "GET") return await serveStatic(url.pathname, res);
      return json(res, 405, { error: "method not allowed" });
    } catch (err) {
      return json(res, 500, { error: (err as Error).message });
    }
  });

  server.listen(cfg.port, () => {
    const mode = cfg.archilApiKey ? "archil" : "sim";
    console.log(`FORKBOMB war room on http://localhost:${cfg.port}  (mode: ${mode})`);
  });
}

const invokedDirectly = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) {
  void startServer();
}

export type { Side };
