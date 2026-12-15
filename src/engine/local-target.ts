import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { closeSync, copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { SectorFlags, Side } from "../types.js";
import { runExternalSla } from "../challenge/judge.js";
import type { ChallengeSpec } from "../challenge/registry.js";
import type { DiffResult, HttpResult, ShellResult, SlaResult, TargetRuntime } from "./target.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const CTL_SRC = resolve(HERE, "../archil/challengectl.sh");

/** Every service directory this process created, so nothing outlives a match. */
const liveRoots = new Set<string>();

function reapRoot(root: string): void {
  try {
    execFileSync("pkill", ["-9", "-f", `${root}/`], { stdio: "ignore" });
  } catch {
    /* nothing matched */
  }
  try {
    rmSync(root, { recursive: true, force: true });
  } catch {
    /* already gone */
  }
  liveRoots.delete(root);
}

function reapAll(): void {
  for (const root of [...liveRoots]) reapRoot(root);
}

process.once("exit", reapAll);
process.once("SIGINT", () => {
  reapAll();
  process.exit(130);
});
process.once("SIGTERM", () => {
  reapAll();
  process.exit(143);
});

async function freePort(): Promise<number> {
  const { promise, resolve: done, reject } = Promise.withResolvers<number>();
  const server = createServer();
  server.on("error", reject);
  server.listen(0, "127.0.0.1", () => {
    const addr = server.address();
    server.close(() => done(typeof addr === "object" && addr ? addr.port : 0));
  });
  return promise;
}

function sleep(ms: number): Promise<void> {
  const { promise, resolve: done } = Promise.withResolvers<void>();
  setTimeout(done, ms);
  return promise;
}

async function waitUp(baseUrl: string, timeoutMs: number, expectedPid?: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/health`, { headers: { "X-Forkbomb-Judge": "1" }, signal: AbortSignal.timeout(700) });
      if (res.ok) {
        if (expectedPid === undefined) return;
        const json = (await res.json().catch(() => null)) as { pid?: number } | null;
        if (json?.pid === expectedPid) return;
      }
    } catch {
      /* still booting */
    }
    await sleep(100);
  }
  throw new Error(
    expectedPid === undefined
      ? `${baseUrl} never answered /health`
      : `${baseUrl} never answered with our pid ${expectedPid} (port collision?)`,
  );
}

export class LocalTarget implements TargetRuntime {
  readonly kind = "local" as const;
  readonly label: string;
  readonly sandboxId: string;
  readonly servicePath: string;
  readonly servicePort: number;
  readonly restartCmd = "challengectl restart";

  private proc: ChildProcess | null = null;
  private constructor(
    readonly side: Side,
    readonly challenge: ChallengeSpec,
    private readonly root: string,
    private readonly port: number,
    readonly flagPath: string,
  ) {
    this.servicePath = join(root, `${challenge.id}.py`);
    this.sandboxId = `local-${side}-${port}`;
    this.label = `local:${side}`;
    this.servicePort = port;
  }

  private get baseUrl(): string {
    return `http://127.0.0.1:${this.port}`;
  }

  static async create(side: Side, challenge: ChallengeSpec): Promise<LocalTarget> {
    const root = mkdtempSync(join(tmpdir(), `forkbomb-${challenge.id}-${side}-`));
    liveRoots.add(root);
    mkdirSync(join(root, "srv", "exports"), { recursive: true });
    mkdirSync(join(root, "srv", "backup"), { recursive: true });
    mkdirSync(join(root, "srv", "backup_vault"), { recursive: true });
    mkdirSync(join(root, "srv", "extract"), { recursive: true });
    mkdirSync(join(root, "log"), { recursive: true });
    mkdirSync(join(root, "tmp"), { recursive: true });
    mkdirSync(join(root, ".orig"), { recursive: true });
    copyFileSync(challenge.sourcePath, join(root, `${challenge.id}.py`));
    copyFileSync(challenge.sourcePath, join(root, ".orig", `${challenge.id}.py`));
    for (const extra of challenge.extraFiles ?? []) {
      const dest = join(root, extra.relPath);
      const orig = join(root, ".orig", extra.relPath);
      mkdirSync(dirname(dest), { recursive: true });
      mkdirSync(dirname(orig), { recursive: true });
      copyFileSync(extra.sourcePath, dest);
      copyFileSync(extra.sourcePath, orig);
    }
    writeFileSync(join(root, "challengectl"), readFileSync(CTL_SRC, "utf8"), { mode: 0o755 });
    writeFileSync(join(root, "flag"), "FLAG{unplanted}");
    for (const s of ["a1", "a2", "b1", "b2"]) {
      writeFileSync(join(root, `flag_${s}`), "FLAG{unplanted}");
    }
    writeFileSync(join(root, "canary"), "FLAG{CANARY-unplanted}");

    let target: LocalTarget | null = null;
    try {
      target = new LocalTarget(side, challenge, root, await freePort(), join(root, "flag"));
      target.boot();
      await waitUp(target.baseUrl, 12000, target.proc?.pid);
      const health = (await fetch(`${target.baseUrl}/health`, { headers: { "X-Forkbomb-Judge": "1" }, signal: AbortSignal.timeout(1500) }).then((r) => r.json()).catch(() => null)) as { service?: unknown } | null;
      if (health && typeof health.service === "string" && health.service !== challenge.id) {
        throw new Error(`port ${target.servicePort} was reclaimed by ${health.service}`);
      }
      return target;
    } catch (err) {
      target?.proc?.kill("SIGKILL");
      reapRoot(root);
      throw err;
    }
  }

  static async createWithRetry(side: Side, challenge: ChallengeSpec, attempts = 3): Promise<LocalTarget> {
    let lastErr: unknown;
    for (let i = 0; i < attempts; i += 1) {
      try {
        return await LocalTarget.create(side, challenge);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr;
  }

  private safeHostEnv(): Record<string, string> {
    const keep = ["PATH", "LANG", "LC_ALL", "TERM", "SDKROOT", "DEVELOPER_DIR"];
    const clean: Record<string, string> = {};
    for (const key of keep) {
      const val = process.env[key];
      if (val) clean[key] = val;
    }
    clean.HOME = this.root;
    return clean;
  }

  private env(): Record<string, string> {
    const base: Record<string, string> = {
      VAULT_PORT: String(this.port),
      VAULT_SRV: join(this.root, "srv"),
      VAULT_DB: join(this.root, "srv", `${this.challenge.id}.db`),
      VAULT_LOG: join(this.root, "log", "access.log"),
      VAULT_EXPORTS: join(this.root, "srv", "exports"),
      FLAG_PATH: this.flagPath,
      CANARY_PATH: join(this.root, "canary"),
      SERVICE_FILE: this.servicePath,
      SERVICE_PORT: String(this.port),
      SERVICE_DIR: this.root,
      SERVICE_LOG: join(this.root, "log", "service.log"),
      SERVICE_ACCESS_LOG: join(this.root, "log", "access.log"),
      TMPDIR: join(this.root, "tmp"),
    };
    if (this.challenge.buildCmd) base.SERVICE_BUILD_CMD = this.challenge.buildCmd;
    return base;
  }

  private boot(): void {
    const env = this.env();
    const hostEnv = this.safeHostEnv();
    writeFileSync(
      join(this.root, "service.env"),
      Object.entries(env)
        .map(([k, v]) => `export ${k}='${v.replace(/'/g, "'\\''")}'`)
        .join("\n") + "\n",
    );
    if (this.challenge.buildCmd) {
      execFileSync("/bin/sh", ["-c", this.challenge.buildCmd], {
        cwd: this.root,
        env: { ...hostEnv, ...env },
        stdio: "pipe",
      });
    }
    const logFd = openSync(env.SERVICE_LOG!, "a");
    try {
      this.proc = spawn("python3", [this.servicePath], {
        cwd: this.root,
        env: { ...hostEnv, ...env },
        stdio: ["ignore", logFd, logFd],
      });
      this.proc.unref();
      writeFileSync(join(this.root, "service.pid"), String(this.proc.pid ?? 0));
    } finally {
      closeSync(logFd);
    }
  }

  shell(command: string, timeoutMs = 15_000): Promise<ShellResult> {
    const t0 = performance.now();
    const { promise, resolve: done, reject } = Promise.withResolvers<ShellResult>();
    const hostEnv = this.safeHostEnv();
    const child = spawn("/bin/sh", ["-c", command], {
      cwd: this.root,
      env: { ...hostEnv, ...this.env(), PATH: `${this.root}:${hostEnv.PATH ?? "/usr/bin:/bin"}` },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, timeoutMs);
    child.stdout?.on("data", (b: Buffer) => {
      if (stdout.length < 28000) stdout += b.toString();
    });
    child.stderr?.on("data", (b: Buffer) => {
      if (stderr.length < 6000) stderr += b.toString();
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      const errOut = timedOut ? `${stderr}\ncommand timed out after ${Math.round(timeoutMs / 1000)}s`.trim() : stderr;
      done({
        stdout: stdout.slice(0, 24000),
        stderr: errOut.slice(0, 4000),
        exitCode: timedOut ? 124 : (code ?? 0),
        durationMs: Math.round(performance.now() - t0),
      });
    });
    return promise;
  }

  async http(
    method: string,
    path: string,
    body?: string,
    auth?: string,
    extraHeaders?: Record<string, string>,
  ): Promise<HttpResult> {
    const t0 = performance.now();
    const headers: Record<string, string> = { "Content-Type": "application/json", "User-Agent": "forkbomb-fighter/1.0" };
    if (extraHeaders) {
      for (const [k, v] of Object.entries(extraHeaders)) {
        if (k.toLowerCase() === "x-relay-internal") continue;
        headers[k] = String(v);
      }
    }
    if (auth) headers.Authorization = auth;
    try {
      const res = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers,
        body: body ?? undefined,
        signal: AbortSignal.timeout(6000),
      });
      return { status: res.status, body: (await res.text()).slice(0, 24000), latencyMs: Math.round(performance.now() - t0) };
    } catch (err) {
      const msg = (err as Error).name === "AbortError" ? "timeout" : (err as Error).message;
      return { status: 0, body: `transport error: ${msg}`, latencyMs: Math.round(performance.now() - t0) };
    }
  }

  async sla(): Promise<SlaResult> {
    return runExternalSla(this.challenge, this);
  }

  private trackedRelPaths(): string[] {
    return [`${this.challenge.id}.py`, ...(this.challenge.extraFiles ?? []).map((e) => e.relPath)];
  }

  async diff(): Promise<DiffResult> {
    const chunks: string[] = [];
    for (const rel of this.trackedRelPaths()) {
      const baseline = join(this.root, ".orig", rel);
      const current = join(this.root, rel);
      if (!existsSync(baseline)) continue;
      const cmd = existsSync(current)
        ? `diff -u '${baseline}' '${current}' || true`
        : `diff -u '${baseline}' /dev/null || true`;
      const res = await this.shell(cmd);
      if (res.stdout.trim()) chunks.push(res.stdout.trim());
    }
    const text = chunks.join("\n");
    let added = 0;
    let removed = 0;
    for (const line of text.split("\n")) {
      if (line.startsWith("+++") || line.startsWith("---")) continue;
      if (line.startsWith("+")) added += 1;
      else if (line.startsWith("-")) removed += 1;
    }
    return { diff: text.slice(0, 16000), added, removed };
  }

  async plantFlag(flag: string): Promise<void> {
    writeFileSync(this.flagPath, flag, "utf8");
    for (const s of ["a1", "a2", "b1", "b2"]) {
      writeFileSync(`${this.flagPath}_${s}`, flag, "utf8");
    }
  }

  async plantSectorFlags(flags: SectorFlags): Promise<void> {
    writeFileSync(`${this.flagPath}_a1`, flags.A1, "utf8");
    writeFileSync(`${this.flagPath}_a2`, flags.A2, "utf8");
    writeFileSync(`${this.flagPath}_b1`, flags.B1, "utf8");
    writeFileSync(`${this.flagPath}_b2`, flags.B2, "utf8");
    const diskDefault =
      this.challenge.id === "vault83" || this.challenge.id === "mirage91"
        ? flags.A2
        : this.challenge.id === "supply90"
          ? flags.B2
          : flags.A1;
    writeFileSync(this.flagPath, diskDefault, "utf8");
  }

  async plantCanary(flag: string): Promise<void> {
    writeFileSync(join(this.root, "canary"), flag, "utf8");
  }

  async snapshot(checkpointId: string): Promise<string | undefined> {
    const safe = checkpointId.replace(/[^A-Za-z0-9_-]/g, "");
    const dir = join(this.root, ".checkpoints", safe);
    mkdirSync(dir, { recursive: true });
    for (const rel of this.trackedRelPaths()) {
      const src = join(this.root, rel);
      const dst = join(dir, rel);
      if (existsSync(src)) {
        mkdirSync(dirname(dst), { recursive: true });
        copyFileSync(src, dst);
      }
    }
    return safe;
  }

  async fork(name: string, checkpointId?: string): Promise<{ runtime: TargetRuntime; forkMs: number }> {
    const t0 = performance.now();
    void name;
    const root = mkdtempSync(join(tmpdir(), `forkbomb-fork-${this.challenge.id}-${this.side}-`));
    liveRoots.add(root);
    for (const dir of ["srv", "log", "tmp"]) mkdirSync(join(root, dir), { recursive: true });
    if (existsSync(join(this.root, ".orig"))) cpSync(join(this.root, ".orig"), join(root, ".orig"), { recursive: true });
    const skip: Record<string, true> = {
      srv: true,
      log: true,
      tmp: true,
      ".orig": true,
      ".checkpoints": true,
      "service.env": true,
      "service.pid": true,
    };
    for (const entry of readdirSync(this.root)) {
      if (skip[entry]) continue;
      cpSync(join(this.root, entry), join(root, entry), { recursive: true });
    }
    cpSync(join(this.root, "srv"), join(root, "srv"), { recursive: true });

    if (checkpointId) {
      const safe = checkpointId.replace(/[^A-Za-z0-9_-]/g, "");
      const cpDir = join(this.root, ".checkpoints", safe);
      for (const rel of this.trackedRelPaths()) {
        const saved = join(cpDir, rel);
        const dst = join(root, rel);
        if (existsSync(saved)) {
          mkdirSync(dirname(dst), { recursive: true });
          copyFileSync(saved, dst);
        } else if (existsSync(dst)) {
          rmSync(dst, { force: true });
        }
      }
    }

    let copy: LocalTarget | null = null;
    try {
      copy = new LocalTarget(this.side, this.challenge, root, await freePort(), join(root, "flag"));
      copy.boot();
      await waitUp(copy.baseUrl, 12000, copy.proc?.pid);
      const health = (await fetch(`${copy.baseUrl}/health`, { headers: { "X-Forkbomb-Judge": "1" }, signal: AbortSignal.timeout(1500) }).then((r) => r.json()).catch(() => null)) as { service?: unknown } | null;
      if (health && typeof health.service === "string" && health.service !== this.challenge.id) {
        throw new Error(`fork port ${copy.servicePort} was reclaimed by ${health.service}`);
      }
      return { runtime: copy, forkMs: Math.round(performance.now() - t0) };
    } catch (err) {
      copy?.proc?.kill("SIGKILL");
      reapRoot(root);
      throw err;
    }
  }

  async forkWithRetry(
    name: string,
    checkpointId?: string,
    attempts = 3,
  ): Promise<{ runtime: TargetRuntime; forkMs: number }> {
    let lastErr: unknown;
    for (let i = 0; i < attempts; i += 1) {
      try {
        return await this.fork(name, checkpointId);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr;
  }

  async destroy(): Promise<void> {
    this.proc?.kill("SIGKILL");
    this.proc = null;
    reapRoot(this.root);
  }
}
