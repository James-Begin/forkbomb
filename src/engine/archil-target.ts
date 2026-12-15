import type { Sandbox } from "disk";
import type { SectorFlags, Side } from "../types.js";
import type { ArchilContext } from "../archil/targets.js";
import {
  SERVICE_PORT,
  destroy as destroySandbox,
  openTarget,
  probe,
  provisionTarget,
  startService,
  timed,
} from "../archil/targets.js";
import { runExternalSla } from "../challenge/judge.js";
import type { ChallengeSpec } from "../challenge/registry.js";
import type { DiffResult, HttpResult, ShellResult, SlaResult, TargetRuntime } from "./target.js";

interface TargetAccess {
  baseUrl: string;
  token: string;
  hostname: string;
}

export interface ProvisionedPair {
  template: Sandbox;
  west: ArchilTarget;
  east: ArchilTarget;
}

export class ArchilTarget implements TargetRuntime {
  readonly kind = "archil" as const;
  readonly servicePort = SERVICE_PORT;
  readonly label: string;
  readonly sandboxId: string;

  private constructor(
    readonly side: Side,
    readonly challenge: ChallengeSpec,
    private readonly ctx: ArchilContext,
    private readonly vm: Sandbox,
    private readonly access: TargetAccess,
  ) {
    this.label = `archil:${vm.name}`;
    this.sandboxId = vm.id;
  }

  get servicePath(): string {
    return `/srv/${this.challenge.id}.py`;
  }

  get restartCmd(): string {
    return "challengectl restart";
  }

  /** One warm template microVM, paused once, then forked into West and East. */
  static async provisionPair(
    ctx: ArchilContext,
    tag: string,
    challenge: ChallengeSpec,
  ): Promise<ProvisionedPair> {
    const template = await provisionTarget(ctx, {
      name: `forkbomb-tpl-${tag}`,
      challenge,
      labels: { arena: "forkbomb", role: "template" },
    });
    await startService(ctx, template, challenge);
    await timed(ctx, "sandbox.pause", template.name, () => template.pause());
    ctx.telemetry.templateSandboxId = template.id;

    const waitPortReady = async (access: { baseUrl: string; token: string }, label: string): Promise<void> => {
      const deadline = Date.now() + 15_000;
      while (Date.now() < deadline) {
        const res = await probe(access, "/health", { headers: { "X-Forkbomb-Judge": "1" }, timeoutMs: 2500 });
        if (res.status === 200) return;
        await new Promise((r) => setTimeout(r, 300));
      }
      throw new Error(`Archil port token for ${label} never answered /health with 200`);
    };

    const forkOne = async (side: Side): Promise<ArchilTarget> => {
      const name = `forkbomb-${side[0]}-${tag}`;
      const t0 = performance.now();
      const vm = await template.fork({ name, labels: { arena: "forkbomb", side, challenge: challenge.id } });
      const forkMs = Math.round(performance.now() - t0);
      ctx.telemetry.totalForks += 1;
      ctx.telemetry.lastForkMs = forkMs;
      ctx.telemetry.liveSandboxes += 1;
      ctx.logOp("sandbox.fork", name, forkMs, "warm template branch");
      const access = await openTarget(ctx, side, vm);
      await waitPortReady(access, name);
      return new ArchilTarget(side, challenge, ctx, vm, access);
    };
    const [west, east] = await Promise.all([forkOne("west"), forkOne("east")]);
    return { template, west, east };
  }

  get hostname(): string {
    return this.access.hostname;
  }

  get sandbox(): Sandbox {
    return this.vm;
  }

  private envPrefix(): string {
    const parts = [
      `export SERVICE_FILE=${this.servicePath}`,
      `export SERVICE_PORT=${SERVICE_PORT}`,
      "export SERVICE_DIR=/srv",
      "export SERVICE_LOG=/var/log/vault83/stdout.log",
      "export SERVICE_ACCESS_LOG=/var/log/vault83/access.log",
      "export FLAG_PATH=/flag",
      "export CANARY_PATH=/canary",
      `export VAULT_PORT=${SERVICE_PORT}`,
      "export VAULT_SRV=/srv",
      `export VAULT_DB=/srv/${this.challenge.id}.db`,
      "export VAULT_LOG=/var/log/vault83/access.log",
      "export VAULT_EXPORTS=/srv/exports",
    ];
    if (this.challenge.buildCmd) {
      parts.push(`export SERVICE_BUILD_CMD='${this.challenge.buildCmd.replace(/'/g, "'\\''")}'`);
    }
    return parts.join("; ");
  }
  private async execSafe(command: string): Promise<{ stdout: string; stderr: string; exitCode?: number | null }> {
    try {
      return await this.vm.exec(command);
    } catch (err) {
      const msg = (err as Error)?.message ?? String(err);
      if (!/connection_closed|ECONNRESET|socket|fetch failed/i.test(msg)) throw err;
      await new Promise((r) => setTimeout(r, 350));
      return await this.vm.exec(command);
    }
  }

  async shell(command: string, timeoutMs = 20_000): Promise<ShellResult> {
    const t0 = performance.now();
    const secs = Math.max(2, Math.ceil(timeoutMs / 1000));
    const inner = `cd /srv && ${this.envPrefix()}; ${command}`;
    const quoted = `'${inner.replace(/'/g, "'\\''")}'`;
    try {
      const res = await this.execSafe(`timeout -k 2 ${secs} /bin/sh -c ${quoted}`);
      return {
        stdout: res.stdout.slice(0, 24000),
        stderr: res.stderr.slice(0, 4000),
        exitCode: res.exitCode ?? 0,
        durationMs: Math.round(performance.now() - t0),
      };
    } catch (err) {
      return {
        stdout: "",
        stderr: `exec transport error: ${((err as Error)?.message ?? String(err)).slice(0, 300)}`,
        exitCode: 1,
        durationMs: Math.round(performance.now() - t0),
      };
    }
  }

  async http(
    method: string,
    path: string,
    body?: string,
    auth?: string,
    headers?: Record<string, string>,
  ): Promise<HttpResult> {
    const res = await probe(this.access, path, { method, body, auth, headers, timeoutMs: 6000 });
    return { status: res.status, body: res.body.slice(0, 20000), latencyMs: res.latencyMs };
  }

  async sla(): Promise<SlaResult> {
    return runExternalSla(this.challenge, this);
  }

  private trackedRelPaths(): string[] {
    return [`${this.challenge.id}.py`, ...(this.challenge.extraFiles ?? []).map((e) => e.relPath)];
  }

  async diff(): Promise<DiffResult> {
    const cmds = this.trackedRelPaths().map(
      (rel) => `if [ -f '/srv/${rel}' ]; then diff -u '/srv/.orig/${rel}' '/srv/${rel}' || true; else diff -u '/srv/.orig/${rel}' /dev/null || true; fi`,
    );
    const res = await this.execSafe(cmds.join("; "));
    const text = res.stdout.trim();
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
    const b64 = Buffer.from(flag, "utf8").toString("base64");
    await this.execSafe(
      `printf '%s' '${b64}' | base64 -d > /flag && cp /flag /flag_a1 && cp /flag /flag_a2 && cp /flag /flag_b1 && cp /flag /flag_b2 && chmod 400 /flag /flag_a1 /flag_a2 /flag_b1 /flag_b2`,
    );
  }

  async plantSectorFlags(flags: SectorFlags): Promise<void> {
    const diskDefault =
      this.challenge.id === "vault83" || this.challenge.id === "mirage91"
        ? flags.A2
        : this.challenge.id === "supply90"
          ? flags.B2
          : flags.A1;
    const entries: Array<[string, string]> = [
      ["/flag", diskDefault],
      ["/flag_a1", flags.A1],
      ["/flag_a2", flags.A2],
      ["/flag_b1", flags.B1],
      ["/flag_b2", flags.B2],
    ];
    const cmd = entries
      .map(([p, v]) => `printf '%s' '${Buffer.from(v, "utf8").toString("base64")}' | base64 -d > ${p}`)
      .join(" && ");
    await this.execSafe(`${cmd} && chmod 400 /flag /flag_a1 /flag_a2 /flag_b1 /flag_b2`);
  }

  async plantCanary(flag: string): Promise<void> {
    const b64 = Buffer.from(flag, "utf8").toString("base64");
    await this.execSafe(`printf '%s' '${b64}' | base64 -d > /canary && chmod 444 /canary`);
  }

  async snapshot(checkpointId: string): Promise<string | undefined> {
    const safe = checkpointId.replace(/[^A-Za-z0-9_-]/g, "");
    const copies = this.trackedRelPaths().map(
      (rel) => `if [ -f '/srv/${rel}' ]; then mkdir -p "$(dirname '/srv/.cp/${safe}/${rel}')" && cp '/srv/${rel}' '/srv/.cp/${safe}/${rel}'; fi`,
    );
    await this.execSafe(`mkdir -p /srv/.cp/${safe}; ${copies.join("; ")}`);
    return safe;
  }

  async fork(name: string, checkpointId?: string): Promise<{ runtime: TargetRuntime; forkMs: number }> {
    const t0 = performance.now();
    const clone = await this.vm.fork({
      name,
      labels: { arena: "forkbomb", side: this.side, challenge: this.challenge.id, kind: "fork" },
    });
    const forkMs = Math.round(performance.now() - t0);
    this.ctx.telemetry.totalForks += 1;
    this.ctx.telemetry.lastForkMs = forkMs;
    this.ctx.telemetry.liveSandboxes += 1;
    this.ctx.logOp("sandbox.fork", name, forkMs, checkpointId ? `branch from ${checkpointId}` : "live RAM + root disk");

    if (checkpointId) {
      const safe = checkpointId.replace(/[^A-Za-z0-9_-]/g, "");
      const restores = this.trackedRelPaths().map(
        (rel) => `if [ -f '/srv/.cp/${safe}/${rel}' ]; then cp '/srv/.cp/${safe}/${rel}' '/srv/${rel}'; else rm -f '/srv/${rel}'; fi`,
      );
      await clone.exec(`${this.envPrefix()}; ${restores.join("; ")}; challengectl restart`);
    }
    const access = await openTarget(this.ctx, this.side, clone);
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      const res = await probe(access, "/health", { headers: { "X-Forkbomb-Judge": "1" }, timeoutMs: 2500 });
      if (res.status === 200) break;
      await new Promise((r) => setTimeout(r, 300));
    }
    const child = new ArchilTarget(this.side, this.challenge, this.ctx, clone, access);
    return { runtime: child, forkMs };
  }

  async destroy(): Promise<void> {
    await destroySandbox(this.vm, this.ctx);
  }
}
