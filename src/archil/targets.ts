import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Archil, ArchilError } from "disk";
import type { Sandbox } from "disk";
import type { ArchilTelemetry, ChallengeId, Side } from "../types.js";
import { CHALLENGES, type ChallengeSpec, resolveChallenge } from "../challenge/registry.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const CTL_SRC = resolve(HERE, "./challengectl.sh");

export const SERVICE_PORT = 8080;

export interface ArchilContext {
  client: Archil;
  region: string;
  telemetry: ArchilTelemetry;
  logOp(op: string, target: string, durationMs: number, detail: string): void;
}

export function createArchilContext(apiKey: string, region: string): ArchilContext {
  const client = new Archil({ apiKey, region, timeout: 120 });
  const telemetry: ArchilTelemetry = {
    mode: "archil",
    region,
    templateSandboxId: null,
    archiveDiskId: null,
    liveSandboxes: 0,
    totalForks: 0,
    lastForkMs: null,
    egressPolicy: "default: deny",
    estimatedCostUsd: 0,
    ops: [],
  };
  return {
    client,
    region,
    telemetry,
    logOp(op, target, durationMs, detail) {
      telemetry.ops.unshift({
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        timestamp: Date.now(),
        op,
        target,
        durationMs,
        detail,
      });
      if (telemetry.ops.length > 80) telemetry.ops.length = 80;
    },
  };
}

export async function timed<T>(ctx: ArchilContext, op: string, target: string, fn: () => Promise<T>): Promise<T> {
  const t0 = performance.now();
  try {
    const out = await fn();
    ctx.logOp(op, target, Math.round((performance.now() - t0) * 10) / 10, "ok");
    return out;
  } catch (err) {
    ctx.logOp(op, target, Math.round((performance.now() - t0) * 10) / 10, `fail: ${(err as Error).message.slice(0, 140)}`);
    throw err;
  }
}

export interface ProvisionOptions {
  name: string;
  challenge: ChallengeSpec;
  labels?: Record<string, string>;
  vcpu?: number;
  memoryMiB?: number;
}

/**
 * Boots one challenge microVM. Port 8080 is never listed in `ports`, so the
 * private port token is enforced, and egress is denied unless the account is
 * on Free (which rejects custom policies with a specific code).
 */
export async function provisionTarget(ctx: ArchilContext, opts: ProvisionOptions): Promise<Sandbox> {
  const baseReq = {
    name: opts.name,
    baseImage: "python:3.13",
    vcpuCount: opts.vcpu ?? 2,
    memSizeMiB: opts.memoryMiB ?? 4096,
    idleTtlSeconds: 0,
    maxTtlSeconds: 1800,
    labels: { ...(opts.labels ?? {}), challenge: opts.challenge.id },
  };

  let sandbox: Sandbox;
  try {
    sandbox = await timed(ctx, "sandbox.create", opts.name, () =>
      ctx.client.sandboxes.create({ ...baseReq, network: { egress: { default: "deny" } } }),
    );
    ctx.telemetry.egressPolicy = "default: deny";
  } catch (err) {
    if (err instanceof ArchilError && err.code === "sandbox_network_plan_required") {
      sandbox = await timed(ctx, "sandbox.create", opts.name, () => ctx.client.sandboxes.create(baseReq));
      ctx.telemetry.egressPolicy = "managed allowlist (free plan)";
    } else {
      throw err;
    }
  }

  const source = readFileSync(opts.challenge.sourcePath, "utf8");
  const ctl = readFileSync(CTL_SRC, "utf8");
  const file = `/srv/${opts.challenge.id}.py`;
  const envLines = [
    `export SERVICE_FILE='${file}'`,
    `export SERVICE_PORT='${SERVICE_PORT}'`,
    "export SERVICE_DIR='/srv'",
    "export SERVICE_LOG='/var/log/vault83/stdout.log'",
    "export SERVICE_ACCESS_LOG='/var/log/vault83/access.log'",
    "export FLAG_PATH='/flag'",
    "export CANARY_PATH='/canary'",
    `export VAULT_PORT='${SERVICE_PORT}'`,
    "export VAULT_SRV='/srv'",
    `export VAULT_DB='/srv/${opts.challenge.id}.db'`,
    "export VAULT_LOG='/var/log/vault83/access.log'",
    "export VAULT_EXPORTS='/srv/exports'",
  ];
  if (opts.challenge.buildCmd) {
    envLines.push(`export SERVICE_BUILD_CMD='${opts.challenge.buildCmd.replace(/'/g, "'\\''")}'`);
  }
  const envFile = envLines.join("\n") + "\n";
  await timed(ctx, "files.upload", `${opts.name}:${file}`, () =>
    sandbox.files.uploadFile(new TextEncoder().encode(source), file, { mode: 0o755 }),
  );
  await sandbox.files.uploadFile(new TextEncoder().encode(ctl), "/usr/local/bin/challengectl", { mode: 0o755 });
  await sandbox.files.uploadFile(new TextEncoder().encode(envFile), "/srv/service.env", { mode: 0o644 });
  await sandbox.exec("mkdir -p /srv/.orig /srv/extract /var/log/vault83 /var/run && touch /flag /flag_a1 /flag_a2 /flag_b1 /flag_b2 && cp " + file + " /srv/.orig/" + opts.challenge.id + ".py");
  for (const extra of opts.challenge.extraFiles ?? []) {
    const data = readFileSync(extra.sourcePath);
    const remote = `/srv/${extra.relPath}`;
    const remoteOrig = `/srv/.orig/${extra.relPath}`;
    await sandbox.exec(`mkdir -p "$(dirname '${remote}')" "$(dirname '${remoteOrig}')"`);
    await sandbox.files.uploadFile(new Uint8Array(data), remote, { mode: extra.mode ?? 0o644 });
    await sandbox.files.uploadFile(new Uint8Array(data), remoteOrig, { mode: extra.mode ?? 0o644 });
  }
  return sandbox;
}

export async function startService(ctx: ArchilContext, sandbox: Sandbox, challenge: ChallengeSpec): Promise<void> {
  const file = `/srv/${challenge.id}.py`;
  const res = await timed(ctx, "exec", `${sandbox.name}:start`, () =>
    sandbox.exec(
      [
        `export SERVICE_FILE=${file}`,
        `export SERVICE_PORT=${SERVICE_PORT}`,
        `export SERVICE_DIR=/srv`,
        `export SERVICE_LOG=/var/log/vault83/stdout.log`,
        `export SERVICE_ACCESS_LOG=/var/log/vault83/access.log`,
        `export FLAG_PATH=/flag`,
        "challengectl restart",
      ].join(" && "),
    ),
  );
  if ((res.exitCode ?? 0) !== 0) {
    throw new Error(`startService(${sandbox.name}) exited ${res.exitCode}: ${(res.stderr || res.stdout).slice(0, 400)}`);
  }
}

export async function openTarget(
  ctx: ArchilContext,
  side: Side,
  sandbox: Sandbox,
): Promise<{ side: Side; sandbox: Sandbox; hostname: string; token: string; baseUrl: string }> {
  const granted = await timed(ctx, "createPortToken", `${sandbox.name}:${SERVICE_PORT}`, () =>
    sandbox.createPortToken(SERVICE_PORT, { ttl: "2h" }),
  );
  return {
    side,
    sandbox,
    hostname: granted.hostname,
    token: granted.token,
    baseUrl: `https://${granted.hostname}`,
  };
}

export interface ProbeResult {
  status: number;
  body: string;
  latencyMs: number;
}

/** The only path into a target: a private port token, never a public port. */
export async function probe(
  target: { baseUrl: string; token: string },
  path: string,
  init: { method?: string; body?: string; timeoutMs?: number; auth?: string; headers?: Record<string, string> } = {},
): Promise<ProbeResult> {
  const t0 = performance.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), init.timeoutMs ?? 5000);
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "User-Agent": "forkbomb-arena/1.0",
  };
  if (init.headers) {
    for (const [k, v] of Object.entries(init.headers)) {
      const lower = k.toLowerCase();
      if (lower === "x-archil-token" || lower === "x-relay-internal") continue;
      headers[k] = String(v);
    }
  }
  headers["X-Archil-Token"] = target.token;
  if (init.auth) headers.Authorization = init.auth;
  try {
    const res = await fetch(`${target.baseUrl}${path}`, {
      method: init.method ?? "GET",
      headers,
      body: init.body,
      signal: controller.signal,
    });
    return { status: res.status, body: await res.text(), latencyMs: Math.round(performance.now() - t0) };
  } catch (err) {
    const msg = (err as Error).name === "AbortError" ? "timeout" : (err as Error).message;
    return { status: 0, body: `transport error: ${msg}`, latencyMs: Math.round(performance.now() - t0) };
  } finally {
    clearTimeout(timer);
  }
}

/** Archil refuses to delete a running or paused sandbox, so stop first. */
export async function destroy(sandbox: Sandbox | null, ctx?: ArchilContext): Promise<void> {
  if (!sandbox) return;
  try {
    if (sandbox.status !== "stopped" && sandbox.status !== "exited" && sandbox.status !== "failed") {
      await sandbox.stop().catch(() => undefined);
    }
    await sandbox.delete();
    if (ctx) ctx.telemetry.liveSandboxes = Math.max(0, ctx.telemetry.liveSandboxes - 1);
  } catch {
    /* already deleted, or a parent waiting on child forks */
  }
}

export function challengeFor(id?: ChallengeId | string): ChallengeSpec {
  return resolveChallenge(typeof id === "string" ? id : undefined);
}

export { CHALLENGES };
