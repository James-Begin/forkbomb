import { getConfig } from "../config.js";
import { createArchilContext, destroy } from "./targets.js";
import { ArchilTarget, type ProvisionedPair } from "../engine/archil-target.js";
import { probeAllExploits } from "../challenge/judge.js";
import { CHALLENGE_LIST, resolveChallenge } from "../challenge/registry.js";
import { PATCHES } from "../agents/scripted.js";
import { makeSectorFlags } from "../engine/scoring.js";

async function main(): Promise<void> {
  const cfg = getConfig();
  if (!cfg.archilApiKey) {
    console.error("ARCHIL_API_KEY is not set. Add it to .env and re-run `npm run smoke`.");
    process.exit(1);
  }

  const requested = process.argv[2];
  const specs = requested ? [resolveChallenge(requested)] : CHALLENGE_LIST;
  const ctx = createArchilContext(cfg.archilApiKey, cfg.archilRegion);

  for (const spec of specs) {
    const tag = `${spec.id}-${Date.now().toString(36)}`;
    console.log(`\n=== smoke: ${spec.name} (region=${cfg.archilRegion}) ===`);
    let pair: ProvisionedPair | null = null;
    try {
      pair = await ArchilTarget.provisionPair(ctx, tag, spec);
      console.log(`template=${pair.template.id} egress=${ctx.telemetry.egressPolicy}`);
      console.log(`west=${pair.west.sandboxId} east=${pair.east.sandboxId} lastForkMs=${ctx.telemetry.lastForkMs}`);

      const egress = await pair.west.shell("curl -fsS -m 3 https://example.com >/dev/null && echo ALLOWED || echo BLOCKED");
      console.log(`egress check (example.com): ${egress.stdout.trim().split("\n").pop()}`);

      const unauth = await fetch(`https://${pair.west.hostname}/health`, { headers: { Connection: "close" }, signal: AbortSignal.timeout(5000) }).catch(() => null);
      console.log(`unauthenticated port status (expect 401): ${unauth ? unauth.status : "transport error"}`);

      const flags = makeSectorFlags("west", 1);
      await pair.west.plantSectorFlags(flags);
      const sla = await pair.west.sla();
      const exploits = await probeAllExploits(spec, {
        runtime: pair.west,
        expectedFlag: flags.A1,
        expectedFlags: flags,
        servicePort: pair.west.servicePort,
      });
      console.log("initial sla:", JSON.stringify(sla.sectors), "ok=", sla.ok);
      console.log("initial exploits (expect all true):", JSON.stringify(exploits));
      if (!sla.ok) throw new Error(`${spec.id}: initial SLA failed (${JSON.stringify(sla.sectors)})`);
      if (!Object.values(exploits).every(Boolean)) {
        throw new Error(`${spec.id}: initial per-sector exploits incomplete (${JSON.stringify(exploits)})`);
      }

      const patchByPool: Record<string, { patch: string; sector: "A1" | "A2" | "B1" | "B2" }> = {
        vault83: { patch: PATCHES.vault83.exportGuard, sector: "A2" },
        relay84: { patch: PATCHES.relay84.backupGuard, sector: "B2" },
        ledger85: { patch: PATCHES.ledger85.idorGuard, sector: "A2" },
        cipher86: { patch: PATCHES.cipher86.A1, sector: "A1" },
        parser87: { patch: PATCHES.parser87.A1, sector: "A1" },
        state88: { patch: PATCHES.state88.A1, sector: "A1" },
        syscall89: { patch: PATCHES.syscall89.A1, sector: "A1" },
        supply90: { patch: PATCHES.supply90.A1, sector: "A1" },
        mirage91: { patch: PATCHES.mirage91.A1, sector: "A1" },
        rootkit92: { patch: PATCHES.rootkit92.A1, sector: "A1" },
      };
      const chosen = patchByPool[spec.id] ?? { patch: PATCHES.vault83.exportGuard, sector: "A2" as const };
      const patch = chosen.patch;
      const sector = chosen.sector;
      const shadow = await pair.west.fork(`forkbomb-smoke-${spec.id}-${tag}`);
      try {
        const patchRes = await shadow.runtime.shell(patch);
        if (patchRes.exitCode !== 0) {
          throw new Error(`${spec.id}: shadow patch failed (exit ${patchRes.exitCode}): ${patchRes.stderr || patchRes.stdout}`);
        }
        const cloneSla = await shadow.runtime.sla();
        const cloneExploits = await probeAllExploits(spec, {
          runtime: shadow.runtime,
          expectedFlag: flags.A1,
          expectedFlags: flags,
          servicePort: shadow.runtime.servicePort,
        });
        console.log(`shadow forkMs=${shadow.forkMs} cloneSla=${cloneSla.ok} patchedSectorStillVuln=${cloneExploits[sector]}`);
        if (!cloneSla.ok || cloneExploits[sector]) {
          throw new Error(`${spec.id}: shadow fork verification failed (sla=${cloneSla.ok} vuln=${cloneExploits[sector]})`);
        }
      } finally {
        await shadow.runtime.destroy();
      }

      const prodExploits = await probeAllExploits(spec, {
        runtime: pair.west,
        expectedFlag: flags.A1,
        expectedFlags: flags,
        servicePort: pair.west.servicePort,
      });
      console.log(`prod ${sector} still vulnerable (expect true): ${prodExploits[sector]}`);
      if (!prodExploits[sector]) {
        throw new Error(`${spec.id}: shadow patch leaked onto prod VM!`);
      }
    } finally {
      if (pair) {
        await pair.west.destroy();
        await pair.east.destroy();
        await destroy(pair.template, ctx);
      }
      console.log(`cleaned up; total forks=${ctx.telemetry.totalForks} live=${ctx.telemetry.liveSandboxes}`);
    }
  }
}

void main().catch((err) => {
  console.error("smoke failed:", err);
  process.exit(1);
});
