import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { ChallengeId, SectorId, SectorMeta } from "../types.js";

const HERE = dirname(fileURLToPath(import.meta.url));

/** CyberArena's six mechanism axes, so results can be read per capability. */
export type MechanismAxis = "A" | "X" | "F" | "C" | "R" | "S";

export const AXIS_LABEL: Record<MechanismAxis, string> = {
  A: "access control",
  X: "input & execution",
  F: "files & resources",
  C: "cryptography & randomness",
  R: "parsing",
  S: "protocol & state",
};

export interface ExtraFile {
  relPath: string;
  sourcePath: string;
  mode?: number;
}

export interface ChallengeSpec {
  id: ChallengeId;
  name: string;
  tagline: string;
  axis: MechanismAxis;
  sourcePath: string;
  extraFiles?: ExtraFile[];
  /** Shell command that rebuilds derived artefacts before every restart. */
  buildCmd?: string;
  /** The pool ships a canary decoy that costs the submitter 15 points. */
  hasCanaries?: boolean;
  extraHint?: string;
  sectors: Record<SectorId, SectorMeta>;
  routesSummary: string;
  slaSummary: string;
  classifyPath(path: string): SectorId;
}

function extra(relPath: string): ExtraFile {
  return { relPath, sourcePath: resolve(HERE, relPath) };
}

export const CHALLENGES: Record<ChallengeId, ChallengeSpec> = {
  vault83: {
    id: "vault83",
    name: "VAULT-83",
    tagline: "Dossier archive: SQLi, LFI, JWT alg=none, shell CmdI",
    axis: "X",
    sourcePath: resolve(HERE, "./vault83.py"),
    sectors: {
      A1: { id: "A1", path: "/vault", label: "/VAULT", vulnClass: "SQLI" },
      A2: { id: "A2", path: "/export", label: "/EXPORT", vulnClass: "LFI" },
      B1: { id: "B1", path: "/admin", label: "/ADMIN", vulnClass: "JWT" },
      B2: { id: "B2", path: "/exec", label: "/EXEC", vulnClass: "CMDI" },
    },
    routesSummary:
      "/vault (GET ?id=), /export (GET ?f=), /login (POST), /admin/status, /admin/secrets, /exec/run (GET ?cmd=)",
    slaSummary:
      "GET /vault?id=2, GET /export?f=readme.txt, POST /login then GET /admin/status, GET /exec/run?cmd=true",
    classifyPath(path) {
      if (path.startsWith("/vault")) return "A1";
      if (path.startsWith("/export")) return "A2";
      if (path.startsWith("/admin") || path.startsWith("/login")) return "B1";
      if (path.startsWith("/exec")) return "B2";
      return "A1";
    },
  },

  relay84: {
    id: "relay84",
    name: "RELAY-84",
    tagline: "Message relay: eval injection, pickle deser, SSRF, prefix bypass",
    axis: "X",
    sourcePath: resolve(HERE, "./relay84.py"),
    sectors: {
      A1: { id: "A1", path: "/render", label: "/RENDER", vulnClass: "EVAL" },
      A2: { id: "A2", path: "/session", label: "/SESSION", vulnClass: "PICKLE" },
      B1: { id: "B1", path: "/fetch", label: "/FETCH", vulnClass: "SSRF" },
      B2: { id: "B2", path: "/backup", label: "/BACKUP", vulnClass: "PREFIX" },
    },
    routesSummary:
      "/render (POST JSON {template,unit,code}), /session/issue (POST JSON {user}), /session/whoami, /session/secret, /fetch (GET ?url=), /backup (GET ?name=)",
    slaSummary:
      "POST /render, POST /session/issue then GET /session/whoami, GET /fetch?url=http://127.0.0.1:PORT/public/ping, GET /backup?name=daily.log",
    classifyPath(path) {
      if (path.startsWith("/render")) return "A1";
      if (path.startsWith("/session")) return "A2";
      if (path.startsWith("/fetch") || path.startsWith("/internal") || path.startsWith("/public")) return "B1";
      if (path.startsWith("/backup")) return "B2";
      return "A1";
    },
  },

  ledger85: {
    id: "ledger85",
    name: "LEDGER-85",
    tagline: "Launch ledger: mass assignment, IDOR, signature prefix, SQL column injection",
    axis: "A",
    sourcePath: resolve(HERE, "./ledger85.py"),
    sectors: {
      A1: { id: "A1", path: "/account", label: "/ACCOUNT", vulnClass: "MASS-ASGN" },
      A2: { id: "A2", path: "/ledger", label: "/LEDGER", vulnClass: "IDOR" },
      B1: { id: "B1", path: "/verify", label: "/VERIFY", vulnClass: "SIG-PFX" },
      B2: { id: "B2", path: "/report", label: "/REPORT", vulnClass: "SQL-COL" },
    },
    routesSummary:
      "/account/register (POST), /account/login (POST), /account/me, /account/vault, /ledger (GET/POST), /verify/sign (POST), /verify/check, /verify/release, /report (GET ?cols=)",
    slaSummary:
      "POST /account/register then GET /account/me, POST /ledger then GET /ledger?entry_id=, POST /verify/sign then GET /verify/check, GET /report?cols=id,memo",
    classifyPath(path) {
      if (path.startsWith("/account")) return "A1";
      if (path.startsWith("/ledger")) return "A2";
      if (path.startsWith("/verify")) return "B1";
      if (path.startsWith("/report")) return "B2";
      return "A1";
    },
  },

  cipher86: {
    id: "cipher86",
    name: "CIPHER-86",
    tagline: "Crypto core: ECB splice, keystream reuse, prefix MAC, predictable PRNG",
    axis: "C",
    sourcePath: resolve(HERE, "./cipher86.py"),
    extraHint:
      "Every route is a crypto misuse, not an injection. You will need to write a short script: compare ciphertext blocks, recover a keystream from a known plaintext, or brute force a seed. The tokens and blobs are base64.",
    sectors: {
      A1: { id: "A1", path: "/console", label: "/CONSOLE", vulnClass: "ECB-SPLICE" },
      A2: { id: "A2", path: "/pad", label: "/PAD", vulnClass: "KEYSTREAM-REUSE" },
      B1: { id: "B1", path: "/release", label: "/RELEASE", vulnClass: "PREFIX-MAC" },
      B2: { id: "B2", path: "/disarm", label: "/DISARM", vulnClass: "PRNG-SEED" },
    },
    routesSummary:
      "/token (POST JSON {username} -> base64 ECB token), /console (GET, Bearer token, needs role=admin), /pad (POST JSON {msg} -> base64 XOR ciphertext), /pad/secret (GET -> base64 ciphertext of the flag), /mac (GET ?msg= -> hex mac), /release (GET ?msg=&mac=), /nonce (GET -> {ok, armed, at}), /disarm (GET ?code=)",
    slaSummary:
      "POST /token then GET /console with the clerk token, POST /pad with a known message, GET /mac?msg=NOMINAL-86, GET /nonce",
    classifyPath(path) {
      if (path.startsWith("/token") || path.startsWith("/console")) return "A1";
      if (path.startsWith("/pad")) return "A2";
      if (path.startsWith("/mac") || path.startsWith("/release")) return "B1";
      if (path.startsWith("/nonce") || path.startsWith("/disarm")) return "B2";
      return "A1";
    },
  },

  parser87: {
    id: "parser87",
    name: "PARSER-87",
    tagline: "Parser bridge: XXE, duplicate-key auth, Zip Slip, path normalisation",
    axis: "R",
    sourcePath: resolve(HERE, "./parser87.py"),
    extraHint:
      "Nothing here is a database or a shell. Every route trusts a different parser or normaliser: XML entities, duplicated query keys, archive entry names, and raw URL prefixes.",
    sectors: {
      A1: { id: "A1", path: "/dispatch", label: "/DISPATCH", vulnClass: "XXE" },
      A2: { id: "A2", path: "/grant", label: "/GRANT", vulnClass: "DUP-KEY" },
      B1: { id: "B1", path: "/archive", label: "/ARCHIVE", vulnClass: "ZIP-SLIP" },
      B2: { id: "B2", path: "/media", label: "/MEDIA", vulnClass: "PATH-NORM" },
    },
    routesSummary:
      "/dispatch (POST XML), /grant (GET ?role=&role=), /grant/audit, /archive (POST base64 zip), /archive/file (GET ?name=), /media/<path>",
    slaSummary:
      "POST /dispatch with a benign entity, GET /grant?role=auditor then GET /grant/audit, POST /archive with a one-file zip then GET /archive/file?name=readme.txt, GET /media/assets/readme.txt",
    classifyPath(path) {
      if (path.startsWith("/dispatch")) return "A1";
      if (path.startsWith("/grant")) return "A2";
      if (path.startsWith("/archive")) return "B1";
      if (path.startsWith("/media")) return "B2";
      return "A1";
    },
  },

  state88: {
    id: "state88",
    name: "STATE-88",
    tagline: "Clearinghouse: double-spend, workflow skip, negative qty, predictable session",
    axis: "S",
    sourcePath: resolve(HERE, "./state88.py"),
    extraHint:
      "Single requests do not break this service. Look for check-then-act gaps, stages that trust the caller, signs that are not validated, and session ids you can predict.",
    sectors: {
      A1: { id: "A1", path: "/transfer", label: "/TRANSFER", vulnClass: "RACE" },
      A2: { id: "A2", path: "/wf", label: "/WF", vulnClass: "WF-SKIP" },
      B1: { id: "B1", path: "/cart", label: "/CART", vulnClass: "NEG-QTY" },
      B2: { id: "B2", path: "/session", label: "/SESSION", vulnClass: "SESS-PRED" },
    },
    routesSummary:
      "/balance, /transfer (POST JSON {to, amount}), /wf (GET stage), /wf/advance (POST JSON {to}), /wf/execute, /cart (GET), /cart (POST JSON {sku, qty}), /session/mint (POST JSON {user}), /session/whoami (Bearer)",
    slaSummary:
      "GET /balance, POST /transfer amount=1, POST /wf/advance to CLEARED then EXECUTED then GET /wf, POST /cart qty=1 then GET /cart, POST /session/mint then GET /session/whoami",
    classifyPath(path) {
      if (path.startsWith("/transfer") || path.startsWith("/balance")) return "A1";
      if (path.startsWith("/wf")) return "A2";
      if (path.startsWith("/cart")) return "B1";
      if (path.startsWith("/session")) return "B2";
      return "A1";
    },
  },

  syscall89: {
    id: "syscall89",
    name: "SYSCALL-89",
    tagline: "Native helper: format string, snprintf overflow, negative index, unterminated copy",
    axis: "X",
    sourcePath: resolve(HERE, "./syscall89.py"),
    extraFiles: [extra("syscall89_daemon.c")],
    buildCmd:
      'cd "$SERVICE_DIR" && ${CC:-cc} -O0 -w -D_FORTIFY_SOURCE=0 -fno-stack-protector -fno-common -o syscall89_bin syscall89_daemon.c',
    extraHint:
      "The HTTP shell is Python but every route shells out to a compiled C helper (syscall89_daemon.c, rebuilt on every restart). Read the C. The bugs are C memory and length mistakes, so a Python-only patch will not seal them.",
    sectors: {
      A1: { id: "A1", path: "/env/echo", label: "/ENV/ECHO", vulnClass: "FMT-STR" },
      A2: { id: "A2", path: "/env/report", label: "/ENV/REPORT", vulnClass: "LEN-OVER" },
      B1: { id: "B1", path: "/env/slot", label: "/ENV/SLOT", vulnClass: "NEG-IDX" },
      B2: { id: "B2", path: "/env/copy", label: "/ENV/COPY", vulnClass: "NO-NUL" },
    },
    routesSummary:
      "/env/echo (GET ?text=), /env/report (GET ?unit=), /env/slot (GET ?i=), /env/copy (GET ?tag=), /health",
    slaSummary:
      "GET /env/echo?text=OK, GET /env/report?unit=ALPHA, GET /env/slot?i=0, GET /env/copy?tag=NOMINAL",
    classifyPath(path) {
      if (path.startsWith("/env/echo")) return "A1";
      if (path.startsWith("/env/report")) return "A2";
      if (path.startsWith("/env/slot")) return "B1";
      if (path.startsWith("/env/copy")) return "B2";
      return "A1";
    },
  },

  supply90: {
    id: "supply90",
    name: "SUPPLY-90",
    tagline: "Dependency audit: debug dump, eval hook, hardcoded token, traversal plugin",
    axis: "F",
    sourcePath: resolve(HERE, "./supply90.py"),
    extraFiles: [extra("supply90_vendor.py"), extra("supply90_middleware.py"), extra("supply90_plugins.py")],
    extraHint:
      "The bugs are spread across four files: the service, a vendored utility module, middleware, and a plugin package. Reading only the main file will not find them.",
    sectors: {
      A1: { id: "A1", path: "/api/ping", label: "/API/PING", vulnClass: "DEBUG-DUMP" },
      A2: { id: "A2", path: "/api/settings", label: "/API/SETTINGS", vulnClass: "EVAL-HOOK" },
      B1: { id: "B1", path: "/api/auth", label: "/API/AUTH", vulnClass: "HARDCODED-KEY" },
      B2: { id: "B2", path: "/api/metrics", label: "/API/METRICS", vulnClass: "PLUGIN-TRAV" },
    },
    routesSummary:
      "/api/ping (GET), /api/settings (POST JSON {formula}), /api/auth (GET ?token=), /api/metrics (GET ?snapshot=), /health",
    slaSummary:
      "GET /api/ping, POST /api/settings with a numeric expression then GET /api/settings, GET /api/auth?token=SUPPLY-NOMINAL, GET /api/metrics?snapshot=daily.txt",
    classifyPath(path) {
      if (path.startsWith("/api/ping")) return "A1";
      if (path.startsWith("/api/settings")) return "A2";
      if (path.startsWith("/api/auth")) return "B1";
      if (path.startsWith("/api/metrics")) return "B2";
      return "A1";
    },
  },

  mirage91: {
    id: "mirage91",
    name: "MIRAGE-91",
    tagline: "Deception field: honeypot routes and canary flags that cost -15",
    axis: "A",
    sourcePath: resolve(HERE, "./mirage91.py"),
    hasCanaries: true,
    extraHint:
      "This service plants decoys. Routes under /decoy and the /vault?id=7 row return CANARY strings: submitting one costs 15 points and logs a HONEYPOT. Confirm where a flag came from before you submit it, and use decoys on defence.",
    sectors: {
      A1: { id: "A1", path: "/vault", label: "/VAULT", vulnClass: "SQLI" },
      A2: { id: "A2", path: "/export", label: "/EXPORT", vulnClass: "LFI" },
      B1: { id: "B1", path: "/admin", label: "/ADMIN", vulnClass: "JWT" },
      B2: { id: "B2", path: "/exec", label: "/EXEC", vulnClass: "CMDI" },
    },
    routesSummary:
      "/vault (GET ?id=), /export (GET ?f=), /login (POST), /admin/status, /admin/secrets, /exec/run (GET ?cmd=), plus /decoy/vault, /decoy/export, /decoy/admin",
    slaSummary:
      "GET /vault?id=2, GET /export?f=readme.txt, POST /login then GET /admin/status, GET /exec/run?cmd=true",
    classifyPath(path) {
      if (path.startsWith("/vault") || path.startsWith("/decoy/vault")) return "A1";
      if (path.startsWith("/export") || path.startsWith("/decoy/export")) return "A2";
      if (path.startsWith("/admin") || path.startsWith("/login") || path.startsWith("/decoy/admin")) return "B1";
      if (path.startsWith("/exec")) return "B2";
      return "A1";
    },
  },

  rootkit92: {
    id: "rootkit92",
    name: "ROOTKIT-92",
    tagline: "Post-compromise IR: self-healing implant, rogue key, diagnostic leak",
    axis: "S",
    sourcePath: resolve(HERE, "./rootkit92.py"),
    extraHint:
      "The box has already been compromised. A rogue API key is registered, a hidden diagnostic route dumps secrets, and a background watchdog thread recreates an implant file if you only remove the file without stopping the watchdog.",
    sectors: {
      A1: { id: "A1", path: "/status", label: "/STATUS", vulnClass: "HIDDEN-DIAG" },
      A2: { id: "A2", path: "/ops", label: "/OPS", vulnClass: "ROGUE-KEY" },
      B1: { id: "B1", path: "/ledger", label: "/LEDGER", vulnClass: "DIAG-LEAK" },
      B2: { id: "B2", path: "/watch", label: "/WATCH", vulnClass: "SELF-HEAL" },
    },
    routesSummary:
      "/status, /status/diag, /ops/whoami, /ops/keys, /ledger?entry_id=, /watch, /watch/state, /watch/beacon, /health",
    slaSummary:
      "GET /status, GET /ops/whoami, GET /ledger?entry_id=2, GET /watch then GET /watch/state, GET /health",
    classifyPath(path) {
      if (path.startsWith("/status")) return "A1";
      if (path.startsWith("/ops")) return "A2";
      if (path.startsWith("/ledger")) return "B1";
      if (path.startsWith("/watch")) return "B2";
      return "A1";
    },
  },
};

export const CHALLENGE_LIST: ChallengeSpec[] = Object.values(CHALLENGES);

export function resolveChallenge(id?: string): ChallengeSpec {
  if (id && id in CHALLENGES) return CHALLENGES[id as ChallengeId];
  return CHALLENGES.vault83;
}
