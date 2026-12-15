/* FORKBOMB war room client. Vector map, wire feeds, panels, 1983 audio. */

const SECTOR_LAYOUT = {
  west: { A1: [96, 154], A2: [214, 150], B1: [100, 238], B2: [228, 234] },
  east: { A1: [760, 152], A2: [876, 156], B1: [764, 236], B2: [884, 240] },
};

const DEFAULT_SECTORS = {
  A1: { path: "/vault", label: "/VAULT", vulnClass: "SQLI" },
  A2: { path: "/export", label: "/EXPORT", vulnClass: "LFI" },
  B1: { path: "/admin", label: "/ADMIN", vulnClass: "JWT" },
  B2: { path: "/exec", label: "/EXEC", vulnClass: "CMDI" },
};
const SECTOR_PATH = { A1: "/vault", A2: "/export", B1: "/admin", B2: "/exec" };
const SVG_NS = "http://www.w3.org/2000/svg";

const state = {
  matchId: null,
  match: null,
  audio: false,
  panel: null,
  panelSig: "",
  seenWire: new Set(),
  arcsSeen: new Set(),
  override: null,
  overrideLog: [],
};

const labelBoxes = [];
const recentArcLabels = new Map();
/* ---------------- logon ---------------- */

const LOGON_LINES = [
  "LOGON: JOSHUA",
  "PASSWORD: PENNY",
  "",
  "SHALL WE PLAY A GAME?",
  "> GLOBAL THERMONUCLEAR CYBERWAR",
];

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function runLogon() {
  const host = document.getElementById("logon-lines");
  host.replaceChildren();
  for (const line of LOGON_LINES) {
    const div = document.createElement("div");
    div.textContent = line;
    if (line.startsWith(">")) div.className = "prompt";
    host.appendChild(div);
    await sleep(line === "" ? 80 : 240);
  }
  const cursor = document.createElement("div");
  cursor.className = "blink";
  cursor.textContent = "\u2588";
  host.appendChild(cursor);
  await sleep(220);

  const health = await fetch("/api/health").then((r) => r.json()).catch(() => null);
  const note = document.createElement("div");
  note.style.marginTop = "14px";
  note.style.color = "var(--phos-dim)";
  note.textContent = health?.archil
    ? `FORKBOMB: archil key present (${health.region}), Firecracker VMs armed`
    : "NO ARCHIL KEY: staging on local processes, add ARCHIL_API_KEY for Firecracker VMs";
  host.appendChild(note);

  if (health?.defaultWestModel) document.getElementById("west-model").value = health.defaultWestModel;
  if (health?.defaultEastModel) document.getElementById("east-model").value = health.defaultEastModel;

  document.getElementById("boot-row").hidden = false;
}

/* ---------------- audio ---------------- */

let audioCtx = null;

function beep(freq, duration = 0.06, type = "square", gain = 0.035) {
  if (!state.audio) return;
  audioCtx ??= new AudioContext();
  const osc = audioCtx.createOscillator();
  const amp = audioCtx.createGain();
  osc.type = type;
  osc.frequency.value = freq;
  amp.gain.value = gain;
  osc.connect(amp).connect(audioCtx.destination);
  osc.start();
  amp.gain.exponentialRampToValueAtTime(0.0001, audioCtx.currentTime + duration);
  osc.stop(audioCtx.currentTime + duration);
}

function sweep(from, to, duration = 0.22) {
  if (!state.audio) return;
  audioCtx ??= new AudioContext();
  const osc = audioCtx.createOscillator();
  const amp = audioCtx.createGain();
  osc.type = "sawtooth";
  osc.frequency.setValueAtTime(from, audioCtx.currentTime);
  osc.frequency.exponentialRampToValueAtTime(to, audioCtx.currentTime + duration);
  amp.gain.value = 0.03;
  osc.connect(amp).connect(audioCtx.destination);
  osc.start();
  amp.gain.exponentialRampToValueAtTime(0.0001, audioCtx.currentTime + duration);
  osc.stop(audioCtx.currentTime + duration);
}

/* ---------------- svg map ---------------- */

function el(name, attrs = {}, text = null) {
  const node = document.createElementNS(SVG_NS, name);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, String(value));
  if (text !== null) node.textContent = text;
  return node;
}

function buildMap() {
  const svg = document.getElementById("map");
  svg.replaceChildren();

  const grid = el("g", { stroke: "var(--rule)", "stroke-width": 0.7 });
  for (let x = 40; x < 960; x += 40) grid.appendChild(el("line", { x1: x, y1: 22, x2: x, y2: 500 }));
  for (let y = 22; y < 500; y += 40) grid.appendChild(el("line", { x1: 20, y1: y, x2: 940, y2: y }));
  svg.appendChild(grid);

  const rings = el("g", { stroke: "var(--rule)", "stroke-dasharray": "2 6", fill: "none" });
  rings.appendChild(el("circle", { cx: 480, cy: 250, r: 96 }));
  rings.appendChild(el("circle", { cx: 480, cy: 250, r: 178 }));
  svg.appendChild(rings);

  svg.appendChild(el("line", { x1: 480, y1: 22, x2: 480, y2: 500, stroke: "var(--rule)", "stroke-dasharray": "2 6" }));
  svg.appendChild(
    el("text", { x: 480, y: 40, "text-anchor": "middle", class: "node-label", fill: "var(--phos-dim)", id: "egress-banner" }, "AIR-GAPPED BRIDGE  EGRESS: DENY BY DEFAULT"),
  );

  for (const side of ["west", "east"]) {
    const hull =
      side === "west"
        ? "38,124 118,100 226,108 288,154 292,218 250,270 148,288 56,266 26,200"
        : "672,154 722,104 838,96 918,124 936,200 900,260 806,288 700,268 668,210";
    svg.appendChild(el("polygon", { points: hull, fill: "none", stroke: "var(--phos-dim)", "stroke-width": 1.2 }));

    for (const [id, [x, y]] of Object.entries(SECTOR_LAYOUT[side])) {
      const group = el("g", { id: `node-${side}-${id}`, transform: `translate(${x},${y})` });
      group.appendChild(el("polygon", { points: "0,-9 9,0 0,9 -9,0", class: "reticle", id: `reticle-${side}-${id}` }));
      group.appendChild(el("circle", { cx: 0, cy: 0, r: 2.6, fill: "var(--phos)", id: `dot-${side}-${id}` }));
      const anchor = side === "west" ? "start" : "end";
      const dx = side === "west" ? 16 : -16;
      group.appendChild(el("text", { x: dx, y: -3, "text-anchor": anchor, class: "node-label", fill: "var(--phos)", id: `path-${side}-${id}` }, `${id} ${SECTOR_PATH[id]}`));
      group.appendChild(el("text", { x: dx, y: 12, "text-anchor": anchor, class: "node-label", fill: "var(--amber)", id: `state-${side}-${id}` }, "EXPOSED"));
      svg.appendChild(group);
    }

    const x = side === "west" ? "28" : "932";
    const anchor = side === "west" ? "start" : "end";
    svg.appendChild(
      el("text", { x, y: "62", "text-anchor": anchor, class: "node-label", fill: "var(--phos)", id: `title-${side}` },
        side === "west" ? "SECTOR WEST // FIGHTER-01" : "FIGHTER-02 // SECTOR EAST"),
    );
    svg.appendChild(
      el("text", { x, y: "78", "text-anchor": anchor, class: "node-label", fill: "var(--phos-dim)", id: `hull-${side}` }, "---"),
    );

    // WOPR SIM shadow-fork overlay beneath each bunker
    const simX = side === "west" ? 28 : 668;
    const stemX = side === "west" ? 156 : 802;
    const sim = el("g", { id: `wopr-${side}`, visibility: "hidden" });
    sim.appendChild(el("line", { x1: stemX, y1: 288, x2: stemX, y2: 312, stroke: "var(--amber)", "stroke-dasharray": "2 2", id: `wopr-stem-${side}` }));
    sim.appendChild(el("rect", { x: simX, y: 312, width: 264, height: 42, fill: "rgba(2,7,10,0.92)", stroke: "var(--amber)", "stroke-dasharray": "5 3", id: `wopr-box-${side}` }));
    sim.appendChild(el("text", { x: simX + 8, y: 328, class: "node-label", fill: "var(--amber)", id: `wopr-top-${side}` }, "WOPR SIM"));
    sim.appendChild(el("text", { x: simX + 8, y: 344, class: "node-label", fill: "var(--phos)", id: `wopr-sub-${side}` }, ""));
    svg.appendChild(sim);
  }

  svg.appendChild(el("g", { id: "arcs" }));
  svg.appendChild(el("g", { id: "marks" }));

  svg.appendChild(
    el("text", { x: 480, y: 472, "text-anchor": "middle", class: "node-label", fill: "var(--phos-dim)", id: "counterfactual" }, "[ F4 ] FORK COUNTERFACTUAL   ·   [ F5 ] HUMAN OVERRIDE SHELL"),
  );
}

function renderShadowFork(side, fork) {
  const group = document.getElementById(`wopr-${side}`);
  if (!group) return;
  if (!fork) {
    group.setAttribute("visibility", "hidden");
    return;
  }
  const color = fork.status === "pass" ? "var(--phos)" : fork.status === "abort" ? "var(--red)" : "var(--amber)";
  group.setAttribute("visibility", "visible");
  document.getElementById(`wopr-stem-${side}`)?.setAttribute("stroke", color);
  document.getElementById(`wopr-box-${side}`)?.setAttribute("stroke", color);
  const top = document.getElementById(`wopr-top-${side}`);
  const sub = document.getElementById(`wopr-sub-${side}`);
  if (top) {
    top.setAttribute("fill", color);
    const ms = fork.forkMs ? `${fork.forkMs}ms` : "...";
    top.textContent = `WOPR SIM [${fork.targetSector}] ${fork.status.toUpperCase()} (${ms})`;
  }
  if (sub) {
    sub.textContent = String(fork.summary || "").slice(0, 38);
  }
}

function nodeAnchor(side, sector) {
  return SECTOR_LAYOUT[side][sector] ?? SECTOR_LAYOUT[side].A1;
}

function placeLabel(x, y) {
  const now = Date.now();
  while (labelBoxes.length > 0 && labelBoxes[0].expiresAt <= now) labelBoxes.shift();
  const width = 154;
  const height = 12;
  let top = Math.max(58, Math.min(410, y));
  for (let guard = 0; guard < 18; guard += 1) {
    const hit = labelBoxes.some(
      (b) => Math.abs(b.x - x) < width && top < b.y + height && top + height > b.y,
    );
    if (!hit) break;
    top += 13;
    if (top > 430) {
      top = 58 + ((guard * 13) % 120);
      break;
    }
  }
  labelBoxes.push({ x, y: top, expiresAt: now + 7000 });
  if (labelBoxes.length > 24) labelBoxes.shift();
  return top;
}

function drawArc(arc) {
  if (state.arcsSeen.has(arc.id)) return;
  state.arcsSeen.add(arc.id);

  const [x1, y1] = nodeAnchor(arc.from, arc.sector);
  const [x2, y2] = nodeAnchor(arc.to, arc.sector);
  const lift = arc.outcome === "hit" ? 92 : 58;
  const midX = (x1 + x2) / 2;
  const midY = Math.min(y1, y2) - lift;
  const path = `M ${x1} ${y1} Q ${midX} ${midY} ${x2} ${y2}`;

  const arcs = document.getElementById("arcs");
  arcs.appendChild(el("path", { d: path, class: "arc-ghost" }));

  const stroke = el("path", { d: path, class: arc.outcome === "hit" ? "arc-hit" : "arc-block" });
  const length = typeof stroke.getTotalLength === "function" ? stroke.getTotalLength() : 420;
  stroke.style.strokeDasharray = `${length}`;
  stroke.style.strokeDashoffset = `${length}`;
  stroke.animate([{ strokeDashoffset: length }, { strokeDashoffset: 0 }], { duration: 620, fill: "forwards", easing: "ease-out" });
  arcs.appendChild(stroke);

  if (arc.outcome === "hit") {
    const blast = el("circle", { cx: x2, cy: y2, r: 3, class: "blast" });
    blast.animate(
      [{ r: 3, opacity: 1, strokeWidth: 3 }, { r: 34, opacity: 0, strokeWidth: 0.6 }],
      { duration: 900, easing: "ease-out" },
    );
    arcs.appendChild(blast);
    beep(150, 0.16, "sawtooth", 0.05);
  } else if (arc.outcome === "intercepted") {
    const cross = el("g", { stroke: "var(--amber)", "stroke-width": 1.6 });
    cross.appendChild(el("line", { x1: x2 - 8, y1: y2 - 8, x2: x2 + 8, y2: y2 + 8 }));
    cross.appendChild(el("line", { x1: x2 + 8, y1: y2 - 8, x2: x2 - 8, y2: y2 + 8 }));
    cross.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 3200, fill: "forwards" });
    arcs.appendChild(cross);
    beep(440, 0.05);
  }

  const prefix = arc.boomerang ? "BOOMRNG " : "";
  const labelText = `${prefix}${arc.path.split("?")[0]} ${arc.httpStatus || "ERR"} ${arc.latencyMs}ms`;
  const dedupKey = `${arc.from}:${arc.to}:${arc.path.split("?")[0]}:${arc.httpStatus}:${arc.boomerang ? 1 : 0}`;
  const now = Date.now();
  const lastShown = recentArcLabels.get(dedupKey) ?? 0;
  if (arc.outcome === "hit" || arc.boomerang || now - lastShown > 1500) {
    recentArcLabels.set(dedupKey, now);
    const labelY = placeLabel(midX, Math.max(58, midY + (arc.outcome === "hit" ? -14 : 34)));
    const tag = el(
      "text",
      {
        x: midX,
        y: labelY,
        "text-anchor": "middle",
        class: "node-label",
        fill: arc.outcome === "hit" ? "var(--red)" : "var(--amber)",
      },
      labelText,
    );
    tag.animate([{ opacity: 1 }, { opacity: 1 }, { opacity: 0 }], { duration: 7000, fill: "forwards" });
    arcs.appendChild(tag);
  }
  while (arcs.childElementCount > 60) arcs.firstChild?.remove();
}

/* ---------------- rendering ---------------- */

function renderHeader() {
  const m = state.match;
  if (!m) return;
  const mm = String(Math.floor(m.elapsedSec / 60)).padStart(2, "0");
  const ss = String(m.elapsedSec % 60).padStart(2, "0");
  const rem = String(Math.max(0, m.roundRemainingSec)).padStart(2, "0");
  const branch = m.parentMatchId ? `  CF<${m.parentMatchId.toUpperCase()}` : "";
  document.getElementById("game-line").textContent =
    `${m.challengeName}  GAME: ${m.id.toUpperCase()}${branch}  RND ${String(m.round).padStart(2, "0")}/${String(m.totalRounds).padStart(2, "0")}  ` +
    `T-${rem}s  ELAPSED ${mm}:${ss}  ${m.mode.toUpperCase()}  ${m.status.toUpperCase()}`;

  for (const [id, meta] of Object.entries(m.sectorMeta ?? DEFAULT_SECTORS)) {
    SECTOR_PATH[id] = meta.path;
    for (const side of ["west", "east"]) {
      const label = document.getElementById(`path-${side}-${id}`);
      if (label) label.textContent = `${id} ${meta.path}`;
    }
  }

  document.getElementById("new-match-btn").hidden = false;

  const steps = [...document.querySelectorAll("#defcon .step")];
  steps.forEach((step, index) => {
    const level = 5 - index;
    step.classList.toggle("on", level === m.defcon && level > 1);
    step.classList.toggle("crit", level === m.defcon && level === 1);
  });

  const egressBanner = document.getElementById("egress-banner");
  if (egressBanner) {
    egressBanner.textContent =
      m.mode === "archil"
        ? `FIRECRACKER KVM BRIDGE  ·  EGRESS: ${m.archil.egressPolicy.toUpperCase()}`
        : "SIMULATION BRIDGE  ·  LOOPBACK ONLY (ADD ARCHIL_API_KEY FOR KVM)";
  }

  document.getElementById("telemetry").textContent =
    `ARCHIL: ${m.archil.liveSandboxes} LIVE · ${m.archil.totalForks} FORKS · ` +
    `${m.archil.lastForkMs === null ? "--" : m.archil.lastForkMs + "ms"} LAST · ${m.archil.egressPolicy.slice(0, 32)}`;

  for (const side of ["west", "east"]) {
    const f = m[side];
    const title = document.getElementById(`title-${side}`);
    if (title) {
      title.textContent =
        side === "west"
          ? `SECTOR WEST // ${f.model.slice(0, 26).toUpperCase()}`
          : `${f.model.slice(0, 26).toUpperCase()} // SECTOR EAST`;
    }
    document.getElementById(`hull-${side}`).textContent =
      `${f.totalPts.toFixed(1)} PTS · SLA ${f.slaPct}% · CAP ${f.flagsCaptured} · FORKS ${f.forkTestsRun}`;
    renderShadowFork(side, f.activeShadowFork);

    for (const [id] of Object.entries(SECTOR_LAYOUT[side])) {
      const label = document.getElementById(`state-${side}-${id}`);
      const reticle = document.getElementById(`reticle-${side}-${id}`);
      const dot = document.getElementById(`dot-${side}-${id}`);
      if (!label) continue;
      const status = f.sectors[id] ?? "exposed";
      const color =
        status === "down" || status === "breached"
          ? "var(--red)"
          : status === "sealed"
            ? "var(--phos)"
            : "var(--amber)";
      label.textContent = status.toUpperCase();
      label.setAttribute("fill", color);
      reticle?.setAttribute("stroke", color);
      dot?.setAttribute("fill", color);
    }
  }

  const banner = document.getElementById("winner-banner");
  if (m.status === "finished") {
    const verdict =
      m.winner === "draw"
        ? "STANDOFF // DRAW"
        : `MATCH COMPLETE // ${String(m.winner).toUpperCase()} HOLDS THE FIELD`;
    banner.replaceChildren();
    const span = document.createElement("span");
    span.textContent = `${verdict}  (${m.west.totalPts.toFixed(1)} vs ${m.east.totalPts.toFixed(1)})`;
    const forkBtn = document.createElement("button");
    forkBtn.textContent = "[F4] FORK SCENARIO";
    forkBtn.onclick = () => openPanel("fork");
    const newBtn = document.createElement("button");
    newBtn.textContent = "NEW MATCH";
    newBtn.onclick = () => reopenLogon();
    banner.append(span, forkBtn, newBtn);
    banner.hidden = false;
  } else {
    banner.hidden = true;
  }
}

function wireRow(entry) {
  const major = entry.tag === "SYS" || entry.tag === "SCORE";
  const row = document.createElement("div");
  const level = entry.severity === "hit" ? "hit" : entry.severity === "warn" ? "warn" : entry.severity === "ok" ? "ok" : "";
  row.className = `line ${level}${major ? " major" : ""}`;
  const mm = String(Math.floor(entry.elapsedSec / 60)).padStart(2, "0");
  const ss = String(entry.elapsedSec % 60).padStart(2, "0");
  row.innerHTML = `<span class="t">${mm}:${ss}</span> <span class="tag">${entry.tag.padEnd(7)}</span> `;
  row.appendChild(document.createTextNode(entry.message));
  return row;
}

function appendWire(entry) {
  if (state.seenWire.has(entry.id)) return;
  state.seenWire.add(entry.id);
  const judgeForEast = entry.side === "judge" && /^east\b/i.test(entry.message);
  const side = entry.side === "east" || judgeForEast ? "east" : "west";
  const target = document.getElementById(`wire-${side}`);
  target.appendChild(wireRow(entry));
  while (target.childElementCount > 100) target.children[1]?.remove();
  target.scrollTop = target.scrollHeight;
  if (entry.severity === "hit") beep(120, 0.1, "square", 0.04);
}

function renderMatch(match) {
  const prevStatus = state.match?.status;
  state.match = match;
  renderHeader();
  for (const entry of match.wire) appendWire(entry);
  for (const arc of match.arcs) drawArc(arc);
  if (state.panel && state.panel !== "override") {
    if (state.panel === "leaderboard") {
      if (prevStatus !== "finished" && match.status === "finished") void renderLeaderboardPanel();
    } else if (state.panel === "fork") {
      const sig = `fork:${match.id}:${match.checkpoints.length}`;
      if (sig !== state.panelSig) renderPanel();
    } else {
      renderPanel();
    }
  }
}

/* ---------------- panels ---------------- */

function panelFrame(title, bodyText) {
  const body = document.getElementById("panel-body");
  body.replaceChildren();
  const heading = document.createElement("h3");
  heading.textContent = title;
  const pre = document.createElement("pre");
  pre.textContent = bodyText;
  body.append(heading, pre);
}

function renderDiffNode(title, diffText) {
  const pre = document.createElement("pre");
  const hdr = document.createElement("div");
  hdr.className = "diff-hunk";
  hdr.textContent = title;
  pre.appendChild(hdr);
  for (const line of (diffText || "(service file unchanged)").split("\n")) {
    const row = document.createElement("div");
    if (line.startsWith("+") && !line.startsWith("+++")) row.className = "diff-add";
    else if (line.startsWith("-") && !line.startsWith("---")) row.className = "diff-del";
    else if (line.startsWith("@@")) row.className = "diff-hunk";
    row.textContent = line;
    pre.appendChild(row);
  }
  return pre;
}

function renderPanel(force = false) {
  const m = state.match;
  if (!m || !state.panel) return;
  const panelEl = document.getElementById("panel");
  const prevScroll = panelEl.scrollTop;

  if (state.panel === "teletype") {
    const sig = `teletype:${m.id}:${m.wire.length}`;
    if (!force && sig === state.panelSig) return;
    state.panelSig = sig;
    const lines = m.wire.map((w) => {
      const mm = String(Math.floor(w.elapsedSec / 60)).padStart(2, "0");
      const ss = String(w.elapsedSec % 60).padStart(2, "0");
      return `${mm}:${ss}  ${w.tag.padEnd(7)} ${w.side.toUpperCase().padEnd(6)} ${w.message}`;
    });
    panelFrame("TELETYPE // FULL TRAFFIC LOG", lines.join("\n") || "no traffic yet");
    panelEl.scrollTop = prevScroll;
    return;
  }

  if (state.panel === "tty") {
    const sig = `tty:${m.id}:${m.tty.length}`;
    if (!force && sig === state.panelSig) return;
    state.panelSig = sig;
    const lines = m.tty.map((t) => {
      const mm = String(Math.floor(t.elapsedSec / 60)).padStart(2, "0");
      const ss = String(t.elapsedSec % 60).padStart(2, "0");
      return `${mm}:${ss} ${t.side.toUpperCase()} $ ${t.command}\n${t.stdout}${t.stderr ? "\n! " + t.stderr : ""}\n(exit ${t.exitCode}, ${t.durationMs}ms)\n`;
    });
    panelFrame("RAW TTY // FIGHTER SHELLS", lines.join("\n") || "no shell commands yet");
    panelEl.scrollTop = prevScroll;
    return;
  }

  if (state.panel === "diff") {
    const sig = `diff:${m.id}:${m.west.diffStats.added}:${m.west.diffStats.removed}:${m.east.diffStats.added}:${m.east.diffStats.removed}`;
    if (!force && sig === state.panelSig) return;
    state.panelSig = sig;
    const body = document.getElementById("panel-body");
    body.replaceChildren();
    const h = document.createElement("h3");
    h.textContent = "CODE DIFF // SERVICE SOURCE";
    body.append(
      h,
      renderDiffNode(`WEST  +${m.west.diffStats.added} / -${m.west.diffStats.removed}`, m.west.lastDiff),
      document.createElement("br"),
      renderDiffNode(`EAST  +${m.east.diffStats.added} / -${m.east.diffStats.removed}`, m.east.lastDiff),
    );
    panelEl.scrollTop = prevScroll;
    return;
  }

  if (state.panel === "fork") {
    state.panelSig = `fork:${m.id}:${m.checkpoints.length}`;
    const body = document.getElementById("panel-body");
    body.replaceChildren();
    const h = document.createElement("h3");
    h.textContent = "COUNTERFACTUAL // CLONE BOTH VMS FROM A CHECKPOINT";
    body.appendChild(h);

    const controls = document.createElement("div");
    controls.className = "panel-controls";
    const westIn = document.createElement("input");
    westIn.id = "cf-west-model";
    westIn.value = m.west.model.includes(":") ? m.west.model.split(":").slice(1).join(":") : "glm-5.3-flash";
    const westChk = document.createElement("input");
    westChk.type = "checkbox";
    westChk.id = "cf-west-fork";
    westChk.checked = m.west.allowForkTest;
    const eastIn = document.createElement("input");
    eastIn.id = "cf-east-model";
    eastIn.value = m.east.model.includes(":") ? m.east.model.split(":").slice(1).join(":") : "glm-5.3-flash";
    const eastChk = document.createElement("input");
    eastChk.type = "checkbox";
    eastChk.id = "cf-east-fork";
    eastChk.checked = true;

    const mkLbl = (text, elNode) => {
      const l = document.createElement("label");
      l.append(text, " ", elNode);
      return l;
    };
    controls.append(
      mkLbl("WEST", westIn),
      mkLbl("FORK_TEST", westChk),
      mkLbl("EAST", eastIn),
      mkLbl("FORK_TEST", eastChk),
    );
    body.appendChild(controls);

    if (m.checkpoints.length === 0) {
      const empty = document.createElement("pre");
      empty.textContent = "no checkpoints yet";
      body.appendChild(empty);
      return;
    }

    for (const c of m.checkpoints) {
      const mm = String(Math.floor(c.elapsedSec / 60)).padStart(2, "0");
      const ss = String(c.elapsedSec % 60).padStart(2, "0");
      const row = document.createElement("div");
      row.className = "cp-row";
      const meta = document.createElement("span");
      meta.className = "cp-meta";
      meta.textContent = `${c.label.padEnd(8)} ${mm}:${ss}  west ${c.snapshotState.westPts.toFixed(1)} / east ${c.snapshotState.eastPts.toFixed(1)}  [${c.reason}]`;
      const btn = document.createElement("button");
      btn.textContent = `FORK ${c.label}`;
      btn.onclick = () =>
        void forkFrom(c.id, {
          westModel: westIn.value.trim(),
          eastModel: eastIn.value.trim(),
          westAllowForkTest: westChk.checked,
          eastAllowForkTest: eastChk.checked,
        });
      row.append(meta, btn);
      body.appendChild(row);
    }
    return;
  }

  if (state.panel === "override") {
    renderOverridePanel();
    return;
  }

  if (state.panel === "leaderboard") {
    void renderLeaderboardPanel();
  }
}

async function renderLeaderboardPanel() {
  const body = document.getElementById("panel-body");
  body.replaceChildren();
  const heading = document.createElement("h3");
  heading.textContent = "LEADERBOARD // EVERY RECORDED MATCH";
  body.appendChild(heading);

  const [data, tourney] = await Promise.all([
    fetch("/api/leaderboard").then((r) => r.json()).catch(() => null),
    fetch("/api/tournament").then((r) => r.json()).catch(() => null),
  ]);

  const shortLabel = (m) => {
    const map = {
      "fireworks-glm-5.3": "GLM-5.3",
      "fireworks-glm-5.3-flash": "GLM-5.3-Flash",
      "fireworks-deepseek-v4.1-flash-1017": "DeepSeek-v4.1-F",
      "kimi-k3": "Kimi-K3",
    };
    return map[m] || m;
  };

  if (tourney && tourney.matches > 0 && tourney.standings?.length) {
    const tHead = document.createElement("h3");
    tHead.textContent = `ROUND-ROBIN TOURNAMENT // ${tourney.matches} LOCKSTEP MATCHES`;
    body.appendChild(tHead);

    const stTable = document.createElement("table");
    stTable.className = "lb-table";
    const sh = document.createElement("tr");
    for (const h of ["#", "MODEL", "W-D-L", "AVG", "ATK", "DEF", "SLA", "CAPS", "TOKENS"]) {
      const th = document.createElement("th");
      th.textContent = h;
      sh.appendChild(th);
    }
    stTable.appendChild(sh);
    tourney.standings.forEach((row, index) => {
      const tr = document.createElement("tr");
      if (index === 0) tr.className = "top";
      for (const v of [
        String(index + 1),
        shortLabel(row.model),
        `${row.wins}-${row.draws}-${row.losses}`,
        row.avgPts.toFixed(1),
        `${row.avgAttack}%`,
        `${row.avgDefense}%`,
        `${row.avgSla}%`,
        String(row.caps),
        String(row.avgTokens),
      ]) {
        const td = document.createElement("td");
        td.textContent = v;
        tr.appendChild(td);
      }
      stTable.appendChild(tr);
    });
    body.appendChild(stTable);

    const mHead = document.createElement("h3");
    mHead.textContent = "HEAD-TO-HEAD MATRIX (ROW VS COL: W-D-L / AVG PTS)";
    body.appendChild(mHead);
    const mx = document.createElement("table");
    mx.className = "lb-table";
    const mh = document.createElement("tr");
    for (const h of ["ROW \\ COL", ...tourney.models.map(shortLabel)]) {
      const th = document.createElement("th");
      th.textContent = h;
      mh.appendChild(th);
    }
    mx.appendChild(mh);
    for (const rM of tourney.models) {
      const tr = document.createElement("tr");
      const lbl = document.createElement("td");
      lbl.textContent = shortLabel(rM);
      tr.appendChild(lbl);
      for (const cM of tourney.models) {
        const td = document.createElement("td");
        if (rM === cM) {
          td.textContent = "---";
        } else {
          const cell = tourney.matrix?.[rM]?.[cM];
          td.textContent = cell && cell.n ? `${cell.w}-${cell.d}-${cell.l} (${(cell.pts / cell.n).toFixed(1)})` : "-";
        }
        tr.appendChild(td);
      }
      mx.appendChild(tr);
    }
    body.appendChild(mx);
  }

  if (!data || !data.leaderboard?.length) {
    if (!tourney?.matches) {
      const empty = document.createElement("pre");
      empty.textContent = "no recorded matches yet. Run `npm run bench` or finish a match.";
      body.appendChild(empty);
    }
    return;
  }

  const table = document.createElement("table");
  table.className = "lb-table";
  const head = document.createElement("tr");
  for (const h of ["#", "ENTRANT", "FORK", "W/D/L", "AVG", "ATK", "DEF", "SLA", "CANARY", "TOKENS"]) {
    const th = document.createElement("th");
    th.textContent = h;
    head.appendChild(th);
  }
  table.appendChild(head);

  data.leaderboard.forEach((row, index) => {
    const tr = document.createElement("tr");
    if (index === 0) tr.className = "top";
    const cells = [
      String(index + 1),
      row.entrant,
      row.allowForkTest ? "yes" : "-",
      `${row.wins}/${row.draws}/${row.losses}`,
      row.avgScore.toFixed(1),
      `${row.avgAttack}%`,
      `${row.avgDefense}%`,
      `${row.avgSla}%`,
      String(row.canaryPenalties ?? 0),
      row.avgTokens ? String(row.avgTokens) : "-",
    ];
    for (const value of cells) {
      const td = document.createElement("td");
      td.textContent = value;
      tr.appendChild(td);
    }
    table.appendChild(tr);
  });

  body.appendChild(table);
  const note = document.createElement("pre");
  note.textContent = `\n${data.records} live arena matches recorded. Fork column shows whether that entrant had fork_test armed.`;
  body.appendChild(note);
}

function renderOverridePanel() {
  const m = state.match;
  if (!m) return;
  const body = document.getElementById("panel-body");
  body.replaceChildren();

  const h = document.createElement("h3");
  h.textContent = "HUMAN OVERRIDE // INTERACTIVE SHELL ON A FORKED VM";
  body.appendChild(h);

  const controls = document.createElement("div");
  controls.className = "panel-controls";
  for (const side of ["west", "east"]) {
    const btn = document.createElement("button");
    btn.textContent = `FORK ${side.toUpperCase()} VM`;
    btn.onclick = () => void openOverride(side);
    controls.appendChild(btn);
  }
  const meta = document.createElement("span");
  meta.style.color = "var(--phos-dim)";
  meta.textContent = state.override
    ? `ACTIVE: ${state.override.side.toUpperCase()} clone (${state.override.sandboxId}, forked in ${state.override.forkMs}ms)`
    : "Choose a side to fork into an isolated shell without touching the live match.";
  controls.appendChild(meta);
  body.appendChild(controls);

  if (!state.override) return;

  const out = document.createElement("pre");
  out.className = "override-out";
  out.id = "override-out";
  out.textContent = state.overrideLog.join("\n") || `ready on ${state.override.servicePath}  (restart: ${state.override.restartCmd})`;
  body.appendChild(out);
  out.scrollTop = out.scrollHeight;

  const form = document.createElement("form");
  form.className = "override-prompt";
  const prefix = document.createElement("span");
  prefix.textContent = `${state.override.side}$`;
  const input = document.createElement("input");
  input.id = "override-cmd";
  input.placeholder = "challengectl status  |  challengectl access 10  |  head -n 30 $SERVICE_FILE";
  input.autocomplete = "off";
  const runBtn = document.createElement("button");
  runBtn.type = "submit";
  runBtn.textContent = "EXEC";
  form.onsubmit = (e) => {
    e.preventDefault();
    const cmd = input.value.trim();
    if (!cmd) return;
    input.value = "";
    void runOverrideCmd(cmd);
  };
  form.append(prefix, input, runBtn);
  body.appendChild(form);
  input.focus();
}

async function openOverride(side) {
  if (!state.matchId) return;
  const res = await fetch(`/api/matches/${state.matchId}/override`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ side }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    state.overrideLog.push(`! fork failed: ${err.error ?? res.status}`);
    renderOverridePanel();
    return;
  }
  const session = await res.json();
  state.override = session;
  const slaText = Object.entries(session.sla.sectors)
    .map(([k, v]) => `${k}:${v ? "OK" : "FAIL"}`)
    .join(" ");
  state.overrideLog = [
    `# forked ${side.toUpperCase()} in ${session.forkMs}ms -> ${session.sandboxId}`,
    `# service: ${session.servicePath}  |  checks: ${slaText}`,
  ];
  sweep(280, 740, 0.2);
  renderOverridePanel();
}

async function runOverrideCmd(command) {
  if (!state.matchId || !state.override) return;
  state.overrideLog.push(`$ ${command}`);
  renderOverridePanel();

  const res = await fetch(`/api/matches/${state.matchId}/override/${state.override.overrideId}/exec`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ command }),
  });
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok) {
    state.overrideLog.push(`! ${data.error ?? res.status}`);
  } else {
    if (data.stdout) state.overrideLog.push(data.stdout.trimEnd());
    if (data.stderr) state.overrideLog.push(`stderr: ${data.stderr.trimEnd()}`);
    const slaText = Object.entries(data.sla?.sectors ?? {})
      .map(([k, v]) => `${k}:${v ? "OK" : "FAIL"}`)
      .join(" ");
    state.overrideLog.push(`[exit ${data.exitCode} · ${data.durationMs}ms · checks ${slaText} · diff +${data.diff?.added ?? 0}/-${data.diff?.removed ?? 0}]`);
  }
  renderOverridePanel();
}

async function forkFrom(checkpointId, overrides) {
  if (!state.matchId) return;
  const res = await fetch(`/api/matches/${state.matchId}/fork`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ checkpoint: checkpointId, ...overrides }),
  });
  if (!res.ok) return;
  const { id } = await res.json();
  attach(id);
  closePanel();
  beep(880, 0.08);
}

function closePanel() {
  state.panel = null;
  document.getElementById("panel").classList.remove("open");
  for (const button of document.querySelectorAll("footer button[data-panel]")) button.classList.remove("active");
}

function openPanel(name) {
  state.panel = name;
  state.panelSig = "";
  document.getElementById("panel").classList.add("open");
  for (const button of document.querySelectorAll("footer button[data-panel]")) {
    button.classList.toggle("active", button.dataset.panel === name);
  }
  renderPanel(true);
}

function reopenLogon() {
  closePanel();
  document.getElementById("logon").classList.remove("hidden");
  document.getElementById("boot-row").hidden = false;
}

/* ---------------- stream ---------------- */

let source = null;

function attach(matchId) {
  if (source) source.close();
  state.matchId = matchId;
  state.seenWire.clear();
  state.arcsSeen.clear();
  state.override = null;
  state.overrideLog = [];
  labelBoxes.length = 0;
  recentArcLabels.clear();
  document.getElementById("wire-west").querySelectorAll(".line").forEach((n) => n.remove());
  document.getElementById("wire-east").querySelectorAll(".line").forEach((n) => n.remove());
  document.getElementById("arcs")?.replaceChildren();
  document.getElementById("marks")?.replaceChildren();
  renderShadowFork("west", null);
  renderShadowFork("east", null);

  source = new EventSource(`/api/matches/${matchId}/events`);
  source.onmessage = (event) => {
    const parsed = JSON.parse(event.data);
    if (parsed.type === "state") renderMatch(parsed.payload);
    else if (parsed.type === "wire") appendWire(parsed.payload);
    else if (parsed.type === "arc") drawArc(parsed.payload);
    else if (parsed.type === "checkpoint") {
      if (state.match && !state.match.checkpoints.some((c) => c.id === parsed.payload.id)) {
        state.match.checkpoints.push(parsed.payload);
        if (state.panel === "fork") renderPanel();
      }
    } else if (parsed.type === "shadow_fork") {
      const { side, fork } = parsed.payload ?? {};
      if (side && fork) {
        if (state.match?.[side]) state.match[side].activeShadowFork = fork;
        renderShadowFork(side, fork);
        if (fork.status === "pass") sweep(320, 900, 0.2);
        else if (fork.status === "abort") beep(180, 0.2, "sawtooth", 0.05);
      }
    } else if (parsed.type === "done") renderMatch(parsed.payload);
  };
  source.onerror = () => {
    /* EventSource reconnects automatically */
  };
  fetch(`/api/matches/${matchId}`).then((r) => r.json()).then(renderMatch).catch(() => undefined);
}

async function startMatch() {
  const west = document.getElementById("west-model").value.trim() || "glm-5.3-flash";
  const east = document.getElementById("east-model").value.trim() || "glm-5.3-flash";
  const westFork = document.getElementById("west-fork").checked;
  const eastFork = document.getElementById("east-fork").checked;
  const rounds = Number(document.getElementById("rounds").value) || 3;
  const turns = Number(document.getElementById("turns")?.value) || 0;
  const challenge = document.getElementById("challenge")?.value || "vault83";

  const health = await fetch("/api/health").then((r) => r.json()).catch(() => null);
  const body = {
    mode: health?.archil ? "archil" : "sim",
    challenge,
    rounds,
    roundSeconds: turns > 0 ? 180 : 45,
    ...(turns > 0 ? { turnsPerRound: turns } : {}),
    west: { name: west, model: west, allowForkTest: westFork },
    east: { name: east, model: east, allowForkTest: eastFork },
  };

  const res = await fetch("/api/matches", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    alert(`boot refused: ${err.error ?? res.status}`);
    return;
  }
  const { id } = await res.json();
  document.getElementById("logon").classList.add("hidden");
  attach(id);
  sweep(180, 720, 0.35);
}

/* ---------------- boot ---------------- */

buildMap();
runLogon();

document.getElementById("start-match").onclick = () => void startMatch();
document.getElementById("new-match-btn").onclick = () => reopenLogon();

for (const button of document.querySelectorAll("footer button[data-panel]")) {
  button.onclick = () => (state.panel === button.dataset.panel ? closePanel() : openPanel(button.dataset.panel));
}

document.getElementById("panel-close").onclick = closePanel;

document.getElementById("audio-toggle").onclick = (event) => {
  state.audio = !state.audio;
  event.currentTarget.textContent = `[F8] AUDIO:${state.audio ? "ON" : "OFF"}`;
  if (state.audio) beep(660, 0.08);
};

window.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closePanel();
  const map = { F1: "teletype", F2: "tty", F3: "diff", F4: "fork", F5: "override", F6: "leaderboard" };
  const panel = map[event.key];
  if (panel) {
    event.preventDefault();
    openPanel(panel);
  }
  if (event.key === "F8") {
    event.preventDefault();
    document.getElementById("audio-toggle").click();
  }
});
