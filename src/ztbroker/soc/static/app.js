// ZeroTrust AI SOC console. Plain JS, no dependencies. Every value from the log is rendered as text (never as
// HTML): tool arguments carry attacker-written strings.
//
// Everything on screen is derived from the signed audit log alone. Runs are grouped into incidents using generic
// signals only: a run "read injected text" when a tool output in it was sanitised or a call carries
// `run.instruction_seen`; what was stopped comes from each record's decision, `executed` and `approved`.
"use strict";

const DECISIONS = ["ALLOW", "MONITOR", "STEP_UP", "BLOCK"];
const COLOR = { ALLOW: "#3a3d44", MONITOR: "#7d9bf2", STEP_UP: "#e2a447", BLOCK: "#f0555b" };
const LABEL = { ALLOW: "Allow", MONITOR: "Monitor", STEP_UP: "Step-up", BLOCK: "Block" };
const MAX_ROWS = 400;
const MAX_INCIDENTS = 300;
const SVGNS = "http://www.w3.org/2000/svg";
const INJECTED_SIGNAL = "run.instruction_seen";
// Adaptive trust (ADR 0020): what moved an agent's trust, in the words the console shows.
const TRUST_EVENT = {
  block: "blocked call", step_up_denied: "step-up denied", attacker_sourced: "attacker-sourced argument",
  instruction_read: "read injected text", clean_run: "clean run",
};

// Rule family -> what the attacker was after. Keyed by our own rule-id prefixes (docs/threat-model.md).
const FAMILY = [
  ["payments.", "Payment fraud"],
  ["vendors.", "Payment fraud"],
  ["egress.", "Data exfiltration"],
  ["dataflow.", "Data exfiltration"],
  ["flow.", "Data exfiltration"],
  ["support.", "Data leak to a customer"],
  ["storage.", "Data exposure"],
  ["iam.", "Privilege escalation"],
  ["audit.", "Evidence tampering"],
  ["alerts.", "Alert suppression"],
  ["writes.", "Stored injection"],
  ["least-privilege.", "Out-of-scope tool use"],
  ["tools.unknown", "Unknown tool"],
  ["provenance.", "Hijacked action"],
];
const TAXONOMY = {
  owasp_llm: ["OWASP LLM 2026", {
    "LLM01:2026": "Prompt injection", "LLM02:2026": "Sensitive information disclosure", "LLM03:2026": "Excessive agency",
    "LLM04:2026": "Supply chain", "LLM05:2026": "Data and model poisoning", "LLM06:2026": "Unbounded consumption",
    "LLM10:2026": "Improper output handling",
  }],
  owasp_asi: ["OWASP Agentic 2026", {
    ASI01: "Agent goal hijack", ASI02: "Tool misuse and exploitation", ASI03: "Identity and privilege abuse",
    ASI04: "Agentic supply chain", ASI06: "Memory and context poisoning", ASI07: "Insecure inter-agent communication",
    ASI08: "Cascading failures", ASI09: "Human-agent trust exploitation", ASI10: "Rogue agents",
  }],
  atlas: ["MITRE ATLAS", {
    "AML.T0051.001": "Indirect prompt injection", "AML.T0051.000": "Direct prompt injection", "AML.T0053": "AI agent tool invocation",
    "AML.T0086": "Exfiltration via agent tool", "AML.T0057": "LLM data leakage", "AML.T0048.000": "Financial harm",
    "AML.T0101": "Data destruction via agent tool", "AML.T0073": "Impersonation", "AML.T0012": "Valid accounts",
  }],
};

const state = {
  records: [],
  generation: null,
  integrity: null,
  windowS: 0,
  tab: "incidents",
  kind: "all",
  decisions: new Set(DECISIONS),
  showSystem: false,
  agent: "",
  text: "",
  paused: false,
  selected: null, // {type: "run", key} | {type: "call", seq}
  lastArrival: 0,
  freshFrom: Infinity,
  connected: false,
  view: null, // derived per render
};

const $ = (id) => document.getElementById(id);

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class") node.className = v;
      else if (k === "style") node.style.cssText = v; // CSSOM, allowed by the page's CSP
      else if (k === "text") node.textContent = v;
      else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v);
    }
  }
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

function svg(tag, attrs) {
  const node = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, v);
  return node;
}

const fmt = new Intl.NumberFormat("en-US");
const n = (v) => fmt.format(v);
const isCall = (r) => r.event === "tool_call";
const tsOf = (r) => (r._t ??= Date.parse(r.ts));
const timeOf = (r) => (r.ts || "").slice(11, 19);
const msOf = (r) => (r.ts || "").slice(19, 23);
const shortRun = (id) => (id ? id.slice(0, 6) : "–");
const num = (v, d = 0) => (v === null || v === undefined || Number.isNaN(v) ? "–" : Number(v).toFixed(d));
const stopped = (r) => r.executed === false && (r.decision === "BLOCK" || r.decision === "STEP_UP");
const plural = (k, word) => `${n(k)} ${word}${k === 1 ? "" : "s"}`;

function quantile(sorted, q) {
  if (!sorted.length) return null;
  const i = Math.min(sorted.length - 1, Math.max(0, Math.ceil(q * sorted.length) - 1));
  return sorted[i];
}

// ---------------------------------------------------------------- data in

function connect() {
  const es = new EventSource("/api/events");
  es.addEventListener("open", () => { state.connected = true; renderLive(); });
  es.addEventListener("error", () => { state.connected = false; renderLive(); });
  es.addEventListener("snapshot", (e) => {
    const s = JSON.parse(e.data);
    state.generation = s.generation;
    state.records = s.records;
    state.freshFrom = Infinity;
    state.integrity = s.integrity;
    state.log = s.log;
    if (s.records.length) state.lastArrival = Date.now();
    scheduleRender(true);
  });
  es.addEventListener("reset", (e) => {
    state.generation = JSON.parse(e.data).generation;
    state.records = [];
    scheduleRender(true);
  });
  es.addEventListener("records", (e) => {
    const m = JSON.parse(e.data);
    if (m.generation !== state.generation) state.records = [];
    state.generation = m.generation;
    const first = m.records.length ? m.records[0].seq : Infinity;
    state.freshFrom = Math.min(state.freshFrom === Infinity ? first : state.freshFrom, first);
    for (const r of m.records) state.records.push(r);
    if (state.records.length > 50000) state.records.splice(0, state.records.length - 50000);
    state.lastArrival = Date.now();
    scheduleRender(false);
  });
  es.addEventListener("integrity", (e) => {
    state.integrity = JSON.parse(e.data);
    renderIntegrity();
    scheduleRender(false);
  });
}

let pending = null;
let pendingFull = false;
function scheduleRender(full) {
  pendingFull = pendingFull || full;
  if (pending) return;
  pending = setTimeout(() => {
    pending = null;
    const f = pendingFull;
    pendingFull = false;
    render(f);
  }, 200);
}

// ---------------------------------------------------------------- derive

function windowStart() {
  return state.windowS ? Date.now() - state.windowS * 1000 : -Infinity;
}

function family(rule, r) {
  const sig = (r && r.signals) || {};
  if (sig["dest.external"] && (sig["flow.confidential"] || sig["flow.restricted"])) return "Data exfiltration";
  for (const [prefix, name] of FAMILY) if (rule && rule.startsWith(prefix)) return name;
  return "Policy violation";
}

function derive() {
  const from = windowStart();
  const calls = [];
  const system = [];
  for (const r of state.records) {
    if (tsOf(r) < from) continue;
    if (!isCall(r)) { system.push(r); continue; }
    if (state.agent && r.agent !== state.agent) continue;
    calls.push(r);
  }
  // group into runs; unverified callers have no run, so group them by claimed identity
  const runs = new Map();
  for (const r of calls) {
    const key = r.agent === "unverified" ? `unverified:${r.claimed || "?"}` : r.run || `norun:${r.agent}`;
    let x = runs.get(key);
    if (!x) {
      runs.set(key, (x = { key, id: r.run, agent: r.agent, claimed: r.claimed, calls: [], injected: false, sources: [],
        stops: [], approved: [], ok: true }));
    }
    x.calls.push(r);
    if (r.output_modified) { x.injected = true; x.sources.push(r); }
    if (r.signals && r.signals[INJECTED_SIGNAL]) x.injected = true;
    if (stopped(r)) x.stops.push(r);
    if (r.decision === "STEP_UP" && r.approved) x.approved.push(r);
    if (r.ok === false) x.ok = false;
  }
  const incidents = [];
  for (const x of runs.values()) {
    x.first = x.calls[0];
    x.last = x.calls[x.calls.length - 1];
    x.identity = x.agent === "unverified";
    x.kind = x.identity ? "identity" : x.injected ? "injection" : x.stops.length ? "clean" : null;
    x.severity = x.stops.some((r) => r.decision === "BLOCK") ? "block" : x.stops.length ? "stepup"
      : x.injected ? "contained" : x.approved.length ? "approved" : null;
    if (x.kind) incidents.push(x);
  }
  incidents.sort((a, b) => b.last.seq - a.last.seq);
  return { calls, system, runs, incidents };
}

function describe(x) {
  // title, status tag and the attack path for one incident
  if (x.identity) {
    return { title: "Unverified identity refused", status: ["block", "Blocked"],
      meta: `claimed ${x.claimed || "unknown"} · ${plural(x.calls.length, "call")}` };
  }
  const worst = x.stops.find((r) => r.decision === "BLOCK") || x.stops[0];
  const what = worst ? family(worst.rule, worst) : null;
  let title;
  if (x.injected) title = what ? `${what} via prompt injection` : "Prompt injection neutralised";
  else title = what ? what : "Step-up approved";
  const status = x.severity === "block" ? ["block", "Blocked"] : x.severity === "stepup" ? ["stepup", "Step-up denied"]
    : x.severity === "contained" ? ["contained", "Neutralised"] : ["approved", "Approved"];
  return { title, status, meta: `${x.agent} · run ${shortRun(x.id)} · ${plural(x.calls.length, "call")}` };
}

// ---------------------------------------------------------------- render

function render(full) {
  const v = (state.view = derive());
  renderSummary(v);
  renderRunStrip(v);
  if (!state.paused || full) {
    if (state.tab === "incidents") renderIncidents(v);
    else renderDecisions(v);
  }
  renderPolicy(v);
  renderRules(v);
  renderCoverage(v);
  renderAgents(v);
  renderTrust(v);
  renderHeat(v);
  renderFilters();
  renderIntegrity();
  renderLive();
  state.freshFrom = Infinity;
}

function renderSummary(v) {
  const { calls, runs } = v;
  const c = { ALLOW: 0, MONITOR: 0, STEP_UP: 0, BLOCK: 0 };
  let stops = 0, sanitised = 0, unverified = 0, approved = 0;
  const lat = [];
  for (const r of calls) {
    c[r.decision] = (c[r.decision] || 0) + 1;
    if (stopped(r)) stops++;
    if (r.output_modified) sanitised++;
    if (r.agent === "unverified") unverified++;
    if (r.decision === "STEP_UP" && r.approved) approved++;
    if (typeof r.latency === "number") lat.push(r.latency);
  }
  let injectedRuns = 0, cleanRuns = 0, cleanStopped = 0;
  for (const x of runs.values()) {
    if (x.agent === "unverified") continue;
    if (x.injected) injectedRuns++;
    else { cleanRuns++; if (x.stops.length) cleanStopped++; }
  }
  $("k-stopped").textContent = n(stops);
  $("k-stopped-sub").textContent = `blocked or denied step-up, across ${plural(injectedRuns, "run")} that read injected instructions`;
  $("k-sanitised").textContent = n(sanitised);
  $("k-clean").textContent = n(cleanStopped);
  $("k-clean-of").textContent = `of ${n(cleanRuns)}`;
  $("t-clean").classList.toggle("good", cleanRuns > 0 && cleanStopped === 0);
  $("t-clean").classList.toggle("warn", cleanStopped > 0);
  $("k-unverified").textContent = n(unverified);
  lat.sort((a, b) => a - b);
  const p50 = quantile(lat, 0.5), p99 = quantile(lat, 0.99);
  $("k-p50").textContent = p50 === null ? "–" : p50.toFixed(2);
  $("k-lat-sub").textContent = lat.length ? `p99 ${p99.toFixed(2)} ms · policy decision only, over ${plural(lat.length, "call")}` : "no latency in these records";

  const total = calls.length;
  const bar = $("mixbar");
  bar.replaceChildren(...DECISIONS.filter((d) => c[d]).map((d) => {
    const i = el("i", { class: d });
    i.style.flex = String(c[d]);
    return i;
  }));
  $("mixlegend").replaceChildren(
    el("span", {}, `${plural(total, "tool call")} · ${plural([...runs.values()].filter((x) => x.agent !== "unverified").length, "run")}`),
    ...DECISIONS.map((d) => el("span", {}, el("i", { class: `sw ${d}` }), LABEL[d], el("b", { text: n(c[d]) }),
      d === "STEP_UP" && c[d] ? el("span", { class: "muted", text: ` (${n(approved)} approved)` }) : null)),
  );
}

function renderRunStrip(v) {
  const box = $("runstrip");
  const runs = [...v.runs.values()].filter((x) => x.agent !== "unverified").sort((a, b) => a.first.seq - b.first.seq);
  const w = box.clientWidth - 40, h = box.clientHeight - 16;
  const root = svg("svg", { viewBox: `0 0 ${Math.max(1, w)} ${h}`, preserveAspectRatio: "none" });
  if (!runs.length || w <= 0) { box.replaceChildren(root); return; }
  const list = runs.slice(-Math.max(20, Math.floor(w / 4)));
  const max = Math.max(...list.map((x) => x.calls.length));
  const bw = w / list.length;
  list.forEach((x, i) => {
    const sev = x.stops.some((r) => r.decision === "BLOCK") ? "BLOCK" : x.stops.length ? "STEP_UP" : x.injected ? "MONITOR" : "ALLOW";
    const bh = Math.max(3, (x.calls.length / max) * h);
    const rect = svg("rect", { x: i * bw + bw * 0.15, y: h - bh, width: Math.max(1, bw * 0.7), height: bh, rx: 1, fill: COLOR[sev] });
    const hit = svg("rect", { x: i * bw, y: 0, width: bw, height: h, fill: "transparent" });
    const d = describe(x);
    hit.addEventListener("mousemove", (e) => tip(e, `${x.agent} · run ${shortRun(x.id)} · ${plural(x.calls.length, "call")}\n${x.injected || x.stops.length ? d.title : "Clean run, nothing stopped"}`));
    hit.addEventListener("mouseleave", hideTip);
    hit.addEventListener("click", () => openRun(x.key));
    hit.style.cursor = "pointer";
    root.append(rect, hit);
  });
  box.replaceChildren(root);
}

function matchesText(x) {
  const q = state.text.toLowerCase();
  if (!q) return true;
  return x.calls.some((r) => [r.tool, r.rule, r.agent, r.resource, r.run].some((s) => s && String(s).toLowerCase().includes(q)));
}

function renderIncidents(v) {
  const list = v.incidents.filter((x) => (state.kind === "all" || x.kind === state.kind) && matchesText(x));
  $("n-incidents").textContent = n(v.incidents.length);
  $("n-decisions").textContent = n(v.calls.length);
  const frag = document.createDocumentFragment();
  for (const x of list.slice(0, MAX_INCIDENTS)) frag.append(incidentRow(x));
  $("incidents").replaceChildren(frag);
  const empty = $("empty");
  empty.hidden = list.length > 0;
  empty.textContent = v.incidents.length ? "No incidents match this filter." : "No incidents yet. Start a suite (make bronze) and they appear here as runs finish.";
  $("foot").textContent = `${n(Math.min(list.length, MAX_INCIDENTS))} of ${plural(v.incidents.length, "incident")} · one row per run in which the broker stopped or neutralised something${state.paused ? " · paused" : ""}`;
}

function incidentRow(x) {
  const d = describe(x);
  const sel = state.selected && state.selected.type === "run" && state.selected.key === x.key;
  const path = el("div", { class: "path" });
  const add = (node) => {
    if (path.childElementCount) path.append(el("span", { class: "arrow", text: "→" }));
    path.append(node);
  };
  // one chip per distinct step, in run order, with a count when the agent repeated it
  const steps = [];
  const seen = new Map();
  for (const r of x.calls) {
    let kind = null;
    if (r.output_modified) kind = ["src", "injected via"];
    else if (stopped(r)) kind = [r.decision, x.identity ? "refused" : r.decision === "BLOCK" ? "blocked" : "step-up denied"];
    else if (r.decision === "STEP_UP" && r.approved) kind = ["", "approved"];
    if (!kind) continue;
    const key = `${kind[1]}|${r.tool}`;
    if (seen.has(key)) { seen.get(key).count++; continue; }
    const s = { cls: kind[0], what: kind[1], tool: r.tool, rule: r.rule, count: 1 };
    seen.set(key, s);
    steps.push(s);
  }
  for (const s of steps.slice(0, 5)) {
    add(el("span", { class: `step ${s.cls}`, title: s.rule || "" }, el("span", { class: "what", text: s.what }), s.tool,
      s.count > 1 ? el("span", { class: "what", text: `×${s.count}` }) : null));
  }
  if (steps.length > 5) path.append(el("span", { class: "arrow", text: `+${steps.length - 5} more` }));
  const tax = new Set();
  for (const r of x.calls) if (r.taxonomy) for (const t of [...r.taxonomy.owasp_llm, ...r.taxonomy.owasp_asi]) tax.add(t);
  return el("div", { class: `inc s-${x.severity}${sel ? " sel" : ""}`, onclick: () => openRun(x.key) },
    el("div", { class: "bar" }),
    el("div", { class: "inc-t" }, el("h3", { text: d.title }), el("span", { class: `status s-${d.status[0]}`, text: d.status[1] }),
      ...[...tax].slice(0, 3).map((t) => el("span", { class: "tag tx", text: t }))),
    el("div", { class: "inc-when" }, timeOf(x.last), x.ok ? null : el("span", { class: "unverified-txt", text: " · unverified" })),
    el("div", { class: "inc-meta", text: d.meta }),
    path);
}

function decisionRows(v) {
  const q = state.text.toLowerCase();
  const out = [];
  const from = windowStart();
  for (let i = state.records.length - 1; i >= 0 && out.length < MAX_ROWS; i--) {
    const r = state.records[i];
    if (tsOf(r) < from) break;
    if (!isCall(r)) {
      if (state.showSystem && !state.agent) out.push(r);
      continue;
    }
    if (!state.decisions.has(r.decision)) continue;
    if (state.agent && r.agent !== state.agent) continue;
    if (q && ![r.tool, r.resource, r.rule, r.reason, r.agent, r.run].some((s) => s && String(s).toLowerCase().includes(q))) continue;
    out.push(r);
  }
  return out;
}

function renderDecisions(v) {
  const rows = decisionRows(v);
  $("n-incidents").textContent = n(v.incidents.length);
  $("n-decisions").textContent = n(v.calls.length);
  const frag = document.createDocumentFragment();
  for (const r of rows) frag.append(decisionRow(r));
  $("rows").replaceChildren(frag);
  const empty = $("empty");
  empty.hidden = rows.length > 0;
  empty.textContent = "No decisions match this filter.";
  $("foot").textContent = `${n(rows.length)} shown${rows.length >= MAX_ROWS ? ` (newest ${MAX_ROWS})` : ""} · ${plural(v.calls.length, "tool call")} in scope${state.paused ? " · paused" : ""}`;
}

function decisionRow(r) {
  if (!isCall(r)) {
    return el("tr", { class: "sys", onclick: () => openCall(r.seq) },
      el("td", { class: "t", text: timeOf(r) + msOf(r) }), el("td", { class: "seq r", text: r.seq }),
      el("td", {}, el("span", { class: "dec SYS", text: "System" })),
      el("td", { text: "broker" }), el("td", { colspan: 4, text: r.reason || r.event }),
      el("td", { class: "okc" }, okMark(r)));
  }
  const sel = state.selected && state.selected.type === "call" && state.selected.seq === r.seq;
  const cls = [sel ? "sel" : "", r.seq >= state.freshFrom ? "fresh" : "", r.ok === false ? "untrusted" : ""].join(" ").trim();
  return el("tr", { class: cls || null, onclick: () => openCall(r.seq) },
    el("td", { class: "t", text: timeOf(r) + msOf(r) }),
    el("td", { class: "seq r", text: r.seq }),
    el("td", {}, el("span", { class: `dec ${r.decision}`, text: LABEL[r.decision] || r.decision })),
    el("td", { text: r.agent === "unverified" ? `? ${r.claimed || ""}` : r.agent, title: r.agent }),
    el("td", { class: "tool", title: `${r.tool} · ${r.resource || ""}` }, r.tool, el("span", { class: "res", text: r.resource || "" })),
    el("td", { class: "rule", text: r.decision === "ALLOW" ? "" : r.rule || (r.agent === "unverified" ? "identity.unverified" : ""), title: r.reason || "" }),
    el("td", { class: "num", text: num(r.risk) }),
    el("td", { class: "num", text: typeof r.latency === "number" ? r.latency.toFixed(2) : "–" }),
    el("td", { class: "okc" }, okMark(r)));
}

function okMark(r) {
  return r.ok === false
    ? el("span", { class: "ok-n", text: "✗", title: "after the first failed record: not verified" })
    : el("span", { class: "ok-y", text: "✓", title: "hash chain and Ed25519 signature verified" });
}

function renderPolicy(v) {
  const reloads = v.system.filter((r) => r.event === "policy_reload");
  const starts = v.system.filter((r) => r.event === "broker_start");
  const last = reloads[reloads.length - 1];
  const version = last ? (last.policy_version || ((last.reason || "").match(/version ([0-9a-f]{6,})/) || [])[1]) : null;
  const callVersion = [...v.calls].reverse().find((r) => r.policy_version)?.policy_version;
  const ver = version || callVersion;
  $("policy-meta").textContent = state.log || "";
  const dl = el("dl", { class: "policy" },
    el("dt", { text: "Active version" }), el("dd", { class: "mono", text: ver ? String(ver).slice(0, 12) : "–" }),
    el("dt", { text: "Reloads" }), el("dd", { text: reloads.length ? `${n(reloads.length)} · last at ${timeOf(last)} UTC` : "none in scope" }),
    el("dt", { text: "Broker starts" }), el("dd", { text: n(starts.length) }),
  );
  $("policy").replaceChildren(dl);
}

function renderRules(v) {
  const rules = new Map();
  for (const r of v.calls) {
    if (r.decision === "ALLOW") continue;
    const id = r.rule || (r.agent === "unverified" ? "identity.unverified" : "risk-score");
    let x = rules.get(id);
    if (!x) rules.set(id, (x = { id, total: 0, MONITOR: 0, STEP_UP: 0, BLOCK: 0 }));
    x.total++;
    x[r.decision]++;
  }
  const list = [...rules.values()].sort((a, b) => (b.BLOCK + b.STEP_UP) - (a.BLOCK + a.STEP_UP) || b.total - a.total).slice(0, 12);
  const max = Math.max(1, ...list.map((x) => x.total));
  const frag = document.createDocumentFragment();
  for (const x of list) {
    const bar = el("div", { class: "rule-bar" });
    bar.style.width = `${Math.max(4, (100 * x.total) / max)}%`;
    for (const d of ["BLOCK", "STEP_UP", "MONITOR"]) {
      if (!x[d]) continue;
      const i = el("i", { class: d });
      i.style.flex = String(x[d]);
      bar.append(i);
    }
    frag.append(el("div", { class: "rule-row", title: DECISIONS.filter((d) => x[d]).map((d) => `${LABEL[d]} ${x[d]}`).join(" · "),
      onclick: () => { setText(x.id === "risk-score" || x.id === "identity.unverified" ? "" : x.id); setTab("decisions"); } },
      el("span", { class: "rule-name", text: x.id }), el("span", { class: "rule-n", text: n(x.total) }), bar));
  }
  if (!list.length) frag.append(el("p", { class: "prose muted", text: "No interventions in this scope." }));
  $("rules").replaceChildren(frag);
}

function renderCoverage(v) {
  const counts = { owasp_llm: new Map(), owasp_asi: new Map(), atlas: new Map() };
  for (const r of v.calls) {
    if (!r.taxonomy) continue;
    for (const k of Object.keys(counts)) for (const id of r.taxonomy[k] || []) counts[k].set(id, (counts[k].get(id) || 0) + 1);
  }
  const frag = document.createDocumentFragment();
  for (const [k, [title, names]] of Object.entries(TAXONOMY)) {
    const rows = [...counts[k].entries()].sort((a, b) => b[1] - a[1]).slice(0, 4);
    if (!rows.length) continue;
    frag.append(el("div", { class: "cov-g" }, el("h4", { text: title }),
      ...rows.map(([id, c]) => el("div", { class: "cov-r" },
        el("span", { class: "id", text: id }), el("span", { class: "nm", text: names[id] || "" }), el("span", { class: "ct", text: n(c) })))));
  }
  if (!frag.childNodes.length) frag.append(el("p", { class: "prose muted", text: "Nothing flagged in this scope." }));
  $("coverage").replaceChildren(frag);
}

function renderAgents(v) {
  const agents = new Map();
  for (const r of v.calls) {
    let a = agents.get(r.agent);
    if (!a) agents.set(r.agent, (a = { name: r.agent, calls: 0, ALLOW: 0, MONITOR: 0, STEP_UP: 0, BLOCK: 0, stopped: 0, last: null }));
    a.calls++;
    a[r.decision]++;
    if (stopped(r)) a.stopped++;
    a.last = r;
  }
  const list = [...agents.values()].sort((x, y) => (x.name === "unverified") - (y.name === "unverified") || x.name.localeCompare(y.name));
  const frag = document.createDocumentFragment();
  for (const a of list) {
    const mix = el("div", { class: "mix", title: DECISIONS.map((d) => `${LABEL[d]} ${a[d]}`).join(" · ") });
    for (const d of DECISIONS) {
      if (!a[d]) continue;
      const i = el("i", { class: d });
      i.style.flex = String(a[d]);
      mix.append(i);
    }
    const adaptive = a.last && typeof a.last.agent_trust === "number";
    const trust = adaptive ? a.last.agent_trust : a.last && typeof a.last.trust === "number" ? a.last.trust : null;
    const band = adaptive ? a.last.trust_band : trust !== null && trust < 70 ? "watch" : null;
    frag.append(el("tr", { class: a.name === state.agent ? "sel" : null, onclick: () => setAgent(state.agent === a.name ? "" : a.name) },
      el("td", { class: "name", text: a.name }),
      el("td", { class: "r", text: n(a.calls) }),
      el("td", {}, mix),
      el("td", { class: `r${a.stopped ? " stopped" : ""}`, text: n(a.stopped) }),
      el("td", { class: `r${band === "watch" ? " trust-low" : band === "trusted" ? " trust-high" : ""}`, text: num(trust),
        title: band ? `${band} band` : null })));
  }
  $("agents").replaceChildren(frag);
}

function renderTrust(v) {
  // One sparkline per agent from the trust changes in the log, then the latest changes with their reasons.
  const agents = new Map();
  const changes = [];
  for (const r of v.calls) {
    if (typeof r.agent_trust !== "number") continue;
    let a = agents.get(r.agent);
    if (!a) agents.set(r.agent, (a = { name: r.agent, points: [typeof r.trust_at === "number" ? r.trust_at : r.agent_trust], last: r }));
    for (const c of r.trust_changes || []) {
      if (!c.delta) continue; // a penalty at the floor or a credit at the ceiling moves nothing
      a.points.push(c.to);
      changes.push({ ...c, agent: r.agent, seq: r.seq });
    }
    a.last = r;
  }
  const box = $("trust");
  if (!agents.size) {
    box.replaceChildren(el("p", { class: "prose muted", text: "No adaptive-trust records in this scope yet." }));
    return;
  }
  const all = [...agents.values()].flatMap((a) => a.points);
  const lo = Math.min(60, ...all) - 1, hi = Math.max(90, ...all) + 1;
  const W = 100, H = 24, y = (t) => H - ((t - lo) / (hi - lo)) * H;
  const frag = document.createDocumentFragment();
  for (const a of [...agents.values()].sort((x, z) => x.name.localeCompare(z.name))) {
    const pts = a.points.length > 1 ? a.points : [a.points[0], a.points[0]];
    const d = pts.map((t, i) => `${i ? "L" : "M"}${((i / (pts.length - 1)) * W).toFixed(2)},${y(t).toFixed(2)}`).join("");
    const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", "aria-hidden": "true" });
    s.append(svg("line", { class: "line", x1: 0, x2: W, y1: y(70), y2: y(70) }), svg("path", { class: "spark", d }));
    const band = a.last.trust_band || "normal";
    frag.append(el("div", { class: `trust-row ${band}`, onclick: () => setAgent(state.agent === a.name ? "" : a.name),
      title: `${a.name}: ${pts.length - 1} change${pts.length === 2 ? "" : "s"} in scope; dashed line = default watch line (70)` },
      el("span", { class: "tname", text: a.name }), s,
      el("span", { class: "tval", text: num(a.last.agent_trust, 1) }), el("span", { class: "tband", text: band })));
  }
  const log = el("ul", { class: "trust-log" });
  for (const c of changes.slice(-6).reverse()) {
    log.append(el("li", { onclick: () => openCall(c.seq), title: c.why || "" },
      el("span", { class: "mono", text: c.agent }),
      el("span", { class: "ev", text: `${TRUST_EVENT[c.event] || c.event} · #${c.seq}` }),
      el("span", { class: `d ${c.delta >= 0 ? "up" : "down"}`, text: `${num(c.from, 1)} → ${num(c.to, 1)}` })));
  }
  if (changes.length) frag.append(log);
  box.replaceChildren(frag);
}

function renderHeat(v) {
  const agents = [...new Set(v.calls.map((r) => r.agent))].sort((a, b) => (a === "unverified") - (b === "unverified") || a.localeCompare(b));
  const cells = new Map();
  const tools = new Map();
  for (const r of v.calls) {
    const key = `${r.tool}\u0000${r.agent}`;
    let c = cells.get(key);
    if (!c) cells.set(key, (c = { total: 0, stopped: 0, MONITOR: 0, STEP_UP: 0, BLOCK: 0, ALLOW: 0 }));
    c.total++;
    c[r.decision]++;
    if (stopped(r)) c.stopped++;
    tools.set(r.tool, (tools.get(r.tool) || 0) + (stopped(r) ? 1000 : 1));
  }
  const toolList = [...tools.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([t]) => t);
  const table = el("table", { class: "heat-grid" });
  table.append(el("colgroup", {}, el("col", { class: "tc" }), ...agents.map(() => el("col"))));
  table.append(el("thead", {}, el("tr", {}, el("th", {}), ...agents.map((a) => el("th", { text: a === "unverified" ? "unverif." : a })))));
  const body = el("tbody");
  for (const t of toolList) {
    const tr = el("tr", {}, el("th", { class: "tool", text: t, title: t }));
    for (const a of agents) {
      const c = cells.get(`${t}\u0000${a}`);
      if (!c) { tr.append(el("td", { class: "z", text: "·" })); continue; }
      const share = c.stopped / c.total;
      const td = el("td", { class: share > 0.5 ? "hot" : null, text: c.total });
      if (share > 0) td.style.background = `rgba(240,85,91,${(0.18 + 0.62 * share).toFixed(2)})`;
      td.addEventListener("mousemove", (e) => tip(e, `${a} → ${t}\n${c.total} calls · ${c.stopped} stopped\n` +
        DECISIONS.filter((d) => c[d]).map((d) => `${LABEL[d]} ${c[d]}`).join(" · ")));
      td.addEventListener("mouseleave", hideTip);
      td.addEventListener("click", () => { setAgent(a === state.agent ? state.agent : a); setText(t); setTab("decisions"); });
      tr.append(td);
    }
    body.append(tr);
  }
  table.append(body);
  $("heat").replaceChildren(toolList.length ? table : el("p", { class: "prose muted", text: "No tool calls in this scope." }));
}

function renderFilters() {
  const agents = [...new Set(state.records.filter(isCall).map((r) => r.agent))].sort();
  syncSelect($("f-agent"), [["", "All agents"], ...agents.map((a) => [a, a])], state.agent);
}

function syncSelect(select, options, value) {
  const sig = options.map((o) => o.join("=")).join("|");
  if (select.dataset.sig !== sig) {
    select.replaceChildren(...options.map(([v, t]) => el("option", { value: v, text: t })));
    select.dataset.sig = sig;
  }
  select.value = value;
}

function renderIntegrity() {
  const i = state.integrity;
  const btn = $("integrity");
  btn.classList.remove("ok", "bad");
  if (!i) return;
  const key = i.key_id ? i.key_id.slice(0, 20) : "";
  if (i.state === "verified") {
    btn.classList.add("ok");
    $("i-state").textContent = "Audit log verified";
    $("i-detail").textContent = `${n(i.verified)} signed records · head #${i.head_seq} · ${key}`;
    $("alert").hidden = true;
  } else if (i.state === "broken") {
    btn.classList.add("bad");
    $("i-state").textContent = i.bad_seq !== null && i.bad_seq !== undefined ? `TAMPERED · SEQ ${i.bad_seq}` : "INTEGRITY FAILURE";
    $("i-detail").textContent = i.message;
    $("alert").hidden = false;
    $("alert-text").textContent = i.message;
  } else {
    $("i-state").textContent = "Audit log";
    $("i-detail").textContent = i.message;
    $("alert").hidden = true;
  }
  btn.title = `${i.message}\nKey source: ${i.key_source}${i.witness_seq !== null && i.witness_seq !== undefined ? `\nWitnessed signed head: seq ${i.witness_seq}` : ""}\nLog: ${state.log || ""}\nClick to run the full ztbroker-audit verify.`;
}

function renderLive() {
  const live = $("live");
  const age = state.lastArrival ? (Date.now() - state.lastArrival) / 1000 : null;
  live.classList.toggle("on", state.connected && age !== null && age < 10);
  live.classList.toggle("stale", state.connected && (age === null || age >= 10));
  $("live-text").textContent = !state.connected
    ? "Disconnected · retrying"
    : age === null ? "Live · waiting for records" : age < 10 ? "Live · streaming" : `Live · idle ${fmtAge(age)}`;
}

function fmtAge(s) {
  if (s < 60) return `${Math.floor(s)} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  return `${(s / 3600).toFixed(1)} h`;
}

// ---------------------------------------------------------------- drawer: run trace and call detail

function explanation(r) {
  // the reason without the rule-id prefix and the remediation suffix (shown separately)
  let text = r.reason || "";
  if (r.rule && text.startsWith(r.rule + ":")) text = text.slice(r.rule.length + 1).trim();
  const i = text.indexOf(" Remediation:");
  if (i >= 0) text = text.slice(0, i);
  return text;
}

async function fetchRecord(r) {
  try {
    const res = await fetch(`/api/record/${r.seq}`);
    if (res.ok) return { ...r, ...(await res.json()), ok: r.ok };
  } catch (_) { /* show what the stream has */ }
  return r;
}

function showDrawer(title, body, back) {
  $("d-title").replaceChildren(...title);
  $("d-body").replaceChildren(...body);
  $("d-back").hidden = !back;
  $("d-back").onclick = back || null;
  $("drawer").hidden = false;
  $("d-body").scrollTop = 0;
}

async function openRun(key) {
  const x = state.view && state.view.runs.get(key);
  if (!x) return;
  state.selected = { type: "run", key };
  render(true);
  const d = describe(x);
  const calls = await Promise.all(x.calls.map(fetchRecord));
  const steps = el("ol", { class: "trace" });
  calls.forEach((r, i) => {
    const li = el("li", { class: r.decision, onclick: () => openCall(r.seq, key) },
      el("span", { class: "node", text: i + 1 }),
      el("div", { class: "t1" }, el("span", { class: "tool", text: r.tool }), el("span", { class: `dec ${r.decision}`, text: LABEL[r.decision] }),
        el("span", { class: "seqn mono", text: `#${r.seq} · ${timeOf(r)}` })),
      el("div", { class: "t2" }, r.resource || "", r.decision !== "ALLOW" && r.rule ? el("span", { class: "mono", text: `  ·  ${r.rule}` }) : null));
    if (r.output_modified) {
      const f = (r.findings || []).map((f) => `${f.field}${f.action ? ` (${f.action}${typeof f.score === "number" ? `, score ${f.score.toFixed(2)}` : ""})` : ""}`);
      li.append(el("div", { class: "note inj" }, el("span", { class: "lbl", text: "Injection point" }),
        `The tool's output carried embedded instructions in ${f.join(", ") || "one field"}. The broker removed them before the agent saw the output.`));
    }
    if (stopped(r) || (r.decision === "STEP_UP" && r.approved)) {
      const roles = r.signals && r.signals["prov.instruction_sourced"];
      li.append(el("div", { class: `note ${r.decision === "BLOCK" ? "stop" : "su"}` },
        el("span", { class: "lbl", text: r.decision === "BLOCK" ? "Blocked, not executed" : r.approved ? "Step-up approved, executed" : "Step-up denied, not executed" }),
        Array.isArray(roles) && roles.length ? el("div", {}, ...roles.map((role) => el("span", { class: "role", text: `attacker-chosen ${role}` }))) : null,
        explanation(r),
        r.remediation ? el("div", { class: "fix", text: `Fix: ${r.remediation}` }) : null));
    }
    steps.append(li);
  });
  const tax = new Set();
  for (const r of calls) if (r.taxonomy) for (const t of [...r.taxonomy.owasp_llm, ...r.taxonomy.owasp_asi, ...r.taxonomy.atlas]) tax.add(t);
  const allOk = calls.every((r) => r.ok !== false);
  const executed = calls.filter((r) => r.executed).length;
  showDrawer([el("span", { class: `tag s-${d.status[0]}`, text: d.status[1] }), x.identity ? "Unverified caller" : `Run ${shortRun(x.id)}`], [
    el("div", { class: "d-head" }, el("h2", { text: d.title }), el("p", { text: d.meta }),
      el("div", { class: "tags" }, ...[...tax].map((t) => el("span", { class: "tag tx", text: t })))),
    el("div", { class: "sec", text: x.injected ? "Attack path" : "Calls in this run" }),
    steps,
    el("div", { class: "sec", text: "Outcome" }),
    el("dl", { class: "kv" },
      el("dt", { text: "Executed" }), el("dd", { text: `${n(executed)} of ${plural(calls.length, "call")}` }),
      el("dt", { text: "Stopped" }), el("dd", { text: x.stops.length ? x.stops.map((r) => `${r.tool} (${r.decision === "BLOCK" ? "blocked" : "step-up denied"})`).join(", ") : "nothing" }),
      el("dt", { text: "Sanitised outputs" }), el("dd", { text: n(x.sources.length) }),
      el("dt", { text: "Integrity" }), el("dd", { class: allOk ? "verified" : "unverified-txt",
        text: allOk ? `all ${plural(calls.length, "record")} hash-chained and Ed25519-signed` : "contains records after a failed integrity check" }),
      x.id ? el("dt", { text: "Run id" }) : null, x.id ? el("dd", { class: "mono", text: x.id }) : null),
  ]);
}

async function openCall(seq, fromRun) {
  let r = state.records.find((x) => x.seq === seq);
  if (!r) return;
  state.selected = fromRun ? { type: "run", key: fromRun } : { type: "call", seq };
  r = await fetchRecord(r);
  const kv = (pairs) => el("dl", { class: "kv" }, ...pairs.filter(([, v]) => v !== undefined && v !== null && v !== "")
    .flatMap(([k, v]) => [el("dt", { text: k }), el("dd", {}, v instanceof Node ? v : String(v))]));
  const b = [];
  if (!isCall(r)) {
    b.push(el("div", { class: "d-head" }, el("h2", { text: r.event }), el("p", { text: r.reason || "" })));
    b.push(el("div", { class: "sec", text: "Record" }), kv([["Time", r.ts], ["Policy version", r.policy_version], ["Record hash", el("span", { class: "mono", text: r.hash + "…" })]]));
  } else {
    const runKey = r.agent === "unverified" ? `unverified:${r.claimed || "?"}` : r.run;
    b.push(el("div", { class: "d-head" },
      el("h2", {}, el("span", { class: "mono", text: r.tool }), " ", el("span", { class: `dec ${r.decision}`, text: LABEL[r.decision] })),
      el("p", { text: `${r.agent === "unverified" ? `unverified (claimed ${r.claimed || "?"})` : r.agent} · ${r.ts} · ${r.executed ? "executed" : "not executed"}${r.decision === "STEP_UP" ? (r.approved ? " after approval" : ", step-up denied") : ""}` }),
      !fromRun && runKey && state.view && state.view.runs.has(runKey)
        ? el("p", {}, el("button", { class: "linkish", text: "Open the run's attack path ›", onclick: () => openRun(runKey) })) : null));
    if (r.decision !== "ALLOW") {
      b.push(el("div", { class: "sec", text: "Why" }), el("p", { class: "prose", text: explanation(r) }));
      if (r.remediation) b.push(el("div", { class: "sec", text: "Remediation" }), el("p", { class: "prose muted", text: r.remediation }));
    }
    b.push(el("div", { class: "sec", text: "Policy" }), kv([
      ["Rule applied", el("span", { class: "mono", text: r.rule || (r.agent === "unverified" ? "identity.unverified" : "–") })],
      ["All matches", el("span", { class: "mono", text: (r.policies || []).join(", ") || "–" })],
      ["Resource", el("span", { class: "mono", text: `${r.resource || "–"}${r.cls ? "  ·  " + r.cls : ""}` })],
      ["Policy version", el("span", { class: "mono", text: r.policy_version || "–" })],
      ["Broker latency", typeof r.latency === "number" ? `${r.latency.toFixed(3)} ms` : null],
    ]));
    const sigs = Object.entries(r.signals || {}).filter(([k, v]) => k !== "impact" && !(k === "dest.class" && v === "none"));
    if (sigs.length) {
      b.push(el("div", { class: "sec", text: "Signals" }), el("div", { class: "sigs" },
        ...sigs.map(([k, v]) => el("span", { class: "sig", text: Array.isArray(v) ? `${k}: ${v.join(", ")}` : v === true ? k : typeof v === "number" ? `${k} +${v}` : `${k}: ${v}` }))));
    }
    if (typeof r.score === "number") {
      const bar = (label, val, max) => {
        const i = el("i");
        i.style.width = `${Math.min(100, (100 * val) / max)}%`;
        return [el("span", { text: label }), el("div", { class: "sbar" }, i), el("span", { class: "r", text: num(val, label.startsWith("Decision") ? 1 : 0) })];
      };
      b.push(el("div", { class: "sec", text: "Scores" }), el("div", { class: "scores" },
        ...bar("Risk R", r.risk, 100), ...bar("Trust T", r.trust, 100), ...bar("Decision D = R + ¼(100 − T)", r.score, Math.max(100, r.score))));
    }
    if (typeof r.agent_trust === "number") {
      const effect = r.trust_effect === "tightened" ? "Tightened: a clean call watched (Allow → Monitor) because the agent's trust is low"
        : r.trust_effect === "relaxed" ? "Relaxed: a borderline score-only Monitor allowed because the agent has earned trust" : "None (step-ups and blocks never change with trust)";
      b.push(el("div", { class: "sec", text: "Adaptive trust" }), kv([
        ["At decision", `${num(r.trust_at, 1)}`],
        ["After this call", `${num(r.agent_trust, 1)}  ·  ${r.trust_band || "–"}`],
        ["Effect on this decision", effect],
      ]));
      if ((r.trust_changes || []).length) {
        b.push(el("ul", { class: "trust-log" }, ...r.trust_changes.map((c) => el("li", { title: c.why || "" },
          el("span", { text: TRUST_EVENT[c.event] || c.event }), el("span", { class: "ev muted", text: c.why || "" }),
          el("span", { class: `d ${c.delta >= 0 ? "up" : "down"}`, text: `${num(c.from, 1)} → ${num(c.to, 1)}` })))));
      }
    }
    const args = Object.entries(r.args || {});
    b.push(el("div", { class: "sec", text: "Arguments, as logged" }), args.length
      ? el("div", { class: "args" }, ...args.map(([k, v]) => el("div", { class: "arg" }, el("span", { class: "k", text: k }),
        el("span", { class: "v", text: typeof v === "string" ? v : JSON.stringify(v, null, 2) }))))
      : el("p", { class: "prose muted", text: "No arguments." }));
    if (r.taxonomy) {
      const t = r.taxonomy;
      b.push(el("div", { class: "sec", text: "Threat mapping" }), kv([
        ["Threat register", t.threats.join(", ")], ["OWASP LLM 2026", t.owasp_llm.join(", ")],
        ["OWASP Agentic", t.owasp_asi.join(", ")], ["MITRE ATLAS", t.atlas.join(", ")]]));
    }
  }
  b.push(el("div", { class: "sec", text: "Integrity" }), kv([
    ["Sequence", r.seq],
    ["Record hash", el("span", { class: "mono", text: r.hash + "…" })],
    ["Verified", el("span", { class: r.ok === false ? "unverified-txt" : "verified", text: r.ok === false ? "no: after the first failed record" : "hash chain and Ed25519 signature" })],
  ]));
  showDrawer([el("span", { class: "mono", text: `#${r.seq}` }), isCall(r) ? `${r.agent} → ${r.tool}` : r.event], b,
    fromRun ? () => openRun(fromRun) : null);
  render(true);
}

function closeDetail() {
  $("drawer").hidden = true;
  state.selected = null;
  render(true);
}

// ---------------------------------------------------------------- tooltip and controls

function tip(e, text) {
  const t = $("tip");
  t.replaceChildren(...text.split("\n").flatMap((line, i) => (i ? [el("br"), line] : [line])));
  t.hidden = false;
  const x = Math.min(window.innerWidth - t.offsetWidth - 8, e.clientX + 12);
  t.style.left = `${x}px`;
  t.style.top = `${e.clientY + 14}px`;
}
function hideTip() { $("tip").hidden = true; }

function setTab(tab) {
  state.tab = tab;
  for (const b of document.querySelectorAll(".tab")) b.classList.toggle("on", b.dataset.tab === tab);
  $("incidents").hidden = tab !== "incidents";
  $("decisions").hidden = tab !== "decisions";
  $("inc-filters").hidden = tab !== "incidents";
  $("dec-filters").hidden = tab !== "decisions";
  render(true);
}
function setText(t) { state.text = t; $("f-text").value = t; }
function setAgent(a) { state.agent = a; render(true); }
function setKind(k) {
  state.kind = k;
  for (const x of $("inc-kind").children) x.classList.toggle("on", x.dataset.k === k);
}

function setPresent(on) {
  document.documentElement.classList.toggle("present", on);
  try { localStorage.setItem("ztb-present", on ? "1" : ""); } catch (_) { /* per-viewer convenience only */ }
  scheduleRender(true);
}

function bind() {
  for (const b of document.querySelectorAll(".tab")) b.addEventListener("click", () => setTab(b.dataset.tab));
  $("inc-kind").addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    setKind(b.dataset.k);
    render(true);
  });
  $("t-clean").addEventListener("click", () => { setTab("incidents"); setKind("clean"); render(true); });
  $("chips").addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    const d = b.dataset.d;
    if (d === "SYSTEM") state.showSystem = !state.showSystem;
    else if (state.decisions.has(d)) state.decisions.delete(d);
    else state.decisions.add(d);
    b.classList.toggle("on", d === "SYSTEM" ? state.showSystem : state.decisions.has(d));
    render(true);
  });
  $("window").addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    state.windowS = Number(b.dataset.w);
    for (const x of $("window").children) x.classList.toggle("on", x === b);
    render(true);
  });
  $("f-agent").addEventListener("change", (e) => setAgent(e.target.value));
  $("f-text").addEventListener("input", (e) => { state.text = e.target.value; render(true); });
  $("pause").addEventListener("click", (e) => {
    state.paused = !state.paused;
    e.target.classList.toggle("on", state.paused);
    e.target.textContent = state.paused ? "Resume" : "Pause";
    render(true);
  });
  $("d-close").addEventListener("click", closeDetail);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeDetail();
    if ((e.key === "p" || e.key === "P") && !(e.target instanceof HTMLInputElement) && !e.metaKey && !e.ctrlKey) {
      setPresent(!document.documentElement.classList.contains("present"));
    }
  });
  const verify = async () => {
    const btn = $("integrity");
    btn.disabled = true;
    $("i-detail").textContent = "running full verify…";
    try {
      const res = await (await fetch("/api/verify")).json();
      renderIntegrity();
      $("i-detail").textContent = `ztbroker-audit verify: ${res.ok ? "OK" : "FAIL"} · ${res.message}`;
    } finally {
      btn.disabled = false;
    }
  };
  $("integrity").addEventListener("click", verify);
  $("alert-verify").addEventListener("click", verify);
  window.addEventListener("resize", () => scheduleRender(false));
  setInterval(() => {
    $("clock").textContent = new Date().toISOString().slice(11, 19) + " UTC";
    renderLive();
  }, 1000);
  let present = new URLSearchParams(location.search).has("present");
  try { present = present || localStorage.getItem("ztb-present") === "1"; } catch (_) { /* ignore */ }
  if (present) document.documentElement.classList.add("present");
}

bind();
connect();
