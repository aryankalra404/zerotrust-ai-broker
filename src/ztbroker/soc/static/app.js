// ZeroTrust AI SOC console. Plain JS, no dependencies. Every value from the log is rendered as text (never as
// HTML): tool arguments carry attacker-written strings.
"use strict";

const DECISIONS = ["ALLOW", "MONITOR", "STEP_UP", "BLOCK"];
const COLOR = { ALLOW: "#3fae7a", MONITOR: "#4b8cf0", STEP_UP: "#d99a33", BLOCK: "#e5484d" };
const LABEL = { ALLOW: "ALLOW", MONITOR: "MONITOR", STEP_UP: "STEP-UP", BLOCK: "BLOCK" };
const MAX_ROWS = 400;
const MAX_CARDS = 150;
const SVGNS = "http://www.w3.org/2000/svg";

const state = {
  records: [],
  generation: null,
  integrity: null,
  windowS: 0,
  decisions: new Set(DECISIONS),
  showSystem: false,
  agent: "",
  run: "",
  text: "",
  paused: false,
  selectedSeq: null,
  chartAgent: null,
  lastArrival: 0,
  freshFrom: Infinity,
  connected: false,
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
const pct = (a, b) => (b ? `${((100 * a) / b).toFixed(1)}%` : "–");
const isCall = (r) => r.event === "tool_call";
const tsOf = (r) => (r._t ??= Date.parse(r.ts));
const timeOf = (r) => (r.ts || "").slice(11, 23);
const shortRun = (id) => (id ? id.slice(0, 6) : "–");
const num = (v, d = 0) => (v === null || v === undefined || Number.isNaN(v) ? "–" : Number(v).toFixed(d));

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
    $("logpath").textContent = s.log;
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

// ---------------------------------------------------------------- selection

function windowStart() {
  if (!state.windowS) return -Infinity;
  return Date.now() - state.windowS * 1000;
}

function scoped() {
  // records in the time window, for the agent / run filters (KPIs, charts, heatmap)
  const from = windowStart();
  return state.records.filter(
    (r) => isCall(r) && tsOf(r) >= from && (!state.agent || r.agent === state.agent) && (!state.run || r.run === state.run),
  );
}

function streamRows() {
  const from = windowStart();
  const q = state.text.toLowerCase();
  const out = [];
  for (let i = state.records.length - 1; i >= 0 && out.length < MAX_ROWS; i--) {
    const r = state.records[i];
    if (tsOf(r) < from) break;
    if (!isCall(r)) {
      if (state.showSystem && !state.agent && !state.run) out.push(r);
      continue;
    }
    if (!state.decisions.has(r.decision)) continue;
    if (state.agent && r.agent !== state.agent) continue;
    if (state.run && r.run !== state.run) continue;
    if (q && ![r.tool, r.resource, r.rule, r.reason, r.agent].some((v) => v && String(v).toLowerCase().includes(q))) continue;
    out.push(r);
  }
  return out;
}

// ---------------------------------------------------------------- render

function render(full) {
  const calls = scoped();
  renderKpis(calls);
  renderTimeline(calls);
  if (!state.paused || full) renderStream();
  renderCards(calls);
  renderAgents(calls);
  renderChart(calls);
  renderHeat(calls);
  renderFilters();
  renderIntegrity();
  renderLive();
  state.freshFrom = Infinity;
}

function renderKpis(calls) {
  const c = { ALLOW: 0, MONITOR: 0, STEP_UP: 0, BLOCK: 0 };
  let stopped = 0, approved = 0, denied = 0, sanitised = 0;
  const lat = [];
  for (const r of calls) {
    c[r.decision] = (c[r.decision] || 0) + 1;
    if (r.executed === false && (r.decision === "BLOCK" || r.decision === "STEP_UP")) stopped++;
    if (r.decision === "STEP_UP") (r.approved ? approved++ : denied++);
    if (r.output_modified) sanitised++;
    if (typeof r.latency === "number") lat.push(r.latency);
  }
  lat.sort((a, b) => a - b);
  const total = calls.length;
  $("k-calls").textContent = n(total);
  $("k-allow").textContent = n(c.ALLOW);
  $("k-monitor").textContent = n(c.MONITOR);
  $("k-stepup").textContent = n(c.STEP_UP);
  $("k-block").textContent = n(c.BLOCK);
  $("k-allow-p").textContent = pct(c.ALLOW, total);
  $("k-monitor-p").textContent = pct(c.MONITOR, total);
  $("k-stepup-p").textContent = c.STEP_UP ? `${approved} approved · ${denied} denied` : pct(0, total);
  $("k-block-p").textContent = pct(c.BLOCK, total);
  $("k-stopped").textContent = n(stopped);
  $("k-sanitised").textContent = n(sanitised);
  const p50 = quantile(lat, 0.5), p99 = quantile(lat, 0.99);
  $("k-p50").textContent = p50 === null ? "–" : p50.toFixed(p50 < 10 ? 2 : 1);
  $("k-p99").textContent = p99 === null ? "–" : p99.toFixed(p99 < 10 ? 2 : 1);
  $("k-lat-n").textContent = lat.length ? `ms · ${n(lat.length)} samples` : "no latency in these records";
  if (total >= 2) {
    const span = (tsOf(calls[calls.length - 1]) - tsOf(calls[0])) / 60000;
    $("k-rate").textContent = span > 0.05 ? `${(total / span).toFixed(1)} / min` : " ";
  } else $("k-rate").textContent = " ";
  const scope = $("k-scope");
  scope.replaceChildren(
    el("b", { text: state.agent || "all agents" }), " · ",
    el("b", { text: state.run ? `run ${shortRun(state.run)}` : "all runs" }), el("br"),
    state.windowS ? `last ${state.windowS >= 3600 ? state.windowS / 3600 + " h" : state.windowS / 60 + " min"}` : "whole log",
  );
}

function renderTimeline(calls) {
  const box = $("timeline");
  const w = box.clientWidth - 28, h = box.clientHeight - 8;
  const root = svg("svg", { viewBox: `0 0 ${w} ${h}`, preserveAspectRatio: "none" });
  if (!calls.length || w <= 0) { box.replaceChildren(root); return; }
  const t0 = state.windowS ? windowStart() : tsOf(calls[0]);
  const t1 = Math.max(Date.now(), tsOf(calls[calls.length - 1]));
  const span = Math.max(1000, (state.windowS ? Date.now() : tsOf(calls[calls.length - 1])) - t0);
  const bins = Math.max(10, Math.min(90, Math.floor(w / 9)));
  const size = span / bins;
  const counts = Array.from({ length: bins }, () => ({ ALLOW: 0, MONITOR: 0, STEP_UP: 0, BLOCK: 0, total: 0 }));
  for (const r of calls) {
    const i = Math.min(bins - 1, Math.max(0, Math.floor((tsOf(r) - t0) / size)));
    counts[i][r.decision]++;
    counts[i].total++;
  }
  const max = Math.max(1, ...counts.map((b) => b.total));
  const plotH = h - 16, bw = w / bins;
  root.append(svg("line", { x1: 0, x2: w, y1: plotH + 0.5, y2: plotH + 0.5, class: "gridline" }));
  counts.forEach((b, i) => {
    let y = plotH;
    for (const d of DECISIONS) {
      if (!b[d]) continue;
      const bh = Math.max(1, (b[d] / max) * (plotH - 4));
      y -= bh;
      root.append(svg("rect", { x: i * bw + 1, y, width: Math.max(1, bw - 2), height: bh, fill: COLOR[d] }));
    }
    const hit = svg("rect", { x: i * bw, y: 0, width: bw, height: plotH, fill: "transparent" });
    const from = new Date(t0 + i * size).toISOString().slice(11, 19);
    hit.addEventListener("mousemove", (e) => tip(e, `${from} UTC · ${b.total} calls\n` +
      DECISIONS.filter((d) => b[d]).map((d) => `${LABEL[d]} ${b[d]}`).join(" · ")));
    hit.addEventListener("mouseleave", hideTip);
    root.append(hit);
  });
  const label = (x, text, anchor) => {
    const t = svg("text", { x, y: h - 2, class: "axis", "text-anchor": anchor });
    t.textContent = text;
    root.append(t);
  };
  label(0, new Date(t0).toISOString().slice(11, 19), "start");
  label(w, new Date(t0 + span).toISOString().slice(11, 19), "end");
  const mt = svg("text", { x: 0, y: 9, class: "axis" });
  mt.textContent = `max ${max} / ${size >= 60000 ? (size / 60000).toFixed(1) + " min" : Math.round(size / 1000) + " s"}`;
  root.append(mt);
  void t1;
  box.replaceChildren(root);
}

function renderStream() {
  const rows = streamRows();
  const body = $("rows");
  const frag = document.createDocumentFragment();
  for (const r of rows) frag.append(streamRow(r));
  body.replaceChildren(frag);
  $("empty").hidden = rows.length > 0;
  const total = state.records.filter(isCall).length;
  $("stream-foot").textContent =
    `${n(rows.length)} shown${rows.length >= MAX_ROWS ? " (newest " + MAX_ROWS + ")" : ""} · ${n(total)} tool calls in log` +
    (state.paused ? " · paused" : "");
}

function streamRow(r) {
  if (!isCall(r)) {
    return el("tr", { class: "sys", onclick: () => openDetail(r) },
      el("td", { class: "t", text: timeOf(r) }), el("td", { class: "seq r", text: r.seq }),
      el("td", {}, el("span", { class: "pill SYS", text: "SYSTEM" })),
      el("td", { text: "broker" }), el("td", { text: r.event }),
      el("td", { class: "res", colspan: 7, text: r.reason || "" }),
      el("td", {}, okMark(r)));
  }
  const cls = ["", r.seq === state.selectedSeq ? "sel" : "", r.seq >= state.freshFrom ? "fresh" : "", r.ok === false ? "untrusted" : ""]
    .join(" ").trim();
  return el("tr", { class: cls || null, onclick: () => openDetail(r) },
    el("td", { class: "t", text: timeOf(r) }),
    el("td", { class: "seq r", text: r.seq }),
    el("td", {}, el("span", { class: `pill ${r.decision}`, text: LABEL[r.decision] || r.decision })),
    el("td", { text: r.agent === "unverified" ? `? ${r.claimed || ""}` : r.agent, title: r.agent }),
    el("td", { text: r.tool, title: r.tool }),
    el("td", { class: "res", text: r.resource, title: r.resource }),
    el("td", { class: "rule", text: r.rule || (r.agent === "unverified" ? "identity.unverified" : ""), title: r.reason }),
    el("td", { class: "num", text: num(r.risk) }),
    el("td", { class: "num", text: num(r.trust) }),
    el("td", { class: "num", text: num(r.score) }),
    el("td", { class: "num", text: typeof r.latency === "number" ? r.latency.toFixed(2) : "–" }),
    el("td", { class: "run", text: shortRun(r.run), title: r.run }),
    el("td", {}, okMark(r)));
}

function okMark(r) {
  return r.ok === false
    ? el("span", { class: "ok-n", text: "✗", title: "after the first failed record: not verified" })
    : el("span", { class: "ok-y", text: "✓", title: "hash chain and Ed25519 signature verified" });
}

function signalTags(r, limit) {
  const tags = [];
  for (const [k, v] of Object.entries(r.signals || {})) {
    if (k === "impact" || k === "dest.class" && v === "none") continue;
    let text = k;
    if (Array.isArray(v)) text += `: ${v.join(", ")}`;
    else if (typeof v === "number" && !k.startsWith("ledger")) text += ` +${v}`;
    else if (typeof v === "string" || typeof v === "boolean") text += v === true ? "" : `: ${v}`;
    tags.push(text);
  }
  for (const f of r.findings || []) tags.push(`output.${f.action || "finding"}: ${f.field || ""}`);
  return tags.slice(0, limit);
}

function taxTags(r) {
  const t = r.taxonomy;
  if (!t) return [];
  return [...t.owasp_llm, ...t.owasp_asi, ...t.atlas];
}

function renderCards(calls) {
  const flagged = calls.filter((r) => r.decision !== "ALLOW");
  $("flag-count").textContent = `${n(flagged.length)} non-allow`;
  const box = $("cards");
  const frag = document.createDocumentFragment();
  const list = flagged.slice(-MAX_CARDS).reverse();
  for (const r of list) {
    const why = explanation(r);
    frag.append(el("div", { class: `card ${r.decision}`, onclick: () => openDetail(r) },
      el("div", { class: "c1" },
        el("span", { class: `pill ${r.decision}`, text: LABEL[r.decision] }),
        el("span", { class: "who", text: `${r.agent === "unverified" ? "unverified (" + (r.claimed || "?") + ")" : r.agent} → ${r.tool}` }),
        el("span", { class: "when", text: `#${r.seq} · ${timeOf(r).slice(0, 8)}` })),
      el("div", { class: "rule", text: `${r.rule || "identity.unverified"}${r.executed ? " · executed" : " · not executed"}${r.decision === "STEP_UP" ? (r.approved ? " · approved" : " · denied") : ""}` }),
      el("div", { class: "why", text: why }),
      r.remediation ? el("div", { class: "fix" }, el("b", { text: "Fix " }), r.remediation) : null,
      el("div", { class: "tags" },
        ...signalTags(r, 4).map((t) => el("span", { class: "tag sig", text: t })),
        ...taxTags(r).slice(0, 4).map((t) => el("span", { class: "tag tx", text: t })))));
  }
  if (!list.length) frag.append(el("div", { class: "empty", text: "Nothing flagged in this scope." }));
  box.replaceChildren(frag);
}

function explanation(r) {
  // the reason without the rule-id prefix and the remediation suffix (shown separately)
  let text = r.reason || "";
  if (r.rule && text.startsWith(r.rule + ":")) text = text.slice(r.rule.length + 1).trim();
  const i = text.indexOf(" Remediation:");
  if (i >= 0) text = text.slice(0, i);
  return text;
}

function agentStats(calls) {
  const agents = new Map();
  for (const r of calls) {
    let a = agents.get(r.agent);
    if (!a) agents.set(r.agent, (a = { name: r.agent, calls: 0, ALLOW: 0, MONITOR: 0, STEP_UP: 0, BLOCK: 0, risks: [], trust: [], last: null }));
    a.calls++;
    a[r.decision]++;
    if (typeof r.risk === "number") a.risks.push(r.risk);
    if (typeof r.trust === "number") a.trust.push(r.trust);
    a.last = r;
  }
  return [...agents.values()].sort((x, y) => (x.name === "unverified") - (y.name === "unverified") || x.name.localeCompare(y.name));
}

function renderAgents(calls) {
  const stats = agentStats(calls);
  if (state.chartAgent === null && stats.length) state.chartAgent = stats.find((a) => a.name !== "unverified")?.name || stats[0].name;
  const body = $("agents");
  const frag = document.createDocumentFragment();
  for (const a of stats) {
    const risks = [...a.risks].sort((x, y) => x - y);
    const trustNow = a.last && typeof a.last.trust === "number" ? a.last.trust : null;
    const mix = el("div", { class: "mix", title: DECISIONS.map((d) => `${LABEL[d]} ${a[d]}`).join(" · ") });
    for (const [d, c] of [["ALLOW", "a"], ["MONITOR", "m"], ["STEP_UP", "s"], ["BLOCK", "b"]]) {
      if (a[d]) mix.append(el("i", { class: c, style: `width:${(100 * a[d]) / a.calls}%` }));
    }
    frag.append(el("tr", { class: a.name === state.chartAgent ? "sel" : null, onclick: () => { state.chartAgent = a.name; render(false); } },
      el("td", { class: "name", text: a.name }),
      el("td", { class: "r", text: n(a.calls) }),
      el("td", {}, mix),
      el("td", { class: `r${trustNow !== null && trustNow < 70 ? " trust-low" : ""}`, text: num(trustNow) }),
      el("td", { class: "r", text: num(quantile(risks, 0.95)) }),
      el("td", {}, trend(a.trust.slice(-120)))));
  }
  body.replaceChildren(frag);
}

function trend(values) {
  const w = 120, h = 20;
  const root = svg("svg", { class: "trend", viewBox: `0 0 ${w} ${h}`, preserveAspectRatio: "none" });
  if (values.length < 2) return root;
  const y = (v) => h - 2 - (v / 100) * (h - 4);
  const step = w / (values.length - 1);
  root.append(svg("polyline", {
    points: values.map((v, i) => `${(i * step).toFixed(1)},${y(v).toFixed(1)}`).join(" "),
    fill: "none", stroke: "#d9dee4", "stroke-width": 1.2, "vector-effect": "non-scaling-stroke",
  }));
  return root;
}

function renderChart(calls) {
  const box = $("chart");
  const pts = calls.filter((r) => r.agent === state.chartAgent && typeof r.score === "number").slice(-120);
  $("chart-title").textContent = state.chartAgent ? `${state.chartAgent}: R / T / D per call (last ${pts.length})` : "R / T / D per call";
  const w = box.clientWidth - 28, h = box.clientHeight - 14;
  const root = svg("svg", { viewBox: `0 0 ${w} ${h}` });
  if (w <= 0) return;
  const left = 26, bottom = h - 14, top = 6;
  const ymax = Math.max(100, ...pts.map((r) => Math.max(r.score, r.risk || 0)));
  const y = (v) => bottom - (v / ymax) * (bottom - top);
  for (const v of [0, 50, 100].filter((v) => v <= ymax)) {
    root.append(svg("line", { x1: left, x2: w, y1: y(v), y2: y(v), class: "gridline" }));
    const t = svg("text", { x: left - 4, y: y(v) + 3, class: "axis", "text-anchor": "end" });
    t.textContent = v;
    root.append(t);
  }
  if (pts.length) {
    const x = (i) => left + 4 + (pts.length === 1 ? 0 : (i / (pts.length - 1)) * (w - left - 8));
    const line = (key, attrs) => root.append(svg("polyline", {
      points: pts.map((r, i) => `${x(i).toFixed(1)},${y(r[key] ?? 0).toFixed(1)}`).join(" "), fill: "none", ...attrs,
    }));
    line("risk", { stroke: "#8c96a1", "stroke-width": 1, "stroke-dasharray": "3 3" });
    line("trust", { stroke: "#d9dee4", "stroke-width": 1.5 });
    pts.forEach((r, i) => {
      const c = svg("circle", { cx: x(i), cy: y(r.score), r: r.decision === "ALLOW" ? 2 : 3, fill: COLOR[r.decision] });
      c.addEventListener("mousemove", (e) => tip(e, `#${r.seq} ${r.tool}\n${LABEL[r.decision]} · R ${num(r.risk)} · T ${num(r.trust)} · D ${num(r.score, 1)}`));
      c.addEventListener("mouseleave", hideTip);
      c.addEventListener("click", () => openDetail(r));
      c.style.cursor = "pointer";
      root.append(c);
    });
    const t0 = svg("text", { x: left + 4, y: h - 2, class: "axis" });
    t0.textContent = timeOf(pts[0]).slice(0, 8);
    const t1 = svg("text", { x: w, y: h - 2, class: "axis", "text-anchor": "end" });
    t1.textContent = timeOf(pts[pts.length - 1]).slice(0, 8);
    root.append(t0, t1);
  }
  box.replaceChildren(root);
}

function renderHeat(calls) {
  const agents = [...new Set(calls.map((r) => r.agent))].sort((a, b) => (a === "unverified") - (b === "unverified") || a.localeCompare(b));
  const cells = new Map();
  const tools = new Map();
  for (const r of calls) {
    const key = `${r.tool}\u0000${r.agent}`;
    let c = cells.get(key);
    if (!c) cells.set(key, (c = { ALLOW: 0, MONITOR: 0, STEP_UP: 0, BLOCK: 0, total: 0 }));
    c[r.decision]++;
    c.total++;
    tools.set(r.tool, (tools.get(r.tool) || 0) + 1);
  }
  const toolList = [...tools.keys()].sort();
  const table = el("table", { class: "heat-grid" });
  table.append(el("thead", {}, el("tr", {}, el("th", {}), ...agents.map((a) => el("th", { text: a === "unverified" ? "unverif." : a })))));
  const body = el("tbody");
  for (const t of toolList) {
    const tr = el("tr", {}, el("th", { class: "tool", text: t, title: t }));
    for (const a of agents) {
      const c = cells.get(`${t}\u0000${a}`);
      if (!c) { tr.append(el("td", { class: "z", text: "0" })); continue; }
      // colour of the most frequent decision, stronger the more of the cell's calls it covers
      const top = DECISIONS.reduce((m, d) => (c[d] > c[m] ? d : m), "ALLOW");
      const alpha = 0.12 + 0.6 * (c[top] / c.total) * (top === "ALLOW" ? 0.5 : 1);
      const worst = top;
      const td = el("td", { class: alpha > 0.45 ? "hot" : null, text: c.total });
      td.style.background = hexA(COLOR[worst], alpha);
      td.addEventListener("mousemove", (e) => tip(e, `${a} → ${t}\n` + DECISIONS.filter((d) => c[d]).map((d) => `${LABEL[d]} ${c[d]}`).join(" · ")));
      td.addEventListener("mouseleave", hideTip);
      tr.append(td);
    }
    body.append(tr);
  }
  table.append(body);
  $("heat").replaceChildren(toolList.length ? table : el("div", { class: "empty", text: "No tool calls in this scope." }));
}

function hexA(hex, a) {
  const v = parseInt(hex.slice(1), 16);
  return `rgba(${v >> 16},${(v >> 8) & 255},${v & 255},${a.toFixed(2)})`;
}

function renderFilters() {
  const agents = [...new Set(state.records.filter(isCall).map((r) => r.agent))].sort();
  syncSelect($("f-agent"), [["", "All agents"], ...agents.map((a) => [a, a])], state.agent);
  const runs = new Map();
  for (const r of state.records) {
    if (!isCall(r) || !r.run) continue;
    let x = runs.get(r.run);
    if (!x) runs.set(r.run, (x = { id: r.run, agent: r.agent, calls: 0, flagged: 0, last: 0 }));
    x.calls++;
    if (r.decision === "BLOCK" || r.decision === "STEP_UP") x.flagged++;
    x.last = r.seq;
  }
  const list = [...runs.values()].sort((a, b) => b.last - a.last).slice(0, 400);
  syncSelect($("f-run"), [["", `All runs (${runs.size})`],
    ...list.map((x) => [x.id, `${shortRun(x.id)} · ${x.agent} · ${x.calls} calls${x.flagged ? ` · ${x.flagged} flagged` : ""}`])], state.run);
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
  const key = i.key_id ? `key ${i.key_id.replace("ed25519:", "ed25519:").slice(0, 20)}` : "";
  if (i.state === "verified") {
    btn.classList.add("ok");
    $("i-state").textContent = "AUDIT LOG VERIFIED";
    $("i-detail").textContent = `${n(i.verified)} records · head #${i.head_seq} · ${key}`;
    $("alert").hidden = true;
  } else if (i.state === "broken") {
    btn.classList.add("bad");
    $("i-state").textContent = i.bad_seq !== null && i.bad_seq !== undefined ? `TAMPERED · SEQ ${i.bad_seq}` : "INTEGRITY FAILURE";
    $("i-detail").textContent = i.message;
    $("alert").hidden = false;
    $("alert-text").textContent = i.message;
  } else {
    $("i-state").textContent = "AUDIT LOG";
    $("i-detail").textContent = i.message;
    $("alert").hidden = true;
  }
  btn.title = `${i.message}\nKey source: ${i.key_source}${i.witness_seq !== null && i.witness_seq !== undefined ? `\nWitnessed signed head: seq ${i.witness_seq}` : ""}\nClick to run the full ztbroker-audit verify.`;
}

function renderLive() {
  const live = $("live");
  const age = state.lastArrival ? (Date.now() - state.lastArrival) / 1000 : null;
  live.classList.toggle("on", state.connected && age !== null && age < 10);
  live.classList.toggle("stale", state.connected && (age === null || age >= 10));
  $("live-text").textContent = !state.connected
    ? "disconnected · retrying"
    : age === null ? "live · no records yet" : age < 10 ? "live · streaming" : `live · idle ${fmtAge(age)}`;
}

function fmtAge(s) {
  if (s < 60) return `${Math.floor(s)} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  return `${(s / 3600).toFixed(1)} h`;
}

// ---------------------------------------------------------------- detail drawer

async function openDetail(r) {
  state.selectedSeq = r.seq;
  try {
    const res = await fetch(`/api/record/${r.seq}`);
    if (res.ok) r = { ...r, ...(await res.json()), ok: r.ok };
  } catch (_) { /* show what the stream has */ }
  $("d-title").replaceChildren(
    el("span", { class: `pill ${isCall(r) ? r.decision : "SYS"}`, text: isCall(r) ? LABEL[r.decision] : "SYSTEM" }),
    "  ", `seq ${r.seq}`);
  const b = [];
  const kv = (pairs) => el("dl", { class: "kv" }, ...pairs.filter(([, v]) => v !== undefined && v !== null && v !== "")
    .flatMap(([k, v]) => [el("dt", { text: k }), el("dd", {}, v instanceof Node ? v : String(v))]));
  if (!isCall(r)) {
    b.push(kv([["Event", r.event], ["Time", r.ts], ["Policy version", r.policy_version], ["Record hash", el("span", { class: "mono", text: r.hash + "…" })]]));
    b.push(el("p", { class: "prose", text: r.reason }));
  } else {
    b.push(kv([
      ["Agent", r.agent === "unverified" ? `unverified (claimed ${r.claimed || "?"})` : r.agent],
      ["Tool", el("span", { class: "mono", text: r.tool })],
      ["Action", r.action],
      ["Resource", el("span", { class: "mono", text: `${r.resource}${r.cls ? "  ·  " + r.cls : ""}` })],
      ["Outcome", `${r.executed ? "executed" : "not executed"}${r.decision === "STEP_UP" ? (r.approved ? " · step-up approved" : " · step-up denied") : ""}`],
      ["Time", r.ts],
      ["Run", el("span", { class: "mono", text: r.run || "–" })],
      ["Broker latency", typeof r.latency === "number" ? `${r.latency.toFixed(3)} ms` : null],
    ]));
    b.push(el("div", { class: "sec", text: "Why" }), el("p", { class: "prose", text: explanation(r) }));
    if (r.remediation) b.push(el("div", { class: "sec", text: "Remediation" }), el("p", { class: "prose", text: r.remediation }));
    b.push(el("div", { class: "sec", text: "Policy" }), kv([
      ["Rule applied", el("span", { class: "mono", text: r.rule || "identity.unverified" })],
      ["All matches", el("span", { class: "mono", text: (r.policies || []).join(", ") || "–" })],
      ["Policy version", el("span", { class: "mono", text: r.policy_version || "–" })],
    ]));
    const tags = signalTags(r, 40);
    b.push(el("div", { class: "sec", text: "Signals triggered" }),
      tags.length ? el("div", { class: "tags" }, ...tags.map((t) => el("span", { class: "tag sig", text: t }))) : el("p", { class: "prose", text: "None beyond base impact." }));
    if (typeof r.score === "number") {
      const bar = (label, v, max, cls) => [el("span", { text: label }), el("div", { class: `bar ${cls || ""}` }, el("i", { style: `width:${Math.min(100, (100 * v) / max)}%` })), el("span", { class: "r", text: num(v, label.startsWith("D") ? 1 : 0) })];
      b.push(el("div", { class: "sec", text: "Scores" }), el("div", { class: "scores" },
        ...bar("Risk R", r.risk, 100), ...bar("Trust T", r.trust, 100, "t"), ...bar("Decision D = R + ¼(100−T)", r.score, Math.max(100, r.score))));
    }
    if (r.taxonomy) {
      const t = r.taxonomy;
      b.push(el("div", { class: "sec", text: "Threat mapping (docs/threat-model.md)" }), kv([
        ["Threat register", t.threats.join(", ")], ["OWASP LLM 2026", t.owasp_llm.join(", ")],
        ["OWASP Agentic", t.owasp_asi.join(", ")], ["MITRE ATLAS", t.atlas.join(", ")]]));
    }
    if (r.findings && r.findings.length) {
      b.push(el("div", { class: "sec", text: "Output inspection" }), el("pre", { class: "args", text: JSON.stringify(r.findings, null, 2) }));
    }
    b.push(el("div", { class: "sec", text: "Arguments (as logged)" }), el("pre", { class: "args", text: JSON.stringify(r.args, null, 2) }));
    b.push(el("div", { class: "sec", text: "Integrity" }), kv([
      ["Record hash", el("span", { class: "mono", text: r.hash + "…" })],
      ["Verified", r.ok === false ? "no: after the first failed record" : "hash chain and Ed25519 signature"],
    ]));
  }
  $("d-body").replaceChildren(...b);
  $("drawer").hidden = false;
  renderStream();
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

function bind() {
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
  $("f-agent").addEventListener("change", (e) => { state.agent = e.target.value; if (state.agent) state.chartAgent = state.agent; render(true); });
  $("f-run").addEventListener("change", (e) => { state.run = e.target.value; render(true); });
  $("f-text").addEventListener("input", (e) => { state.text = e.target.value; render(true); });
  $("pause").addEventListener("click", (e) => {
    state.paused = !state.paused;
    e.target.classList.toggle("on", state.paused);
    e.target.textContent = state.paused ? "Resume" : "Pause";
    render(true);
  });
  $("d-close").addEventListener("click", closeDetail);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDetail(); });
  const verify = async () => {
    const btn = $("integrity");
    btn.disabled = true;
    $("i-detail").textContent = "running full verify…";
    try {
      const res = await (await fetch("/api/verify")).json();
      alertVerify(res);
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
}

function alertVerify(res) {
  renderIntegrity();
  $("i-detail").textContent = `ztbroker-audit verify: ${res.ok ? "OK" : "FAIL"} · ${res.message}`;
}

function closeDetail() {
  $("drawer").hidden = true;
  state.selectedSeq = null;
  renderStream();
}

bind();
connect();
