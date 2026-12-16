// Stage 6: the dashboard. Everything shown here arrives from the server; nothing is scripted in the browser.
import { createGraph, createAnomalyChart } from "/charts.js";

const $ = (s) => document.querySelector(s);
// Log text can be written by an attacker, so it only ever enters the page as text, never as HTML.
function el(tag, props = {}, ...kids) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...kids);
  return node;
}
const time = (iso) => iso.slice(11, 19);
const PHASES = ["Initial access", "Execution", "Persistence", "Credential access", "Lateral movement", "Exfiltration"];
const LEVELS = [[85, "Critical", "#ff5d6c"], [65, "High", "#ff8a4c"], [45, "Elevated", "#ffb547"], [0, "Low", "#4cc9f0"]];

/* ---------- tabs ---------- */
const opened = {};
function show(view) {
  document.querySelectorAll("main > section").forEach((s) => (s.hidden = s.id !== "view-" + view));
  document.querySelectorAll(".tabs button").forEach((b) =>
    b.dataset.view === view ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  if (view === "hunt" && !opened.hunt) search();
  if (view === "model" && !opened.model) loadModel();
  opened[view] = true;
}
document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => { location.hash = b.dataset.view; }));
const route = () => show(["hunt", "model", "upload"].includes(location.hash.slice(1)) ? location.hash.slice(1) : "live");
addEventListener("hashchange", route);

/* ---------- live view ---------- */
const graph = createGraph($("#graph"));
const chart = createAnomalyChart($("#anom"), $("#ascore"));
const rows = new Map();
let ws, retry = 0, hosts = {}, incidents, selected, pinned, checked, paused = false, speed = 1;

const phaseEls = Object.fromEntries(PHASES.map((p) => {
  const card = el("div", { className: "ph" }, el("b", { textContent: p }), el("small", { textContent: "–" }));
  $("#chain").append(card);
  return [p, card];
}));

function resetLive() {
  incidents = new Map(); selected = null; pinned = false; checked = 0; rows.clear();
  for (const s of ["#list", "#logbox"]) $(s).replaceChildren();
  $("#empty").hidden = false;
  $("#noise").textContent = "0"; $("#nAlerts").textContent = "0";
  graph.reset(); chart.reset(); setPaused(false); renderIncident(); renderThreat();
  $("#aiState").textContent = "Watching the logs";
}

const machine = (ip) => hosts[ip] || ip;

function renderThreat() {
  const open = [...incidents.values()].filter((i) => !i.contained);
  const top = Math.max(0, ...open.map((i) => i.data.score));
  let [, text, colour] = LEVELS.find(([min]) => top >= min), width = Math.max(8, top);
  if (incidents.size && !open.length) [text, colour, width] = ["Contained", "#3ddc97", 20];
  $("#threatTxt").textContent = text; $("#threatTxt").style.color = colour;
  Object.assign($("#tfill").style, { width: width + "%", background: colour });
}

function renderAlerts(fresh = []) {
  const list = $("#list"), all = [];
  for (const i of incidents.values()) for (const a of i.data.alerts) all.push({ ...a, inc: i.data.id });
  all.sort((a, b) => b.score - a.score || (a.time < b.time ? 1 : -1));
  const before = new Map([...rows].map(([id, li]) => [id, li.offsetTop]));
  rows.clear();
  list.replaceChildren(...all.map((a, n) => {
    const li = el("li", { className: `al sev-${a.severity}${fresh.includes(a.id) ? " new" : ""}`, title: a.reason },
      el("i", { className: "stripe" }), el("span", { className: "rk", textContent: n + 1 }),
      el("div", { className: "tx" }, el("b", { textContent: a.title }),
        el("small", { textContent: `${time(a.time)} ${a.host} ${a.mitre}` }), el("small", { textContent: a.inc })),
      el("span", { className: "sc", textContent: a.score }));
    rows.set(a.id, li);
    return li;
  }));
  // FLIP: slide rows from where they were to their new rank
  if (!matchMedia("(prefers-reduced-motion:reduce)").matches)
    for (const [id, li] of rows) {
      const was = before.get(id);
      if (was != null && was !== li.offsetTop)
        li.animate([{ transform: `translateY(${was - li.offsetTop}px)` }, { transform: "none" }], { duration: 650, easing: "cubic-bezier(.2,.8,.2,1)" });
    }
  $("#empty").hidden = all.length > 0;
  $("#nAlerts").textContent = all.length;
}

function citeButton(ref, evidence) {
  const b = el("button", { className: "cite", type: "button", textContent: ref.replace("windows_security.jsonl", "windows").replace("firewall.csv", "firewall"), title: "Show " + ref });
  b.addEventListener("click", () => {
    evidence.querySelectorAll(".hit").forEach((x) => x.classList.remove("hit"));
    const li = [...evidence.children].find((x) => x.dataset.ref === ref);
    if (li) { li.classList.add("hit"); evidence.scrollTop = li.offsetTop - evidence.offsetTop; }
  });
  return b;
}
const sentence = (s, evidence) => el("p", {}, s.text, ...s.cites.map((c) => citeButton(c, evidence)));
function evidenceItem(e) {
  const li = el("li", {}, el("b", { textContent: `${e.ref}  ${time(e.time)}` }), e.details);
  li.dataset.ref = e.ref;
  return li;
}

function renderIncident() {
  $("#incs").replaceChildren(...[...incidents.values()].map((i) => {
    const b = el("button", { type: "button", textContent: `${i.data.id}, risk ${i.data.score}` });
    b.setAttribute("aria-pressed", i.data.id === selected);
    b.addEventListener("click", () => { selected = i.data.id; pinned = true; renderIncident(); });
    return b;
  }));
  const inc = incidents.get(selected), evid = $("#evid"), body = inc?.report ?? inc;
  $("#sum").replaceChildren(...(body ? body.sentences.map((s) => sentence(s, evid))
    : [el("p", { className: "note", textContent: "The first incident will appear here as soon as the rules or the model find something." })]));
  if (inc?.report) $("#sum").append(el("p", { className: "verdict", textContent: inc.report.verdict }));
  evid.replaceChildren(...(body ? body.evidence.map(evidenceItem) : []));
  const conf = inc ? inc.confidence : 0;
  $("#confv").textContent = conf + "%"; $("#conff").style.width = conf + "%";
  for (const [p, card] of Object.entries(phaseEls)) {
    const hits = inc ? [...new Set(inc.data.alerts.filter((a) => a.phase === p).map((a) => a.mitre))] : [];
    card.classList.toggle("on", hits.length > 0);
    card.lastChild.textContent = hits.length ? hits[0] + (hits.length > 1 ? ` +${hits.length - 1}` : "") : "–";
  }
  const acts = $("#acts");
  acts.replaceChildren();
  if (inc?.report) {
    acts.append(el("h3", { className: "lbl", textContent: "Recommended response, needs your approval" }),
      ...inc.report.actions.map((a) => {
        const done = inc.done.has(a.id);
        const b = el("button", { className: "act", type: "button", disabled: done },
          el("b", { textContent: (done ? "Approved: " : "") + a.title }), el("small", { textContent: a.why }));
        b.addEventListener("click", () => tell({ type: "approve", incident: inc.data.id, action: a.id }));
        return b;
      }),
      el("p", { className: "note", textContent: `Report by ${inc.report.writer}. Actions are simulated: this demo has no real network to change.` }));
  }
}

function pushLog(e, alerted) {
  const box = $("#logbox");
  const cls = alerted ? "bad" : e.event === "conn_denied" || e.event === "login_failed" ? "warn" : "";
  box.append(el("div", { className: "ln " + cls, title: e.raw_ref },
    el("span", { textContent: time(e.time) }), el("span", { textContent: e.source }),
    el("span", { textContent: e.raw_ref }), el("span", { textContent: [e.event, e.host, e.user, e.details].filter(Boolean).join("  ") })));
  while (box.children.length > 8) box.firstChild.remove();
}

const on = {
  hello(m) { hosts = m.hosts; graph.setHosts(hosts); chart.threshold = m.threshold; resetLive(); $("#clock").textContent = time(m.start); },
  reset() { resetLive(); },
  tick(m) {
    $("#clock").textContent = time(m.clock);
    checked += m.count; $("#noise").textContent = checked.toLocaleString();
    $("#mode").textContent = m.slow ? "Attack in progress, slowed down" : "Quiet hours, fast-forward";
    $("#mode").classList.toggle("hot", m.slow);
    m.events.forEach((e) => pushLog(e, false));
    chart.push(m.anomaly); graph.traffic(m.events);
  },
  alert(m) {
    const id = m.incident.id, inc = incidents.get(id) ?? { sentences: [], evidence: [], done: new Set() };
    inc.data = m.incident; inc.confidence = m.confidence;
    inc.sentences.push(...m.sentences);
    inc.evidence.push(...m.evidence);
    incidents.set(id, inc);
    if (!pinned) selected = id;
    pushLog(m.event, true);
    chart.mark(m.event.anomaly);
    for (const a of m.alerts) graph.alert(a, machine);
    renderAlerts(m.alerts.map((a) => a.id)); renderIncident(); renderThreat();
    $("#aiState").textContent = "Investigating " + id;
  },
  report(m) {
    const inc = incidents.get(m.incident.id);
    if (!inc) return;
    inc.data = m.incident; inc.report = m.report; inc.confidence = m.report.confidence;
    renderAlerts(); renderIncident(); renderThreat();
    $("#aiState").textContent = `Report on ${m.incident.id} ready`;
  },
  action(m) {
    const inc = incidents.get(m.incident);
    if (!inc) return;
    inc.done.add(m.action.id); inc.contained = m.contained;
    graph.contain(m.action);
    renderIncident(); renderThreat();
    $("#aiState").textContent = m.contained ? `${m.incident} contained` : `${m.done} of ${m.total} actions approved`;
  },
  done() { $("#mode").textContent = "End of day"; $("#mode").classList.remove("hot"); },
};

function tell(message) { if (ws?.readyState === 1) ws.send(JSON.stringify(message)); }
function connection(text, cls) { $("#conn").textContent = text; $("#conn").className = "chip " + cls; }
function connect() {
  ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws/live`);
  ws.onopen = () => { retry = 0; connection("Live", "on"); tell({ type: "speed", value: speed }); };
  ws.onmessage = (e) => { const m = JSON.parse(e.data); on[m.type]?.(m); };
  ws.onclose = () => { connection("Reconnecting", "off"); setTimeout(connect, Math.min(15000, 1000 * 2 ** retry++)); };
}
function setPaused(v) { paused = v; $("#btnPause").textContent = v ? "Resume" : "Pause"; }
$("#btnPause").addEventListener("click", () => { setPaused(!paused); tell({ type: "pause", on: paused }); });
$("#btnSpeed").addEventListener("click", (e) => { speed = speed === 4 ? 1 : speed * 2; e.target.textContent = speed + "×"; tell({ type: "speed", value: speed }); });
$("#btnReplay").addEventListener("click", () => tell({ type: "restart" }));

/* ---------- hunt ---------- */
let offset = 0;
async function search(more = false) {
  offset = more ? offset + 100 : 0;
  const q = new URLSearchParams({ q: $("#hq").value, source: $("#hs").value, event: $("#he").value, offset });
  try {
    const r = await fetch("/api/events?" + q);
    if (!r.ok) throw new Error(r.status);
    const data = await r.json();
    const cells = data.events.map((e) => {
      const tr = el("tr", { className: e.anomaly > 0.6 ? "odd" : "" });
      for (const v of [time(e.time), e.event, e.host || machine(e.src_ip), e.user, e.details, e.anomaly.toFixed(2), e.raw_ref]) tr.append(el("td", { textContent: v }));
      return tr;
    });
    more ? $("#huntRows").append(...cells) : $("#huntRows").replaceChildren(...cells);
    $("#huntCount").textContent = `${data.total.toLocaleString()} matching events`;
    $("#huntMore").hidden = offset + 100 >= data.total;
  } catch { $("#huntCount").textContent = "Search failed. Check your connection and try again."; }
}
$("#huntForm").addEventListener("submit", (e) => { e.preventDefault(); search(); });
$("#huntMore").addEventListener("click", () => search(true));

/* ---------- model ---------- */
const pct = (v) => (v * 100).toFixed(1) + "%";
const overview = fetch("/api/overview").then((r) => r.json());
overview.then((o) => Object.keys(o.by_type).sort().forEach((t) => $("#he").append(el("option", { value: t, textContent: t })))).catch(() => {});
async function loadModel() {
  try {
    const { benchmark: b } = await overview;
    $("#benchIntro").textContent = `The same kind of model, tested on a public attack dataset: ${b.dataset}. It learned from ${b.train_rows.toLocaleString()} normal connections, then faced ${b.test_attacks.toLocaleString()} attacks and ${b.test_normal.toLocaleString()} new normal connections.`;
    $("#stats").replaceChildren(...[[pct(b.recall), "of attacks caught (recall)"], [pct(b.precision), "of its alarms were right (precision)"], [pct(b.false_alarm_rate), "of normal traffic flagged by mistake"], [b.roc_auc.toFixed(3), "ROC AUC, where 1.0 is perfect"]]
      .map(([v, t]) => el("div", { className: "stat" }, el("b", { textContent: v }), el("span", { textContent: t }))));
    const names = { dos: "Flooding (DoS)", probe: "Scanning (probe)", r2l: "Remote break-in (R2L)", u2r: "Gaining admin (U2R)" };
    $("#fams").replaceChildren(...Object.entries(b.recall_by_family).map(([k, v]) => {
      const bar = el("u"); bar.style.width = pct(v.recall);
      return el("div", { className: "fam" }, el("span", { textContent: `${names[k]}, ${v.count.toLocaleString()}` }), el("i", {}, bar), el("b", { textContent: pct(v.recall) }));
    }));
    $("#benchNote").textContent = "The overall figure is high because floods and scans make up most of the test. Break-ins that look like ordinary logins are mostly missed, which is why SentinelAI pairs the model with rules.";
  } catch { $("#benchIntro").textContent = "The results could not be loaded. Refresh to try again."; }
}

/* ---------- upload ---------- */
$("#upForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const out = $("#upOut"), form = new FormData();
  for (const input of e.target.querySelectorAll("input")) if (input.files[0]) form.append(input.name, input.files[0]);
  if (![...form].length) return out.replaceChildren(el("p", { className: "err", textContent: "Choose at least one log file first." }));
  out.replaceChildren(el("p", { className: "note", textContent: "Analysing" }));
  try {
    const r = await fetch("/api/analyze", { method: "POST", body: form }), data = await r.json();
    if (!r.ok) throw new Error(typeof data.detail === "string" ? data.detail : "The files could not be read.");
    const n = data.incidents.length;
    out.replaceChildren(el("p", { className: "lead result", textContent: `${data.events.toLocaleString()} events read. ${n ? `${n} incident${n > 1 ? "s" : ""} found.` : "Nothing suspicious matched the rules."}` }),
      ...data.incidents.map((i) => {
        const ev = el("ul", { className: "evid" }, ...i.report.evidence.map(evidenceItem));
        return el("div", { className: "result sum" }, el("h2", { textContent: `${i.id}, risk ${i.score}` }), ...i.report.sentences.map((s) => sentence(s, ev)),
          el("p", { className: "verdict", textContent: i.report.verdict }), ev);
      }));
  } catch (err) { out.replaceChildren(el("p", { className: "err", textContent: err.message })); }
});

resetLive(); route(); connect();
