// Canvas drawing: the network map and the anomaly chart. State comes in through small methods.
const MONO = "JetBrains Mono, ui-monospace, Menlo, Consolas, monospace";
const COL = { ok: "#4cc9f0", sus: "#ffb547", bad: "#ff5d6c", iso: "#9a8cff" };
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
const still = matchMedia("(prefers-reduced-motion:reduce)").matches;

function fit(canvas, ctx, onSize) {
  new ResizeObserver(() => {
    const r = canvas.getBoundingClientRect(), d = Math.min(devicePixelRatio || 1, 2);
    if (!r.width) return;
    canvas.width = r.width * d; canvas.height = r.height * d;
    ctx.setTransform(d, 0, 0, d, 0, 0);
    onSize(r.width, r.height);
  }).observe(canvas);
}

const BASE = {
  Internet: { x: .07, y: .42, k: "net", s: "outside" }, Firewall: { x: .23, y: .52, k: "fw", s: "10.20.0.1" },
  "WEB-01": { x: .42, y: .17, k: "srv", s: "10.20.2.10" }, "WS-14": { x: .38, y: .76, k: "ws", s: "10.20.4.24" },
  "Other PCs": { x: .62, y: .84, k: "ws", s: "19 machines" }, "FS-02": { x: .6, y: .5, k: "srv", s: "10.20.1.22" },
  "DC-01": { x: .8, y: .5, k: "srv", s: "10.20.1.5" } };
const LINKS = [["Internet", "Firewall"], ["Firewall", "WEB-01"], ["Firewall", "WS-14"], ["Firewall", "Other PCs"],
  ["WS-14", "FS-02"], ["Other PCs", "FS-02"], ["FS-02", "DC-01"]];
const SPOTS = [{ x: .12, y: .12 }, { x: .88, y: .14 }, { x: .7, y: .12 }];   // where unknown outside hosts appear

export function createGraph(canvas) {
  const g = canvas.getContext("2d");
  let W = 0, H = 0, hosts = {}, nodes = { ...BASE }, state = {}, attack = new Set(), outside = [], dots = [], last = 0;
  fit(canvas, g, (w, h) => { W = w; H = h; });

  const known = (name) => (nodes[name] ? name : /^WS-/.test(name) ? "Other PCs" : null);
  function external(ip) {
    if (!nodes[ip] && outside.length < SPOTS.length) {
      nodes[ip] = { ...SPOTS[outside.length], k: "c2", s: "unknown host" };
      outside.push(ip);
    }
    return nodes[ip] ? ip : null;
  }
  const same = ([x, y], a, b) => (x === a && y === b) || (x === b && y === a);
  function edges() {
    const hot = [...attack].map((k) => k.split(">"));
    return [...LINKS.map(([a, b]) => ({ a, b, hot: hot.some((h) => same(h, a, b)) })),
      ...hot.filter(([a, b]) => !LINKS.some((l) => same(l, a, b))).map(([a, b]) => ({ a, b, hot: true }))];
  }
  const cut = (e) => state[e.a] === "iso" || state[e.b] === "iso";
  const at = (n) => [nodes[n].x * W, nodes[n].y * H];

  function glyph(k, x, y, s, c) {
    g.strokeStyle = g.fillStyle = c; g.lineWidth = 1.8; g.lineJoin = g.lineCap = "round"; g.beginPath();
    if (k === "ws") {
      g.rect(x - s, y - s * .75, s * 2, s * 1.3); g.moveTo(x - s * .5, y + s * .95); g.lineTo(x + s * .5, y + s * .95); g.stroke();
    } else if (k === "srv") {
      g.rect(x - s, y - s * .9, s * 2, s * .8); g.rect(x - s, y + s * .1, s * 2, s * .8); g.stroke();
      g.beginPath(); g.arc(x - s * .55, y - s * .5, 1.6, 0, 7); g.arc(x - s * .55, y + s * .5, 1.6, 0, 7); g.fill();
    } else if (k === "fw") {
      g.moveTo(x, y - s); g.lineTo(x + s * .9, y - s * .55); g.lineTo(x + s * .9, y + s * .1);
      g.quadraticCurveTo(x + s * .9, y + s * .8, x, y + s * 1.05); g.quadraticCurveTo(x - s * .9, y + s * .8, x - s * .9, y + s * .1);
      g.lineTo(x - s * .9, y - s * .55); g.closePath(); g.stroke();
    } else if (k === "net") {
      g.arc(x, y, s * .95, 0, 7); g.moveTo(x - s * .95, y); g.lineTo(x + s * .95, y);
      g.moveTo(x + s * .45, y); g.ellipse(x, y, s * .45, s * .95, 0, 0, 7); g.stroke();
    } else {
      g.arc(x, y, s * .7, 0, 7); g.moveTo(x - s * 1.1, y); g.lineTo(x + s * 1.1, y);
      g.moveTo(x, y - s * 1.1); g.lineTo(x, y + s * 1.1); g.stroke();
    }
  }

  function drawNode(name, t) {
    const n = nodes[name], st = state[name] || "ok", col = COL[st], [x, y] = at(name), R = clamp(W * .028, 17, 27);
    const glow = g.createRadialGradient(x, y, R * .4, x, y, R * 2.4);
    glow.addColorStop(0, col + (st === "ok" ? "30" : "59")); glow.addColorStop(1, col + "00");
    g.fillStyle = glow; g.beginPath(); g.arc(x, y, R * 2.4, 0, 7); g.fill();
    if ((st === "bad" || st === "sus") && !still) {
      const p = (t * .8 + n.x * 3) % 1;
      g.globalAlpha = (1 - p) * .6; g.strokeStyle = col; g.lineWidth = 2;
      g.beginPath(); g.arc(x, y, R + p * R * 1.3, 0, 7); g.stroke(); g.globalAlpha = 1;
    }
    g.fillStyle = "#0b1022"; g.strokeStyle = col; g.lineWidth = 2; g.setLineDash(st === "iso" ? [4, 4] : []);
    g.beginPath(); g.arc(x, y, R, 0, 7); g.fill(); g.stroke(); g.setLineDash([]);
    glyph(n.k, x, y, R * .5, col);
    g.textAlign = "center"; g.fillStyle = "#e8ecf8"; g.font = "600 12px " + MONO;
    const half = g.measureText(name).width / 2 + 2, tx = clamp(x, half, W - half);      // keep labels inside the canvas
    g.fillText(name, tx, y + R + 16);
    g.fillStyle = st === "ok" ? "#8d98b8" : col; g.font = "11px " + MONO;
    g.fillText(st === "iso" ? (n.k === "c2" ? "blocked" : "isolated") : n.s, tx, y + R + 30);
  }

  function frame(now) {
    requestAnimationFrame(frame);
    if (!W || !canvas.offsetParent) return;
    const t = now / 1000, dt = Math.min(.05, t - last); last = t;
    g.clearRect(0, 0, W, H);
    for (const e of edges()) {
      const [ax, ay] = at(e.a), [bx, by] = at(e.b), dead = cut(e);
      g.beginPath(); g.moveTo(ax, ay); g.lineTo(bx, by);
      g.strokeStyle = e.hot ? (dead ? "rgba(154,140,255,.6)" : "rgba(255,93,108,.9)") : "rgba(130,150,200,.25)";
      g.lineWidth = e.hot && !dead ? 2.6 : 1.4; g.setLineDash(dead ? [3, 6] : e.hot ? [9, 7] : []);
      g.lineDashOffset = still ? 0 : -t * 40; g.stroke(); g.setLineDash([]);
    }
    for (const d of dots) d.u += dt * .6;
    dots = dots.filter((d) => d.u < 1 && nodes[d.a] && nodes[d.b] && !cut(d)).slice(-200);
    for (const d of dots) {
      if (d.u < 0) continue;
      const [ax, ay] = at(d.a), [bx, by] = at(d.b);
      g.fillStyle = COL.ok; g.beginPath(); g.arc(ax + (bx - ax) * d.u, ay + (by - ay) * d.u, 2.4, 0, 7); g.fill();
    }
    for (const name in nodes) drawNode(name, t);
  }
  requestAnimationFrame(frame);

  return {
    setHosts(map) { hosts = map; },
    reset() { state = {}; attack.clear(); outside = []; nodes = { ...BASE }; dots = []; },
    alert(a, machine) {
      const target = known(a.host);
      if (!target) return;
      state[target] = ["med", "low"].includes(a.severity) ? state[target] || "sus" : "bad";
      const from = a.src_ip && (hosts[a.src_ip] ? known(machine(a.src_ip)) : external(a.src_ip));
      if (from && from !== target) { attack.add(from + ">" + target); if (nodes[from].k === "c2") state[from] = "bad"; }
      const to = a.dst_ip && !hosts[a.dst_ip] && external(a.dst_ip);
      if (to) { attack.add(target + ">" + to); state[to] = "bad"; }
    },
    contain(action) { const n = action.kind !== "disable" && known(action.target); if (n) state[n] = "iso"; },
    traffic(events) {      // real events become moving dots
      if (still || document.hidden) return;
      for (const e of events) {
        const src = known(hosts[e.src_ip] || ""), dst = known(hosts[e.dst_ip] || "");
        if (e.event === "conn_denied") dots.push({ a: "Internet", b: "Firewall", u: 0 });
        else if (e.event === "conn_allowed" && src && dst && src !== dst) dots.push({ a: src, b: dst, u: 0 });
        else if (e.event === "conn_allowed" && src) dots.push({ a: src, b: "Firewall", u: 0 }, { a: "Firewall", b: "Internet", u: -1 });
      }
    },
  };
}

export function createAnomalyChart(canvas, label) {
  const c = canvas.getContext("2d"), N = 180;
  let W = 0, H = 0, data = new Array(N).fill(0), marks = [], shown = 0, n = 0;
  const api = {
    threshold: .6,
    reset() { data = new Array(N).fill(0); marks = []; shown = 0; n = 0; draw(); },
    push(v) { shown = v > shown ? v : shown * .9 + v * .1; data.push(shown); data.shift(); n++; draw(); },
    mark(v) { marks.push({ n, v }); draw(); },
  };
  fit(canvas, c, (w, h) => { W = w; H = h; draw(); });
  function draw() {
    if (!W) return;
    const Y = (v) => 14 + (1 - v) * (H - 20), X = (i) => (i / (N - 1)) * (W - 6), ty = Y(api.threshold);
    const path = () => { c.beginPath(); data.forEach((v, i) => c.lineTo(X(i), Y(v))); };
    c.clearRect(0, 0, W, H);
    path(); c.lineTo(X(N - 1), H); c.lineTo(0, H); c.closePath(); c.fillStyle = "rgba(76,201,240,.16)"; c.fill();
    c.strokeStyle = "rgba(255,181,71,.7)"; c.lineWidth = 1; c.setLineDash([5, 5]);
    c.beginPath(); c.moveTo(0, ty); c.lineTo(W, ty); c.stroke(); c.setLineDash([]);
    c.fillStyle = "#ffb547"; c.font = "11px " + MONO; c.textAlign = "left"; c.fillText("unusual above " + api.threshold.toFixed(2), 6, ty - 6);
    c.lineWidth = 2; c.lineJoin = "round"; c.strokeStyle = COL.ok; path(); c.stroke();
    c.save(); c.beginPath(); c.rect(0, 0, W, ty); c.clip(); c.strokeStyle = COL.bad; path(); c.stroke(); c.restore();
    marks = marks.filter((m) => n - m.n < N);
    for (const m of marks) { c.fillStyle = COL.bad; c.beginPath(); c.arc(X(N - 1 - (n - m.n)), Y(m.v), 4, 0, 7); c.fill(); }
    label.textContent = shown.toFixed(2); label.style.color = shown > api.threshold ? COL.bad : "#e8ecf8";
  }
  return api;
}
