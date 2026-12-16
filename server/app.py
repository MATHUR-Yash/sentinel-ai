"""Stage 5: the web server. REST for looking things up, a WebSocket that plays the day live, and the dashboard."""
import asyncio
import json
import logging
import threading
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from sentinel import analyst, anomaly, loggen, parsers, pipeline

ROOT = Path(__file__).resolve().parent.parent
MAX_UPLOAD = 2_000_000            # bytes per file
MAX_EVENTS = 20_000
MAX_VIEWERS = 60
TICK = 0.1                        # seconds between live updates
SLOW, FAST = 25, 2400             # simulated seconds per real second: during attacks, and in quiet hours
log = logging.getLogger("sentinel.server")


class State:
    def __init__(self):
        raw = ROOT / "data/raw"
        if not (raw / "auth.log").exists():
            loggen.generate(raw)
        self.detector = anomaly.load_or_train(ROOT / "models/detector.joblib", ROOT / "data/processed/train")
        self.result = pipeline.analyze(parsers.load_all(raw), self.detector)
        self.incidents = {i["id"]: i for i in self.result.incidents}
        self.benchmark = json.loads((ROOT / "models/benchmark.json").read_text())
        self.times = [datetime.fromisoformat(s.event["time"]) for s in self.result.steps]
        self.start = self.times[0].replace(hour=0, minute=0, second=0)
        self.end = self.start + timedelta(days=1, seconds=-1)
        alert_times = [t for t, s in zip(self.times, self.result.steps) if s.alerts]
        self.slow_zones = []      # stretches of the day around attacks, played slowly enough to follow
        for t in alert_times:
            a, b = t - timedelta(seconds=50), t + timedelta(seconds=240)
            if self.slow_zones and a <= self.slow_zones[-1][1] + timedelta(minutes=5):
                self.slow_zones[-1][1] = b
            else:
                self.slow_zones.append([a, b])
        self._reports, self._lock, self.viewers = {}, threading.Lock(), 0

    def report(self, incident_id):
        """Written once per server start and then shared, so visitors cannot run up an AI bill."""
        with self._lock:
            if incident_id not in self._reports:
                self._reports[incident_id] = analyst.report(self.incidents[incident_id], self.result.events)
            return self._reports[incident_id]


@asynccontextmanager
async def lifespan(app):
    app.state.s = await asyncio.to_thread(State)
    yield


app = FastAPI(title="SentinelAI", version="1.0.0", lifespan=lifespan)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if not request.url.path.startswith(("/docs", "/redoc")):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src https://fonts.gstatic.com; connect-src 'self' ws: wss:; img-src 'self' data:")
    return response


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/overview")
def overview():
    s = app.state.s
    events = [x.event for x in s.result.steps]
    return {"day": s.start.date().isoformat(), "events": len(events),
            "by_type": Counter(e["event"] for e in events), "by_source": Counter(e["source"] for e in events),
            "alerts": sum(len(i["alerts"]) for i in s.result.incidents), "incidents": len(s.incidents),
            "benchmark": s.benchmark, "features": anomaly.FEATURES, "threshold": anomaly.THRESHOLD}


@app.get("/api/events")
def events(q: str = Query("", max_length=100), source: str = "", event: str = "", host: str = "",
           user: str = "", limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
    """Threat hunting: search the timeline."""
    needle = q.lower()
    rows = [x.event for x in app.state.s.result.steps]
    rows = [e for e in rows if (not source or e["source"] == source) and (not event or e["event"] == event)
            and (not host or e["host"] == host) and (not user or e["user"] == user)
            and (not needle or any(needle in str(v).lower() for v in e.values()))]
    return {"total": len(rows), "events": rows[offset:offset + limit]}


@app.get("/api/incidents")
def incidents():
    return app.state.s.result.incidents


@app.get("/api/incidents/{incident_id}/report")
def incident_report(incident_id: str):
    if incident_id not in app.state.s.incidents:
        raise HTTPException(404, "No such incident")
    return app.state.s.report(incident_id)


async def _read(upload):
    data = await upload.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, f"{upload.filename} is over 2 MB")
    return data.decode("utf-8", errors="replace")


def _analyze_upload(auth, windows, firewall):
    rows = parsers.parse_auth(auth, year=datetime.now().year) + parsers.parse_windows(windows) + parsers.parse_firewall(firewall)
    if not rows:
        raise HTTPException(422, "No log lines were recognised. Check that each file is in the right slot.")
    if len(rows) > MAX_EVENTS:
        raise HTTPException(413, f"That is {len(rows):,} events; the limit is {MAX_EVENTS:,}.")
    result = pipeline.analyze(parsers.timeline(rows), app.state.s.detector, anomaly_alerts=False)
    return {"events": len(rows), "sources": Counter(r["source"] for r in rows),
            # uploads never reach the LLM: visitors' logs stay on this server and cost nothing
            "incidents": [{**i, "report": analyst.report(i, result.events, use_llm=False)} for i in result.incidents]}


@app.post("/api/analyze")
async def analyze(auth: UploadFile | None = File(None), windows: UploadFile | None = File(None),
                  firewall: UploadFile | None = File(None)):
    """Run the rules and correlation on your own logs. Nothing is stored."""
    texts = [await _read(f) if f else "" for f in (auth, windows, firewall)]
    return await asyncio.to_thread(_analyze_upload, *texts)


class Playback:
    """One viewer's private replay of the day."""

    def __init__(self, ws, state):
        self.ws, self.s = ws, state
        self.paused, self.speed = False, 1
        self.tasks = set()
        self.reset()

    def reset(self):
        self.clock, self.i, self.approved, self.run = self.s.start, 0, {}, getattr(self, "run", 0) + 1
        self.seen, self.reported, self.finished = {}, set(), False

    async def send(self, **message):
        await self.ws.send_json(message)

    def slow(self):
        return any(a <= self.clock <= b for a, b in self.s.slow_zones)

    async def tick(self):
        slow = self.slow()
        target = self.clock + timedelta(seconds=TICK * self.speed * (SLOW if slow else FAST))
        if not slow:      # never jump over the start of an attack
            target = min([a for a, _ in self.s.slow_zones if a > self.clock] + [target])
        self.clock = min(target, self.s.end)
        batch = []
        while self.i < len(self.s.times) and self.s.times[self.i] <= self.clock:
            batch.append(self.s.result.steps[self.i])
            self.i += 1
        alerting = [x for x in batch if x.alerts]
        plain = [x for x in batch if not x.alerts]
        shown = plain if len(plain) <= 6 else plain[:: len(plain) // 4][:4]
        await self.send(type="tick", clock=self.clock.isoformat(), slow=slow, count=len(batch),
                        anomaly=max((x.anomaly for x in batch), default=0), events=[x.event for x in shown])
        for x in alerting:
            self.seen[x.incident["id"]] = datetime.fromisoformat(x.event["time"])
            sentences = [analyst.alert_sentence(a) for a in x.alerts]
            refs = dict.fromkeys(c for line in sentences for c in line["cites"])
            await self.send(type="alert", alerts=x.alerts, incident=x.incident, event=x.event, sentences=sentences,
                            evidence=[analyst.evidence_item(self.s.result.events, r) for r in refs],
                            confidence=analyst.confidence(x.incident))
        for iid, last in self.seen.items():
            final = self.s.incidents.get(iid)
            if final and iid not in self.reported and self.clock >= datetime.fromisoformat(final["end"]) + timedelta(seconds=230):
                self.reported.add(iid)
                task = asyncio.create_task(self.deliver_report(iid, self.run))
                self.tasks.add(task)
                task.add_done_callback(self.tasks.discard)
        if self.clock >= self.s.end and not self.finished:
            self.finished = True
            await self.send(type="done")

    async def deliver_report(self, iid, run):
        try:
            rep = await asyncio.to_thread(self.s.report, iid)
            if run == self.run:
                await self.send(type="report", incident=self.s.incidents[iid], report=rep)
        except (WebSocketDisconnect, RuntimeError):
            pass

    async def approve(self, iid, action_id):
        if iid not in self.reported:
            return
        wanted = {a["id"]: a for a in analyst.actions(self.s.incidents[iid])}
        if action_id in wanted:
            done = self.approved.setdefault(iid, set())
            done.add(action_id)
            await self.send(type="action", incident=iid, action=wanted[action_id], done=len(done),
                            total=len(wanted), contained=len(done) == len(wanted))

    async def listen(self):
        while True:
            try:
                m = json.loads(await self.ws.receive_text())
                kind = m.get("type")
            except (ValueError, AttributeError):
                continue
            if kind == "pause":
                self.paused = bool(m.get("on"))
            elif kind == "speed" and m.get("value") in (1, 2, 4):
                self.speed = m["value"]
            elif kind == "restart":
                self.reset()
                self.paused = False
                await self.send(type="reset")
            elif kind == "approve":
                await self.approve(str(m.get("incident")), str(m.get("action")))

    async def play(self):
        await self.send(type="hello", hosts=self.s.detector.profile.host_by_ip, start=self.s.start.isoformat(),
                        threshold=anomaly.THRESHOLD, total=len(self.s.times))
        while True:
            if not self.paused and not self.finished:
                await self.tick()
            await asyncio.sleep(TICK)


@app.websocket("/ws/live")
async def live(ws: WebSocket):
    s = app.state.s
    await ws.accept()
    if s.viewers >= MAX_VIEWERS:
        await ws.close(1013, "Too many viewers right now")
        return
    s.viewers += 1
    p = Playback(ws, s)
    jobs = [asyncio.create_task(p.play()), asyncio.create_task(p.listen())]
    try:
        done, _ = await asyncio.wait(jobs, return_when=asyncio.FIRST_COMPLETED)
        for job in done:
            if job.exception() and not isinstance(job.exception(), (WebSocketDisconnect, RuntimeError)):
                log.error("live stream failed", exc_info=job.exception())
    finally:
        s.viewers -= 1
        for job in [*jobs, *p.tasks]:
            job.cancel()


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(ROOT / "web/index.html")


app.mount("/", StaticFiles(directory=ROOT / "web"), name="web")
