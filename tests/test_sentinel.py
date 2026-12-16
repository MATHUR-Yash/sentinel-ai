import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sentinel import analyst, loggen, parsers, pipeline  # noqa: E402
from server.app import app  # noqa: E402


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="session")
def state(client):
    return app.state.s


# ---------- Stage 1 ----------
def test_parsers_skip_junk_and_keep_references():
    text = "garbage\nDec 14 03:01:12 web sshd[1]: Failed password for invalid user bob from 45.33.12.9 port 5 ssh2\n"
    [row] = parsers.parse_auth(text)
    assert (row["user"], row["src_ip"], row["event"], row["raw_ref"]) == ("bob", "45.33.12.9", "login_failed", "auth.log:2")
    assert parsers.parse_windows('not json\n[]\n{"EventID": 1}\n{"EventID": 4624}\n') == []
    assert parsers.parse_firewall("") == [] and parsers.parse_firewall("a,b\n1,2\n") == []


def test_references_point_at_the_real_line(state):
    lines = (ROOT / "data/raw/auth.log").read_text().splitlines()
    for ref, e in state.result.events.items():
        if ref.startswith("auth.log"):
            assert e["details"] in lines[int(ref.split(":")[1]) - 1]


# ---------- Stages 2 to 4 ----------
def test_both_attacks_become_two_separate_incidents(state):
    theft, ssh = state.result.incidents
    assert theft["score"] == 100 and ssh["score"] < theft["score"]
    assert [a["rule"] for a in theft["alerts"]] == [
        "macro_attachment", "office_shell", "scheduled_task", "admin_share", "lsass_dump",
        "brute_force", "login_after_bruteforce", "exfiltration"]
    assert theft["hosts"] == ["DC-01", "FS-02", "WS-14"] and theft["external_ips"] == ["203.0.113.45"]
    assert [a["rule"] for a in ssh["alerts"]] == ["brute_force", "login_after_bruteforce"]
    assert len(ssh["alerts"][0]["evidence"]) == 60


@pytest.mark.parametrize("seed", range(9000, 9005))
def test_clean_days_raise_no_alerts(state, tmp_path, seed):
    loggen.generate(tmp_path, seed=seed, attacks=False)
    assert pipeline.analyze(parsers.load_all(tmp_path), state.detector).incidents == []


def test_model_flags_what_no_rule_covers(state):
    """A never-seen program contacting a never-seen address matches no rule, only the model."""
    day = "2026-12-14T11:0"
    win = ('{"TimeCreated": "%s0:00", "EventID": 4688, "Computer": "WS-05", "TargetUserName": "sneha", '
           '"NewProcessName": "xk2.exe", "ParentProcessName": "explorer.exe", "CommandLine": "xk2.exe"}' % day)
    net = f"time,src_ip,dst_ip,dst_port,action,bytes_out\n{day}1:00,10.20.4.15,192.0.2.77,443,ALLOW,900\n"
    table = parsers.timeline(parsers.parse_windows(win) + parsers.parse_firewall(net))
    [incident] = pipeline.analyze(table, state.detector).incidents
    assert incident["alerts"][0]["rule"] == "anomaly"
    assert pipeline.analyze(table, state.detector, anomaly_alerts=False).incidents == []


# ---------- Stage 7 ----------
def test_every_built_in_report_passes_the_same_check_as_the_ai(state):
    for i in state.result.incidents:
        assert analyst.problems(analyst.built_in(i), analyst.facts(i, state.result.events)) == []


@pytest.mark.parametrize("text, cites, expected", [
    ("The attacker was on DC-01.", [], "no citation"),
    ("The attacker was on DC-01.", ["auth.log:999999"], "not in the evidence"),
    ("It then moved to DB-07.", None, "DB-07"),
    ("It sent 9.7 GB away.", None, "9.7"),
    ("It called 8.8.8.8.", None, "8.8.8.8"),
])
def test_invented_facts_are_rejected(state, text, cites, expected):
    i = state.result.incidents[0]
    cites = i["alerts"][0]["evidence"] if cites is None else cites
    found = analyst.problems({"sentences": [{"text": text, "cites": cites}], "verdict": "Contain it."},
                             analyst.facts(i, state.result.events))
    assert any(expected in f for f in found)


class FakeClaude:
    """Stands in for the API: returns the given drafts in order and records the requests."""

    def __init__(self, drafts):
        import json
        from types import SimpleNamespace as N
        self.calls = []

        def create(**kw):
            self.calls.append(kw)
            return N(stop_reason="end_turn", content=[N(type="text", text=json.dumps(drafts[len(self.calls) - 1]))])
        self.beta = N(messages=N(create=create))


@pytest.mark.parametrize("good_second", [True, False])
def test_bad_ai_draft_is_retried_then_replaced(state, monkeypatch, good_second):
    i = state.result.incidents[0]
    good = {"sentences": [{"text": "Priya opened a document on WS-14.", "cites": i["alerts"][0]["evidence"]}], "verdict": "Contain it."}
    bad = {"sentences": [{"text": "It stole 9.7 GB.", "cites": []}], "verdict": "Contain it."}
    fake = FakeClaude([bad, good if good_second else bad])
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    monkeypatch.setattr(analyst.anthropic, "Anthropic", lambda **kw: fake)
    rep = analyst.report(i, state.result.events)
    assert len(fake.calls) == 2
    assert rep["writer"] == (analyst.MODEL if good_second else "built-in writer")
    assert "9.7" not in str(rep["sentences"])


# ---------- Stage 5 ----------
def test_hunting_search(client):
    r = client.get("/api/events", params={"q": "PowerShell", "user": "priya"}).json()
    assert r["total"] == 1 and "winword.exe" in r["events"][0]["details"]
    assert client.get("/api/events", params={"limit": 9999}).status_code == 422
    assert client.get("/api/incidents/nope/report").status_code == 404


def test_upload(client):
    raw = ROOT / "data/raw"
    files = {"auth": ("a.log", (raw / "auth.log").read_bytes()), "firewall": ("f.csv", (raw / "firewall.csv").read_bytes())}
    r = client.post("/api/analyze", files=files).json()
    assert r["events"] > 1000 and {i["alerts"][0]["rule"] for i in r["incidents"]} == {"brute_force", "exfiltration"}
    assert all(i["report"]["writer"] == "built-in writer" for i in r["incidents"])
    assert client.post("/api/analyze", files={"auth": ("a.log", b"hello")}).status_code == 422
    assert client.post("/api/analyze", files={"auth": ("a.log", b"x" * 2_000_001)}).status_code == 413
    assert client.post("/api/analyze").status_code == 422


def test_live_stream_reports_and_containment(client, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setattr("server.app.TICK", 0.002)
    monkeypatch.setattr("server.app.SLOW", 5000)
    monkeypatch.setattr("server.app.FAST", 400_000)
    count, alerts, reports = 0, 0, {}
    with client.websocket_connect("/ws/live") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "hello"
        while True:
            m = ws.receive_json()
            if m["type"] == "tick":
                count += m["count"]
            elif m["type"] == "alert":
                alerts += len(m["alerts"])
            elif m["type"] == "report":
                reports[m["incident"]["id"]] = m["report"]
            elif m["type"] == "done":
                break
        assert (count, alerts, set(reports)) == (hello["total"], 10, {"INC-001", "INC-002"})
        ws.send_text("not json")
        ws.send_json({"type": "approve", "incident": "INC-001", "action": "isolate:EVERYTHING"})
        wanted = [a["id"] for a in reports["INC-001"]["actions"]]
        for a in wanted:
            ws.send_json({"type": "approve", "incident": "INC-001", "action": a})
        replies = [ws.receive_json() for _ in wanted]
        assert [r["contained"] for r in replies] == [False] * (len(wanted) - 1) + [True]
        ws.send_json({"type": "restart"})
        assert ws.receive_json()["type"] == "reset"
