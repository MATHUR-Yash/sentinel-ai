"""Stage 1: turn three log formats into one timeline with one shared schema."""
import io
import json
import re
from datetime import datetime
from pathlib import Path

import pandas as pd

COLUMNS = ["time", "source", "event", "host", "user", "src_ip", "dst_ip", "dst_port",
           "process", "parent", "details", "bytes_out", "raw_ref"]

SSH_RE = re.compile(
    r"^(?P<time>\w{3}\s+\d+ \d\d:\d\d:\d\d) (?P<host>\S+) sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) \w+ for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+")

WINDOWS_EVENTS = {4624: "login_success", 4625: "login_failed", 4688: "process_start",
                  4698: "task_created", 5145: "share_access", 10: "process_access"}


def _row(**values):
    row = dict.fromkeys(COLUMNS, "")
    row.update(dst_port=0, bytes_out=0)
    row.update(values)
    return row


def parse_auth(text, year=2026, name="auth.log"):
    rows = []
    for n, line in enumerate(text.splitlines(), 1):
        m = SSH_RE.match(line)
        if not m:
            continue   # skip, don't crash: real logs are full of lines we don't need
        try:
            when = datetime.strptime(f"{year} {m['time']}", "%Y %b %d %H:%M:%S")   # syslog has no year
        except ValueError:
            continue
        ok = m["result"] == "Accepted"
        rows.append(_row(time=when, source="linux", event="login_success" if ok else "login_failed",
                         host=m["host"], user=m["user"], src_ip=m["ip"],
                         details=line.split("]: ", 1)[1], raw_ref=f"{name}:{n}"))
    return rows


def parse_windows(text, name="windows_security.jsonl"):
    rows = []
    for n, line in enumerate(text.splitlines(), 1):
        try:
            e = json.loads(line)
            kind = WINDOWS_EVENTS[e["EventID"]]
            when = datetime.fromisoformat(e["TimeCreated"]).replace(tzinfo=None)
        except (ValueError, KeyError, TypeError):
            continue
        process, parent, details = "", "", ""
        if kind == "process_start":
            process, parent = str(e.get("NewProcessName", "")), str(e.get("ParentProcessName", ""))
            details = f"{e.get('CommandLine', process)} (parent {parent})"
        elif kind == "task_created":
            details = f"scheduled task {e.get('TaskName', '')}: {e.get('TaskContent', '')}"
        elif kind == "share_access":
            details = f"opened share {e.get('ShareName', '')}"
        elif kind == "process_access":
            process = str(e.get("SourceImage", ""))
            details = f"{process} read memory of {e.get('TargetImage', '')} access={e.get('GrantedAccess', '')}"
        else:
            details = f"logon type {e.get('LogonType', '?')}"
        ip = e.get("IpAddress", "")
        rows.append(_row(time=when, source="windows", event=kind, host=str(e.get("Computer", "")),
                         user=str(e.get("TargetUserName", "")), src_ip="" if ip == "-" else str(ip),
                         process=process, parent=parent, details=details, raw_ref=f"{name}:{n}"))
    return rows


def parse_firewall(text, name="firewall.csv"):
    try:
        table = pd.read_csv(io.StringIO(text), dtype=str, keep_default_na=False)
    except (pd.errors.ParserError, pd.errors.EmptyDataError):
        return []
    if not {"time", "src_ip", "dst_ip", "dst_port", "action", "bytes_out"} <= set(table.columns):
        return []
    rows = []
    for n, r in enumerate(table.to_dict("records"), 2):   # line 1 is the header
        try:
            when = datetime.fromisoformat(r["time"]).replace(tzinfo=None)
            port, sent = int(r["dst_port"]), int(r["bytes_out"])
        except ValueError:
            continue
        rows.append(_row(time=when, source="firewall",
                         event="conn_denied" if r["action"].upper() == "DENY" else "conn_allowed",
                         src_ip=r["src_ip"], dst_ip=r["dst_ip"], dst_port=port, bytes_out=sent,
                         details=f"{r['action']} {r['src_ip']} to {r['dst_ip']}:{port} sent {sent:,} bytes",
                         raw_ref=f"{name}:{n}"))
    return rows


def timeline(rows):
    """Stack parsed rows into one table in time order."""
    df = pd.DataFrame(rows, columns=COLUMNS)
    df["time"] = pd.to_datetime(df["time"])
    return df.sort_values("time", kind="stable").reset_index(drop=True)


def load_all(raw_dir):
    raw = Path(raw_dir)
    read = lambda name: (raw / name).read_text(encoding="utf-8")
    return timeline(parse_auth(read("auth.log")) + parse_windows(read("windows_security.jsonl"))
                    + parse_firewall(read("firewall.csv")))
