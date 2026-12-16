"""Stage 2: detection rules. Each one looks for a known attack pattern and names its MITRE ATT&CK technique.

Rules are incremental: they see one event at a time and keep a small memory, so the same code works
on a finished file and on a live stream.
"""
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import timedelta
from ipaddress import ip_address, ip_network

INTERNAL_NETS = [ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SHELLS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "mshta.exe"}
PHASES = ["Initial access", "Execution", "Persistence", "Credential access", "Lateral movement", "Exfiltration"]


def is_internal(ip):
    try:
        return any(ip_address(ip) in net for net in INTERNAL_NETS)
    except ValueError:
        return False


@dataclass
class Alert:
    rule: str
    title: str
    time: object
    phase: str
    mitre: str
    base: int                 # how serious this pattern is on its own, 0-100
    host: str = ""
    user: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    reason: str = ""
    evidence: list = field(default_factory=list)   # raw_ref of every log line that proves it
    id: str = ""
    score: int = 0
    anomaly: float = 0.0


class RuleEngine:
    FAILS, FAIL_WINDOW = 5, timedelta(minutes=5)
    EXFIL_BYTES, EXFIL_WINDOW = 500_000_000, timedelta(minutes=30)

    def __init__(self, host_by_ip=None):
        self.host_by_ip = host_by_ip or {}
        self.fails = defaultdict(deque)       # (src, host) -> recent failed logins
        self.last_burst = {}                  # (src, host) -> when brute force was last seen
        self.burst_alert = {}                 # (src, host) -> the open brute-force alert
        self.sent = defaultdict(deque)        # (src, dst) -> recent outbound flows
        self.sent_total = defaultdict(int)
        self.last_exfil = {}

    def process(self, e):
        out = []
        kind, t = e["event"], e["time"]
        where = dict(time=t, host=e["host"], user=e["user"], src_ip=e["src_ip"])

        if kind == "login_failed" and e["src_ip"]:
            key = (e["src_ip"], e["host"])
            q = self.fails[key]
            q.append((t, e["raw_ref"]))
            while t - q[0][0] > self.FAIL_WINDOW:
                q.popleft()
            if len(q) >= self.FAILS:
                fresh = key not in self.last_burst or t - self.last_burst[key] > self.FAIL_WINDOW
                self.last_burst[key] = t
                if fresh:
                    alert = Alert("brute_force", "Brute-force login attempts", phase="Credential access",
                                  mitre="T1110", base=55, evidence=[ref for _, ref in q], **where)
                    self.burst_alert[key] = alert
                    out.append(alert)
                else:   # same attack still running: keep the count current
                    alert = self.burst_alert[key]
                    alert.evidence.append(e["raw_ref"])
                minutes = max(1, round((t - alert.time).total_seconds() / 60))
                alert.reason = (f"{len(alert.evidence)} failed logins from {e['src_ip']} in about "
                                f"{minutes} minute{'s' if minutes > 1 else ''}")

        if kind == "login_success" and e["src_ip"]:
            key = (e["src_ip"], e["host"])
            if key in self.last_burst and t - self.last_burst[key] <= self.FAIL_WINDOW:
                inside = is_internal(e["src_ip"])
                out.append(Alert("login_after_bruteforce", "Login succeeded after brute force",
                                 phase="Lateral movement" if inside else "Initial access", mitre="T1078", base=85,
                                 evidence=[e["raw_ref"]],
                                 reason=f"{e['user']} logged in from {e['src_ip']}, the address that had just "
                                        "been guessing passwords", **where))
                del self.last_burst[key]
                self.fails[key].clear()

        if kind == "process_start":
            proc, parent, cmd = e["process"].lower(), e["parent"].lower(), e["details"].lower()
            hidden = "-enc" in cmd or "hidden" in cmd
            if proc in OFFICE and parent == "outlook.exe" and (".docm" in cmd or ".xlsm" in cmd):
                out.append(Alert("macro_attachment", "Macro document opened from email", phase="Initial access",
                                 mitre="T1566.001", base=45, evidence=[e["raw_ref"]],
                                 reason="an email attachment that can run macros was opened", **where))
            elif proc in SHELLS and parent in OFFICE:
                out.append(Alert("office_shell", "Office launched a hidden shell" if hidden else "Office launched a shell",
                                 phase="Execution", mitre="T1059.001", base=80, evidence=[e["raw_ref"]],
                                 reason=f"{parent} started {proc}, which documents should never do", **where))
            elif proc in SHELLS and hidden:
                out.append(Alert("hidden_shell", "Hidden or encoded PowerShell", phase="Execution",
                                 mitre="T1059.001", base=65, evidence=[e["raw_ref"]],
                                 reason="the command hides its window or its contents", **where))

        if kind == "task_created":
            writable = "\\users\\public" in e["details"].lower() or "\\temp" in e["details"].lower()
            out.append(Alert("scheduled_task", "Scheduled task created", phase="Persistence", mitre="T1053.005",
                             base=60 if writable else 35, evidence=[e["raw_ref"]],
                             reason="a new task starts a program again after every logon"
                                    + (", from a folder anyone can write to" if writable else ""), **where))

        if kind == "share_access" and "admin$" in e["details"].lower():
            out.append(Alert("admin_share", "Admin share used between machines", phase="Lateral movement",
                             mitre="T1021.002", base=70, evidence=[e["raw_ref"]],
                             reason=f"{e['user']} opened a hidden admin share on {e['host']}", **where))

        if kind == "process_access" and "lsass.exe" in e["details"].lower():
            out.append(Alert("lsass_dump", "Password memory (LSASS) read", phase="Credential access",
                             mitre="T1003.001", base=90, evidence=[e["raw_ref"]],
                             reason=f"{e['process']} read the process that holds Windows passwords", **where))

        if kind == "conn_allowed" and is_internal(e["src_ip"]) and not is_internal(e["dst_ip"]):
            key = (e["src_ip"], e["dst_ip"])
            q = self.sent[key]
            q.append((t, e["raw_ref"], e["bytes_out"]))
            self.sent_total[key] += e["bytes_out"]
            while t - q[0][0] > self.EXFIL_WINDOW:
                self.sent_total[key] -= q.popleft()[2]
            total = self.sent_total[key]
            quiet = key not in self.last_exfil or t - self.last_exfil[key].time > self.EXFIL_WINDOW
            if total >= self.EXFIL_BYTES:
                reason = f"{total / 1e9:.1f} GB sent to {e['dst_ip']} in under 30 minutes"
                if quiet:
                    where["host"] = self.host_by_ip.get(e["src_ip"], e["src_ip"])
                    alert = Alert("exfiltration", "Large upload to unknown address", phase="Exfiltration",
                                  mitre="T1041", base=90, dst_ip=e["dst_ip"], reason=reason,
                                  evidence=[ref for _, ref, size in q if size > 1_000_000], **where)
                    self.last_exfil[key] = alert
                    out.append(alert)
                else:   # same upload still running: keep the alert's numbers current
                    alert = self.last_exfil[key]
                    alert.reason = reason
                    alert.evidence.append(e["raw_ref"])
        return out
