"""Stage 1: generate realistic sample logs for a 20-person company.

Three formats come out, as they would in real life:
  auth.log                 Linux SSH (syslog text)
  windows_security.jsonl   Windows Security + Sysmon style events (JSON lines)
  firewall.csv             network flows (CSV)

With attacks=True two attacks are hidden in the day:
  A, 02:00  SSH brute force against the Linux web server that finally succeeds.
  B, 09:38  Phishing document on Priya's PC that ends in 2.4 GB of stolen data.
All IPs, names and hosts are invented (external IPs are only ever written to files).
"""
import csv
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

USERS = ["priya", "arjun", "meera", "rohan", "sneha", "kabir", "ananya", "vikram", "isha", "dev",
         "nisha", "rahul", "tara", "aman", "pooja", "karan", "divya", "neel", "riya", "sameer"]
ADMIN = "vikram"  # the only person who legitimately uses PowerShell and SSH a lot
PC = {u: f"WS-{i + 1:02d}" for i, u in enumerate(USERS)}
PC["priya"], PC["aman"] = "WS-14", "WS-01"
IP = {host: f"10.20.4.{int(host[3:]) + 10}" for host in PC.values()}
IP.update({"WEB-01": "10.20.2.10", "FS-02": "10.20.1.22", "DC-01": "10.20.1.5"})
SITES = ["142.250.77.14", "151.101.1.69", "104.18.32.7", "13.107.42.14", "52.95.120.3"]
APPS = ["chrome.exe", "excel.exe", "winword.exe", "outlook.exe", "teams.exe", "code.exe"]
BRUTE_IP, EXFIL_IP = "45.33.12.9", "203.0.113.45"
DEFAULT_DAY = datetime(2026, 12, 14)


def generate(out_dir, day=DEFAULT_DAY, seed=7, attacks=True):
    rng = random.Random(seed)
    ssh, win, net = [], [], []
    at = lambda h, m=0, s=0: day + timedelta(hours=h, minutes=m, seconds=s)
    jitter = lambda lo, hi: timedelta(seconds=rng.uniform(lo, hi))

    def sshd(t, text):
        ssh.append((t, f"{t:%b %d %H:%M:%S} WEB-01 sshd[{rng.randint(900, 9999)}]: {text}"))

    def windows(t, event_id, host, user, **extra):
        win.append((t, {"TimeCreated": t.isoformat(timespec="seconds"), "EventID": event_id,
                        "Computer": host, "TargetUserName": user, **extra}))

    def flow(t, src, dst, port, sent, received, action="ALLOW"):
        net.append((t, [t.isoformat(timespec="seconds"), src, dst, port, "tcp", action, sent, received]))

    # ---------- a normal working day ----------
    for user in USERS:
        host, ip = PC[user], IP[PC[user]]
        start, end = at(8, 40) + jitter(0, 4200), at(17, 15) + jitter(0, 5400)
        if rng.random() < .2:
            windows(start - timedelta(seconds=14), 4625, host, user, LogonType=2, IpAddress="-")
        windows(start, 4624, host, user, LogonType=2, IpAddress="-")
        t = start + jitter(60, 400)
        while t < end:
            kind = rng.random()
            if kind < .22:
                app = rng.choice(APPS)
                windows(t, 4688, host, user, NewProcessName=app, ParentProcessName="explorer.exe", CommandLine=app)
            elif kind < .30:
                windows(t, 4624, "FS-02", user, LogonType=3, IpAddress=ip)
                flow(t, ip, IP["FS-02"], 445, rng.randint(4_000, 900_000), rng.randint(10_000, 6_000_000))
            else:
                flow(t, ip, rng.choice(SITES), 443, rng.randint(1_200, 260_000), rng.randint(8_000, 4_000_000))
            t += jitter(80, 900)
    for minute in sorted(rng.sample(range(570, 1030), 4)):   # the admin's normal PowerShell
        windows(at(0, minute), 4688, PC[ADMIN], ADMIN, NewProcessName="powershell.exe",
                ParentProcessName="explorer.exe", CommandLine="powershell.exe Get-Service | Where Status -eq Stopped")
    for hour in (9, 11, 14, 16):
        t = at(hour, rng.randint(0, 59), rng.randint(0, 59))
        sshd(t, f"Accepted publickey for deploy from {IP[PC[ADMIN]]} port {rng.randint(40000, 60000)} ssh2")
        flow(t, IP[PC[ADMIN]], IP["WEB-01"], 22, rng.randint(3_000, 40_000), rng.randint(3_000, 90_000))
    for hour in range(24):   # nightly service jobs and internet background noise
        windows(at(hour, 5, rng.randint(0, 50)), 4624, "FS-02", "svc_backup", LogonType=5, IpAddress="-")
        for _ in range(rng.randint(2, 5)):
            flow(at(hour, rng.randint(0, 59), rng.randint(0, 59)), f"198.51.100.{rng.randint(2, 250)}",
                 IP["WEB-01"], rng.choice([22, 23, 3389, 8080]), 60, 0, "DENY")
        if rng.random() < .5:
            sshd(at(hour, rng.randint(0, 59), rng.randint(0, 59)),
                 f"Failed password for invalid user {rng.choice(['admin', 'test', 'oracle'])} "
                 f"from 198.51.100.{rng.randint(2, 250)} port {rng.randint(40000, 60000)} ssh2")
            # sshd writes plenty of lines that are not logins; the parser must skip them
            sshd(at(hour, rng.randint(0, 59), 30), "Received disconnect from 198.51.100.7 port 50112:11: Bye")

    if attacks:
        # ---------- attack A: SSH brute force ----------
        t = at(2, 0, 4)
        for i in range(60):
            name = ["root", "admin", "deploy", "ubuntu"][i % 4]
            invalid = "invalid user " if name in ("admin", "ubuntu") else ""
            sshd(t, f"Failed password for {invalid}{name} from {BRUTE_IP} port {rng.randint(40000, 60000)} ssh2")
            t += jitter(1, 4)
        sshd(t, f"Accepted password for deploy from {BRUTE_IP} port 52990 ssh2")
        flow(t, BRUTE_IP, IP["WEB-01"], 22, 48_000, 22_000)

        # ---------- attack B: phishing to data theft ----------
        ws, ws_ip = PC["priya"], IP[PC["priya"]]
        windows(at(9, 38, 12), 4688, ws, "priya", NewProcessName="winword.exe", ParentProcessName="outlook.exe",
                CommandLine='winword.exe "C:\\Users\\priya\\Downloads\\Invoice_Dec.docm"')
        windows(at(9, 38, 41), 4688, ws, "priya", NewProcessName="powershell.exe", ParentProcessName="winword.exe",
                CommandLine="powershell.exe -nop -w hidden -enc <base64 payload removed from sample>")
        flow(at(9, 38, 47), ws_ip, EXFIL_IP, 443, 2_100, 412_000)
        windows(at(9, 41, 5), 4698, ws, "priya", TaskName="WinUpdateSvc",
                TaskContent="run C:\\Users\\Public\\upd.exe at logon")
        windows(at(9, 46, 30), 4624, "FS-02", "priya", LogonType=3, IpAddress=ws_ip)
        windows(at(9, 46, 52), 5145, "FS-02", "priya", ShareName="ADMIN$", IpAddress=ws_ip)
        flow(at(9, 46, 52), ws_ip, IP["FS-02"], 445, 1_900_000, 40_000)
        windows(at(9, 51, 18), 10, "FS-02", "priya", SourceImage="rundll32.exe",
                TargetImage="lsass.exe", GrantedAccess="0x1410")
        t = at(9, 55, 2)
        for _ in range(8):
            windows(t, 4625, "DC-01", "svc_backup", LogonType=3, IpAddress=IP["FS-02"])
            t += jitter(3, 7)
        windows(t, 4624, "DC-01", "svc_backup", LogonType=3, IpAddress=IP["FS-02"])
        for i in range(6):   # 2.4 GB leaves in six chunks
            flow(at(9, 58, 10) + timedelta(seconds=42 * i), IP["DC-01"], EXFIL_IP, 443, 402_000_000, 90_000)

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    by_time = lambda row: row[0]
    (out / "auth.log").write_text("".join(l + "\n" for _, l in sorted(ssh, key=by_time)), encoding="utf-8", newline="\n")
    (out / "windows_security.jsonl").write_text(
        "".join(json.dumps(e) + "\n" for _, e in sorted(win, key=by_time)), encoding="utf-8", newline="\n")
    with open(out / "firewall.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["time", "src_ip", "dst_ip", "dst_port", "protocol", "action", "bytes_out", "bytes_in"])
        writer.writerows(row for _, row in sorted(net, key=by_time))
