"""Stage 4: score every alert, then join related alerts into one incident."""
from dataclasses import dataclass, field
from datetime import timedelta

from .rules import PHASES, is_internal

ASSET_VALUE = {"DC": 10, "FS": 7, "WEB": 5}      # how much it hurts if this machine falls
JOIN_WINDOW = timedelta(hours=2)


def asset_value(host):
    return ASSET_VALUE.get(host.split("-")[0], 2)


def severity(score):
    return "crit" if score >= 85 else "high" if score >= 65 else "med" if score >= 45 else "low"


@dataclass
class Incident:
    id: str
    alerts: list = field(default_factory=list)
    entities: set = field(default_factory=set)
    score: int = 0

    @property
    def phases(self):
        return [p for p in PHASES if any(a.phase == p for a in self.alerts)]

    @property
    def last(self):
        return max(a.time for a in self.alerts)


class Correlator:
    """Alerts that share a machine, an account or an outside address within two hours belong together."""

    def __init__(self, host_by_ip=None):
        self.host_by_ip = host_by_ip or {}
        self.incidents = []
        self.n_alerts = self.n_incidents = 0

    def entities(self, a):
        found = {("host", a.host), ("user", a.user)}
        for ip in (a.src_ip, a.dst_ip):
            if ip:
                found.add(("host", self.host_by_ip.get(ip, ip)) if is_internal(ip) else ("ip", ip))
        return {(k, v) for k, v in found if v}

    def add(self, alert):
        self.n_alerts += 1
        alert.id = f"A{self.n_alerts}"
        links = self.entities(alert)
        matches = [i for i in self.incidents if i.entities & links and alert.time - i.last <= JOIN_WINDOW]
        if matches:
            home = matches[0]
            for other in matches[1:]:      # this alert connects two stories into one
                home.alerts += other.alerts
                home.entities |= other.entities
                self.incidents.remove(other)
        else:
            self.n_incidents += 1
            home = Incident(f"INC-{self.n_incidents:03d}")
            self.incidents.append(home)
        home.alerts.append(alert)
        home.alerts.sort(key=lambda a: a.time)
        home.entities |= links
        self.rescore(home)
        return home

    @staticmethod
    def rescore(incident):
        """risk = pattern seriousness + how unusual + machine value + how far the attack has got."""
        progress = 4 * (len(incident.phases) - 1)
        for a in incident.alerts:
            a.score = min(100, round(.75 * a.base + 10 * a.anomaly + asset_value(a.host) + progress))
        incident.score = max(a.score for a in incident.alerts)
