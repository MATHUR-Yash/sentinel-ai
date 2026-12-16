"""Stage 3: unsupervised anomaly detection.

An Isolation Forest learns what a normal 10 minutes looks like on each machine, from attack-free days.
It never sees an attack while training, so it can flag behaviour that nobody wrote a rule for.
"""
from collections import defaultdict
from datetime import timedelta

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from . import loggen, parsers
from .rules import is_internal

WINDOW_MIN = 10
THRESHOLD = 0.60          # a calibrated score above this is "unusual"
FEATURES = ["failed_logins", "remote_logins", "program_starts", "never_seen_program", "never_seen_parent",
            "rare_windows_event", "upload_bytes", "never_seen_address", "off_hours_logins", "distinct_targets"]
NOVELTY = [3, 4, 5, 7]     # always zero on normal days, so the forest cannot learn a split on them
COMMON_EVENTS = {"login_success", "login_failed", "process_start", "conn_allowed", "conn_denied"}


class Profile:
    """What has been seen on normal days: programs, parent/child pairs, outside addresses, machine names."""

    def __init__(self):
        self.programs, self.pairs, self.addresses, self.host_by_ip = set(), set(), set(), {}

    def learn(self, events):
        for e in events:
            if e["event"] == "process_start":
                self.programs.add(e["process"])
                self.pairs.add((e["parent"], e["process"]))
            elif e["event"] == "conn_allowed" and not is_internal(e["dst_ip"]):
                self.addresses.add(e["dst_ip"])


class FeatureTracker:
    """Turns the event stream into one growing feature row per machine per 10-minute window."""

    def __init__(self, profile):
        self.p = profile
        self.rows = defaultdict(lambda: np.zeros(len(FEATURES)))
        self.targets = defaultdict(set)

    def update(self, e):
        machine = e["host"] or self.p.host_by_ip.get(e["src_ip"], e["src_ip"])
        key = (machine, e["time"].floor(f"{WINDOW_MIN}min"))
        row, kind = self.rows[key], e["event"]
        off_hours = not 7 <= e["time"].hour < 20
        if kind == "login_failed":
            row[0] += 1
        elif kind == "login_success":
            row[1] += bool(e["src_ip"])
            row[8] += off_hours and bool(e["src_ip"])
        elif kind == "process_start":
            row[2] += 1
            row[3] += e["process"] not in self.p.programs
            row[4] += (e["parent"], e["process"]) not in self.p.pairs
        elif kind == "conn_allowed":
            self.targets[key].add(e["dst_ip"])
            row[9] = len(self.targets[key])
            if not is_internal(e["dst_ip"]):
                row[6] += e["bytes_out"]
                row[7] += e["dst_ip"] not in self.p.addresses
        if kind not in COMMON_EVENTS:
            row[5] += 1
        return machine, squash(row)


def squash(row):
    """log(1+x) so that 2.4 GB and 60 failures sit on a comparable scale."""
    return np.log1p(row)


class Detector:
    def __init__(self, model, profile, median, limit):
        self.model, self.profile, self.median, self.limit = model, profile, median, limit

    def score(self, rows):
        """0..1, calibrated so that THRESHOLD is the 99.5th percentile of normal behaviour."""
        raw = -self.model.score_samples(np.asarray(rows))
        scaled = (raw - self.median) / (self.limit - self.median)
        forest = np.where(scaled <= 1, THRESHOLD * np.clip(scaled, 0, 1),
                          THRESHOLD + (1 - THRESHOLD) * (1 - np.exp(-1.2 * np.clip(scaled - 1, 0, None))))
        # Novelty is scored separately: one first-ever sighting is just over the threshold, several go towards 1.
        novelty = 1 - np.exp(-1.5 * np.asarray(rows)[:, NOVELTY].sum(axis=1))
        return np.maximum(forest, novelty)


def train(work_dir, days=20):
    """Train on simulated attack-free days; a separate few days set the alert threshold."""
    normal = []
    for i in range(days):
        loggen.generate(work_dir, day=loggen.DEFAULT_DAY - timedelta(days=days - i), seed=1000 + i, attacks=False)
        normal.append(parsers.load_all(work_dir).to_dict("records"))
    profile = Profile()
    profile.host_by_ip = {ip: host for host, ip in loggen.IP.items()}
    split = int(days * .75)
    for day in normal[:split]:
        profile.learn(day)

    def windows(day_list):
        tracker = FeatureTracker(profile)
        for day in day_list:
            for e in day:
                tracker.update(e)
        return squash(np.array(list(tracker.rows.values())))

    fit, calibrate = windows(normal[:split]), windows(normal[split:])
    model = IsolationForest(n_estimators=200, max_samples=512, random_state=0).fit(fit)
    raw = -model.score_samples(calibrate)
    return Detector(model, profile, float(np.median(raw)), float(np.quantile(raw, .995)))


def load_or_train(path, work_dir):
    if path.exists():
        return joblib.load(path)
    detector = train(work_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(detector, path)
    return detector
