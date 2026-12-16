"""Runs one timeline through rules, anomaly model and correlator, recording what happened at each event."""
from dataclasses import asdict, dataclass
from datetime import timedelta

from .anomaly import THRESHOLD, FeatureTracker
from .incidents import Correlator, severity
from .rules import Alert, RuleEngine

QUIET = timedelta(hours=1)     # after an alert, the model stays quiet about that machine for this long


@dataclass
class Step:
    event: dict
    anomaly: float
    alerts: list        # alert snapshots created at this event
    incident: dict      # snapshot of the incident they joined, or None


@dataclass
class Result:
    steps: list
    incidents: list
    events: dict        # raw_ref -> event


def alert_view(a):
    d = asdict(a)
    d["time"] = a.time.isoformat()
    d["severity"] = severity(a.score)
    return d


def incident_view(i):
    return {"id": i.id, "score": i.score, "severity": severity(i.score), "phases": i.phases,
            "hosts": sorted({v for k, v in i.entities if k == "host"}),
            "users": sorted({v for k, v in i.entities if k == "user"}),
            "external_ips": sorted({v for k, v in i.entities if k == "ip"}),
            "start": i.alerts[0].time.isoformat(), "end": i.last.isoformat(),
            "alerts": [alert_view(a) for a in i.alerts]}


def event_view(e, score=0.0):
    return {**e, "time": e["time"].isoformat(), "anomaly": round(float(score), 3)}


def analyze(df, detector, anomaly_alerts=True):
    """anomaly_alerts=False keeps the ML score as context only, for networks the model was not trained on."""
    events = df.to_dict("records")
    tracker = FeatureTracker(detector.profile)
    seen = [tracker.update(e) for e in events]
    scores = detector.score([row for _, row in seen]) if events else []
    names = detector.profile.host_by_ip
    rules, correlator = RuleEngine(names), Correlator(names)
    steps, by_ref, quiet_until = [], {}, {}
    for e, (machine, _), score in zip(events, seen, scores):
        alerts = rules.process(e)
        covered = machine in quiet_until and e["time"] < quiet_until[machine]
        if alerts:
            quiet_until[machine] = e["time"] + QUIET
        elif anomaly_alerts and score > THRESHOLD + .1 and not covered:
            # no rule matched, but the model has not seen this machine behave like this before
            quiet_until[machine] = e["time"] + QUIET
            alerts = [Alert("anomaly", "Unusual behaviour (ML)", e["time"], phase="Execution", mitre="Anomaly", base=40,
                            host=machine, user=e["user"], src_ip=e["src_ip"], dst_ip=e["dst_ip"],
                            evidence=[e["raw_ref"]],
                            reason=f"activity on {machine} is unlike its normal 10-minute pattern")]
        home = None
        for a in alerts:
            a.anomaly = round(float(score), 3)
            home = correlator.add(a)
        view = event_view(e, score)
        by_ref[e["raw_ref"]] = view
        steps.append(Step(view, view["anomaly"], [alert_view(a) for a in alerts],
                          incident_view(home) if home else None))
    ranked = sorted(correlator.incidents, key=lambda i: -i.score)
    return Result(steps, [incident_view(i) for i in ranked], by_ref)
