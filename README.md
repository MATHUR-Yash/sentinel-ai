# SentinelAI

An AI security analyst. It reads raw Linux, Windows and firewall logs, finds attacks with rules and machine learning, joins the alerts into incidents, and writes a report in which every sentence cites the log lines that prove it.

The live dashboard replays one day at a simulated 20-person company with two hidden attacks: an SSH break-in at 02:00, and a phishing email at 09:38 that ends in 2.4 GB of stolen data. The company is simulated. The detection is real and runs on the server.

**[Open the live site](https://sentinelai-ud0h.onrender.com)** (the first visit can take about a minute while the free server wakes up)

![SentinelAI replaying the day: alerts appear, attack stages light up and the analyst writes its report](docs/demo.gif)

*The demo above plays at double speed. [Download the full 73-second video](https://github.com/MATHUR-Yash/sentinel-ai/raw/main/docs/demo.mp4).*

## Run it

You need Python 3.13.

```sh
pip install -r requirements.txt
python scripts/prepare.py
uvicorn server.app:app --port 8000
```

Open http://localhost:8000.

Reports come from a built-in writer by default. To have Claude write them, set `ANTHROPIC_API_KEY` before starting the server.

## Test it

```sh
pip install -r requirements-dev.txt
python -m pytest -q
```

## How it works

```
auth.log ─────────────┐
windows_security.jsonl ─┼─► parsers ─► timeline ─┬─► rules (MITRE ATT&CK) ─┐
firewall.csv ─────────┘                        └─► Isolation Forest ─────┴─► incidents ─► AI analyst ─► dashboard
```

| Stage | File | Job |
| --- | --- | --- |
| 1. Logs | `sentinel/loggen.py`, `sentinel/parsers.py` | Create sample logs, turn three formats into one timeline |
| 2. Rules | `sentinel/rules.py` | Nine attack patterns, each mapped to MITRE ATT&CK |
| 3. ML | `sentinel/anomaly.py`, `scripts/benchmark.py` | Score unusual behaviour, test the method on public data |
| 4. Incidents | `sentinel/incidents.py`, `sentinel/pipeline.py` | Risk scores, joining related alerts |
| 5. Backend | `server/app.py` | REST API and live WebSocket |
| 6. Dashboard | `web/` | Plain JavaScript and Canvas, no framework |
| 7. Analyst | `sentinel/analyst.py` | Reports with checked citations |

[PROJECT_REPORT.md](PROJECT_REPORT.md) explains each stage, the design decisions and the limits.

## Model results

Isolation Forest on KDD Cup 1999 (10% sample, duplicates removed), trained on normal traffic only:

| Recall | Precision | False alarms | ROC AUC |
| --- | --- | --- | --- |
| 94.2% | 99.6% | 1.2% | 0.995 |

It catches 96% of floods and 93% of scans, but only 11% of remote break-ins. That gap is why the rules exist. Reproduce it with `python scripts/benchmark.py`.

## Deploy it

The repository includes a [Render](https://render.com) blueprint. In Render choose **New > Blueprint**, pick this repository, and apply. The free plan is enough; it sleeps when idle, so the first visit can take about a minute.
