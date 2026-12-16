# SentinelAI: project report

Everything that was built, how it works and why, in the order of the eight-stage roadmap. Use it to study the project and to answer interview questions about it.

## The idea

A company's computers write thousands of log lines a day. An attack leaves traces in those logs, but they are spread across machines and formats. SentinelAI does the first hour of a security analyst's work: it reads the logs, finds the suspicious lines, works out which ones belong to the same attack, and explains what happened with proof.

**The numbers for the sample day:** 1,663 events, 10 alerts, 2 incidents. On clean days in the test suite it raises no alerts.

## Tools used

| Area | Tools |
| --- | --- |
| Data and detection | Python 3.13, pandas, NumPy |
| Machine learning | scikit-learn (Isolation Forest), joblib |
| Backend | FastAPI, WebSockets, Uvicorn |
| Frontend | HTML, CSS, plain JavaScript, Canvas |
| AI analyst | Claude API (optional), with a built-in fallback writer |
| Quality and delivery | pytest, GitHub Actions, Render |

## Stage 1: Logs

**Files:** `sentinel/loggen.py`, `sentinel/parsers.py`, `scripts/ingest.py`

The generator fakes one day at a 20-person company and hides two attacks in it:

- **Attack A, 02:00.** 60 failed SSH passwords from one address, then a successful login.
- **Attack B, 09:38.** Priya opens an emailed Word file. Word starts hidden PowerShell, a scheduled task is added, the attacker moves to the file server, reads password memory, guesses into the domain controller, and sends out 2.4 GB.

There is one parser per format: a regular expression for Linux, JSON for Windows, and pandas for the firewall CSV. All three produce the same columns, so every later stage reads one table. This is called **normalization**.

Two decisions matter later:

- **`raw_ref`** keeps the original file and line of every event, such as `windows_security.jsonl:55`. The AI cites these.
- **Skip, don't crash.** Lines the parser does not recognise are ignored.

## Stage 2: Detection rules

**File:** `sentinel/rules.py`

| Rule | Looks for | MITRE technique |
| --- | --- | --- |
| Brute force | 5 failed logins from one address in 5 minutes | T1110 |
| Login after brute force | A success from that same address | T1078 |
| Macro attachment | Macro document opened from Outlook | T1566.001 |
| Office shell | Word or Excel starting PowerShell | T1059.001 |
| Hidden shell | Hidden or encoded PowerShell | T1059.001 |
| Scheduled task | A new task, worse if run from a public folder | T1053.005 |
| Admin share | `ADMIN$` opened between machines | T1021.002 |
| Password memory | A process reading LSASS | T1003.001 |
| Large upload | 500 MB to one outside address in 30 minutes | T1041 |

The rules see one event at a time and keep a small **sliding window** in a queue, the same two-pointer idea used in DSA. Each event enters and leaves the queue once, so the cost per event is constant on average.

## Stage 3: Anomaly detection

**Files:** `sentinel/anomaly.py`, `scripts/benchmark.py`

Rules only find attacks someone has thought of. The model learns what normal looks like and flags what is different.

- **Features:** for each machine and each 10 minutes, ten numbers such as failed logins, bytes uploaded, programs never seen before and addresses never seen before.
- **Model:** an Isolation Forest. It splits the data at random; unusual points get separated from the rest in fewer splits. It is **unsupervised**: it trains on 15 attack-free days and never sees an attack.
- **Threshold:** set on 5 other normal days, so that a score of 0.60 is the 99.5th percentile of normal.

**A problem found while building:** the first version scored the scheduled task and the password dump 0.00. Those features are always zero in training, and a forest cannot split on a column that never changes. The fix was a separate novelty score for first-ever sightings, combined with the forest score by taking the higher one.

### Test on public data

KDD Cup 1999, a public attack dataset (10% sample). Trained on 52,699 normal connections, tested on 57,754 attacks and 17,567 new normal connections.

| Measure | Result | Meaning |
| --- | --- | --- |
| Recall | 94.2% | Attacks that were caught |
| Precision | 99.6% | Alarms that were right |
| False alarm rate | 1.2% | Normal traffic flagged by mistake |
| ROC AUC | 0.995 | How well scores separate attack from normal |

| Attack type | Caught |
| --- | --- |
| Flooding (DoS) | 95.8% |
| Scanning (probe) | 93.0% |
| Gaining admin (U2R) | 40.4% |
| Remote break-in (R2L) | 10.8% |

How to read this honestly:

- The overall recall is high because floods and scans are most of the test. Break-ins look like ordinary logins, so the model misses most of them. The rules cover that gap.
- Precision depends on the mix. This test is mostly attacks; on a real network, where attacks are rare, it would be much lower.
- Duplicate rows were removed first, because they are a known flaw of this dataset that inflates results.
- The dataset is from 1999. It shows that the method works, not that it would catch today's attacks at this rate.
- This benchmark uses the same algorithm as the live model, but a separate model trained on KDD's own features.

## Stage 4: Risk scores and incidents

**Files:** `sentinel/incidents.py`, `sentinel/pipeline.py`

`score = 0.75 × seriousness + 10 × anomaly + machine value + 4 × (attack stages − 1)`, capped at 100.

A domain controller is worth more than a laptop. An alert also rises as the attack around it grows, which is why alerts move up the queue during the replay.

**Correlation:** alerts that share a machine, an account or an outside address within two hours join the same incident. If one alert links two incidents, they merge. This is the same idea as **connected components** in a graph, and it turns 8 separate alerts into one story.

## Stage 5: Backend

**File:** `server/app.py`

| Endpoint | Job |
| --- | --- |
| `WS /ws/live` | Streams the day: events, alerts, reports. Accepts pause, speed, restart and approve |
| `GET /api/events` | Search the timeline |
| `GET /api/incidents` | All incidents |
| `GET /api/incidents/{id}/report` | The analyst's report |
| `GET /api/overview` | Totals and model results |
| `POST /api/analyze` | Run detection on uploaded logs |
| `GET /api/health` | Used by the host to check the server |

A **WebSocket** stays open, so the server can push updates instead of the browser asking repeatedly. The server analyses the day once at startup and then replays the recorded result, so each viewer has a private replay they can pause. Quiet hours run fast and attacks run slowly.

## Stage 6: Dashboard

**Files:** `web/index.html`, `web/styles.css`, `web/app.js`, `web/charts.js`

The original animated mock-up had its attack scripted in JavaScript. This version keeps the design, but everything on screen arrives from the server.

- **Live:** ranked alerts, attack stages, network map, anomaly chart, analyst, log stream.
- **Hunt:** search all events.
- **Model:** benchmark results.
- **Your logs:** upload files and run the same rules.

The map and chart are drawn on Canvas. Alerts slide to their new rank with the FLIP technique: measure the old position, move the element, then animate the difference.

## Stage 7: AI analyst

**File:** `sentinel/analyst.py`

The risk with AI in security is an invented detail that sounds right. So the report is checked by code, not trusted:

1. The AI receives only the incident's alerts and their log lines.
2. It must answer in a fixed JSON shape: sentences, each with citations, and a verdict.
3. Code rejects the report if a sentence has no citation, a citation is not real evidence, or a number, address or machine name is not in the evidence.
4. A rejected report is retried once with the reasons. If it fails again, the built-in writer takes over.

This is called **grounding**. It proves that the cited lines and numbers are real. It does not prove that every sentence interprets them correctly, so a person still approves every action.

Without an API key the built-in writer produces every report from templates. The dashboard always names the writer.

**Response actions** (isolate a machine, disable an account, block an address) need approval and are simulated, because there is no real network behind the demo.

## Stage 8: Testing and delivery

**Files:** `tests/test_sentinel.py`, `.github/workflows/test.yml`, `render.yaml`

20 automated tests cover the parsers, both attacks, clean days, the model catching something no rule covers, rejected AI reports, uploads, and a full live replay over the WebSocket. GitHub runs them on every push. The Claude API is replaced by a stand-in during tests, so they need no key.

`render.yaml` describes the hosting, so Render can build and run the project from the repository. The site is live on the free plan at https://sentinelai-ud0h.onrender.com. The full replay, approvals, search and log upload were tested there. It sleeps after 15 minutes without visitors and takes about a minute to wake. Every push to `main` redeploys it.

`docs/demo.mp4` is a 73-second captioned walkthrough. `scripts/record_demo.py` records it from the running site, so it can be remade after any change.

## Security choices

- Log text can be written by an attacker. The page inserts it only as text, never as HTML, which blocks script injection. The AI is told that log text is evidence, not instructions, and its output is checked.
- A Content Security Policy allows scripts only from the site itself.
- Uploads are limited to 2 MB a file and 20,000 events, stay in memory, and never go to the AI.
- Each incident report is generated once and shared, so visitors cannot run up an AI bill.
- The API key is read from the environment and is never in the code.

## Limits

- The company and its logs are simulated. Real logs are messier and would need more parsers and tuning.
- The rules and the sample attacks were written together, so catching both attacks shows the pipeline works. It is not a measure of real-world accuracy; the public benchmark is the independent test.
- The live model only knows the sample company, so it raises no alerts on uploaded logs. The rules still run.
- There are no user accounts and no database. The site is a demo, not a product for a real security team.

## Questions an interviewer may ask

**Why use both rules and ML?** Rules are precise but only find known patterns. ML finds new behaviour but misses attacks that look normal. The benchmark shows exactly that gap.

**Why Isolation Forest?** Labelled attacks are rare in real companies. It needs only normal data, trains in seconds and has few settings.

**How do you stop the AI making things up?** Limited input, a fixed output shape, and a code check of every citation and number, with a fallback that does not use AI.

**What would you build next?** A real log collector, retraining on each company's own normal days, and logins so a team can work on incidents together.
