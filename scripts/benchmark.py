"""Stage 3 benchmark: the same kind of model on a public attack dataset (KDD Cup 1999, 10% sample).

Trains on normal traffic only, picks its threshold on held-out normal traffic (1% false alarms),
then measures what it catches. Duplicate rows are removed first: they are a known flaw that inflates scores.
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.datasets import fetch_kddcup99
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split

FAMILY = {"probe": "satan ipsweep nmap portsweep", "r2l": "ftp_write guess_passwd imap multihop phf spy warezclient warezmaster",
          "u2r": "buffer_overflow loadmodule perl rootkit"}
family = {name: fam for fam, names in FAMILY.items() for name in names.split()}

raw = fetch_kddcup99(percent10=True, as_frame=True).frame
raw = raw.map(lambda v: v.decode() if isinstance(v, bytes) else v).drop_duplicates()
labels = raw.pop("labels").str.rstrip(".")
text = ["protocol_type", "service", "flag"]
X = np.log1p(raw.drop(columns=text).astype(float))
X = pd.concat([X, pd.get_dummies(raw[["protocol_type", "flag"]], dtype=float)], axis=1)

normal = labels == "normal"
common = raw.loc[normal, "service"].value_counts(normalize=True)
X["service_rarity"] = -np.log(raw["service"].map(common).fillna(1e-5).astype(float))
fit, rest = train_test_split(X[normal], test_size=.4, random_state=0)
calibrate, test_normal = train_test_split(rest, test_size=.5, random_state=0)

model = IsolationForest(n_estimators=300, max_samples=1024, random_state=0, n_jobs=-1).fit(fit)
limit = np.quantile(-model.score_samples(calibrate), .99)
test = pd.concat([test_normal, X[~normal]])
truth = np.r_[np.zeros(len(test_normal)), np.ones((~normal).sum())]
score = -model.score_samples(test)
flagged = score > limit
kinds = labels[~normal].map(lambda n: family.get(n, "dos")).to_numpy()
hits = flagged[len(test_normal):]
out = {
    "dataset": "KDD Cup 1999 (10% sample, duplicates removed)", "model": "Isolation Forest, trained on normal traffic only",
    "train_rows": len(fit), "test_normal": len(test_normal), "test_attacks": int((~normal).sum()),
    "precision": precision_score(truth, flagged), "recall": recall_score(truth, flagged),
    "f1": f1_score(truth, flagged), "false_alarm_rate": float(flagged[:len(test_normal)].mean()),
    "roc_auc": roc_auc_score(truth, score), "average_precision": average_precision_score(truth, score),
    "recall_by_family": {k: {"recall": float(hits[kinds == k].mean()), "count": int((kinds == k).sum())}
                         for k in ("dos", "probe", "r2l", "u2r")}}
out = json.loads(json.dumps(out), parse_float=lambda v: round(float(v), 4))
Path(__file__).resolve().parent.parent.joinpath("models/benchmark.json").write_text(json.dumps(out, indent=2) + "\n")
print(json.dumps(out, indent=2))
