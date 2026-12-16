"""Run at build time: create the sample logs and train the model, so the server starts quickly."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sentinel import anomaly, loggen

loggen.generate(ROOT / "data/raw")
(ROOT / "models/detector.joblib").unlink(missing_ok=True)
anomaly.load_or_train(ROOT / "models/detector.joblib", ROOT / "data/processed/train")
print("Sample logs and model are ready.")
