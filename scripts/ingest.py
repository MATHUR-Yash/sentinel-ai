"""Stage 1 demo: generate the sample day, parse it, save one clean timeline."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sentinel import loggen, parsers

loggen.generate(ROOT / "data/raw")
df = parsers.load_all(ROOT / "data/raw")
(ROOT / "data/processed").mkdir(parents=True, exist_ok=True)
df.to_csv(ROOT / "data/processed/events.csv", index=False)
print(f"{len(df)} events from {df['time'].min()} to {df['time'].max()}")
print(df.groupby(["source", "event"]).size().to_string())
print("\nFailed logins by address:")
print(df[df["event"] == "login_failed"]["src_ip"].value_counts().head(5).to_string())
