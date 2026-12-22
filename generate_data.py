"""Build the synthetic training data in data/fraud_training_data.csv.

    python generate_data.py                       # 5,000 entries, 8% fraud, seed 42
    python generate_data.py --n 20000 --fraud-rate 0.05 --seed 7

Each entry is labelled first, and its features are then drawn from the
distribution for that label. Real giveaways are mostly genuine entries, so fraud
is the minority class. The two classes overlap on purpose: some fraud looks
human (low speed, normal email) and some genuine people use a VPN or enter
twice, so no single rule catches everything without false alarms.
"""
from __future__ import annotations

import argparse
import csv
import os

import numpy as np

RESIDENTIAL_ASNS = [12345, 23456, 45678]
HOSTING_ASNS = [34567, 56789]  # must match features.HOSTING_ASNS

# Probability of each signal for genuine entries and for fraud
PROFILES = {
    "genuine": {"disposable": 0.03, "hosting": 0.06, "duplicate": 0.02},
    "fraud":   {"disposable": 0.45, "hosting": 0.50, "duplicate": 0.35},
}


def actions_per_minute(fraud: bool, rng: np.random.Generator) -> int:
    if fraud and rng.random() < 0.6:  # most fraud is scripted and fast
        value = rng.lognormal(mean=np.log(35), sigma=0.4)
    else:                             # people, and careful fraudsters, are slow
        value = rng.lognormal(mean=np.log(4), sigma=0.6)
    return int(np.clip(round(value), 1, 120))


def generate(n: int = 5000, fraud_rate: float = 0.08, seed: int = 42) -> list[dict]:
    rng = np.random.default_rng(seed)
    rows = []
    for _ in range(n):
        fraud = bool(rng.random() < fraud_rate)
        p = PROFILES["fraud" if fraud else "genuine"]
        hosting = rng.random() < p["hosting"]
        rows.append({
            "actions_per_minute": actions_per_minute(fraud, rng),
            "domain_type": int(rng.random() < p["disposable"]),
            "ip_asn": int(rng.choice(HOSTING_ASNS if hosting else RESIDENTIAL_ASNS)),
            "duplicate_email": int(rng.random() < p["duplicate"]),
            "fraud": int(fraud),
        })
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--n", type=int, default=5000, help="number of entries")
    ap.add_argument("--fraud-rate", type=float, default=0.08, help="share of entries that are fraud")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default=os.path.join("data", "fraud_training_data.csv"))
    args = ap.parse_args()

    rows = generate(args.n, args.fraud_rate, args.seed)
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    n_fraud = sum(r["fraud"] for r in rows)
    print(f"Saved {len(rows)} entries ({n_fraud} fraud, {n_fraud / len(rows):.1%}) to {args.out}")


if __name__ == "__main__":
    main()
