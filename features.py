"""Turn a giveaway entry into the numbers the model uses.

The training script and the Flask app both call `extract_features`, so the model
always sees the same features in training and in use.
"""
from __future__ import annotations

import numpy as np

FEATURES = ["actions_per_minute", "disposable_email", "hosting_ip", "duplicate_email"]

# Autonomous system numbers in the synthetic data that belong to hosting or VPN
# providers. In a real deployment this comes from the IP lookup (proxy / vpn /
# hosting fields) instead of a fixed list.
HOSTING_ASNS = {34567, 56789}

# Same threshold as the bot check in fraud_detector.check_entry
BOT_ACTIONS_PER_MINUTE = 20


def _flag(value) -> int:
    """1 for truthy flags, including the strings 'disposable', 'true', 'yes' and '1'."""
    if isinstance(value, str):
        return int(value.strip().lower() in {"disposable", "true", "yes", "1"})
    return int(bool(value))


def feature_row(entry: dict) -> list[float]:
    try:
        actions = float(entry.get("actions_per_minute", 0) or 0)
    except (TypeError, ValueError):
        actions = 0.0
    try:
        asn = int(entry.get("ip_asn", 0) or 0)
    except (TypeError, ValueError):
        asn = 0
    return [
        actions,
        _flag(entry.get("domain_type", 0)),
        int(asn in HOSTING_ASNS or _flag(entry.get("hosting_ip", 0))),
        _flag(entry.get("duplicate_email", 0)),
    ]


def extract_features(entry: dict) -> np.ndarray:
    """Features for one entry, shape (1, len(FEATURES))."""
    return np.array([feature_row(entry)], dtype=float)


def rule_score(X: np.ndarray) -> np.ndarray:
    """How many of the four rules an entry breaks (0-4): the baseline the model must beat."""
    X = np.asarray(X, dtype=float)
    return ((X[:, 0] > BOT_ACTIONS_PER_MINUTE).astype(int) + X[:, 1] + X[:, 2] + X[:, 3])
