"""Train the fraud model and check that it beats the rules it is built on.

    python train_model.py

Steps:
1. Hold out 20% of the data as a test set (stratified, seed 42).
2. On the other 80%, run 5-fold cross-validation for two scorers:
   - the rules baseline: how many of the four checks an entry fails
   - logistic regression on the same four signals
3. Pick the probability threshold that gives the best F1 across the
   cross-validation folds, so the cut-off is chosen without seeing the test set.
4. Refit on the full 80%, report test-set metrics at that threshold, and save the
   model, its feature list and the threshold to models/fraud_model.pkl.

Fraud is the minority class, so the headline metric is average precision (area
under the precision-recall curve). Accuracy alone would look good for a model that
never flags anything.
"""
from __future__ import annotations

import json
import os

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, f1_score, precision_recall_curve,
                             precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from features import FEATURES, feature_row, rule_score

SEED = 42


def load(path: str = os.path.join("data", "fraud_training_data.csv")):
    df = pd.read_csv(path)
    X = np.array([feature_row(r) for r in df.to_dict("records")], dtype=float)
    return X, df["fraud"].values.astype(int)


def make_model():
    return make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000))


def best_f1_threshold(y_true, scores) -> float:
    precision, recall, thresholds = precision_recall_curve(y_true, scores)
    f1 = 2 * precision * recall / np.maximum(precision + recall, 1e-12)
    return float(thresholds[np.argmax(f1[:-1])])


def scores_at(y_true, scores, threshold) -> dict:
    pred = (scores >= threshold).astype(int)
    return {
        "average_precision": average_precision_score(y_true, scores),
        "roc_auc": roc_auc_score(y_true, scores),
        "precision": precision_score(y_true, pred, zero_division=0),
        "recall": recall_score(y_true, pred, zero_division=0),
        "f1": f1_score(y_true, pred, zero_division=0),
        "flagged_share": float(pred.mean()),
    }


def cross_validate(X, y, folds: int = 5) -> dict:
    """Out-of-fold scores for the rules and the model, plus the model's threshold."""
    oof_model = np.zeros(len(y))
    for tr, va in StratifiedKFold(folds, shuffle=True, random_state=SEED).split(X, y):
        oof_model[va] = make_model().fit(X[tr], y[tr]).predict_proba(X[va])[:, 1]
    oof_rules = rule_score(X)
    return {
        "model_scores": oof_model,
        "rule_scores": oof_rules,
        "model_threshold": best_f1_threshold(y, oof_model),
        "rule_threshold": best_f1_threshold(y, oof_rules),
    }


def main():
    X, y = load()
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, stratify=y, random_state=SEED)
    print(f"{len(y)} entries, {y.mean():.1%} fraud | train {len(y_tr)}, test {len(y_te)}")

    cv = cross_validate(X_tr, y_tr)
    model = make_model().fit(X_tr, y_tr)

    results = {
        "rules baseline (count of failed checks)": scores_at(
            y_te, rule_score(X_te), cv["rule_threshold"]),
        "logistic regression": scores_at(
            y_te, model.predict_proba(X_te)[:, 1], cv["model_threshold"]),
    }
    results["rules baseline (count of failed checks)"]["threshold"] = cv["rule_threshold"]
    results["logistic regression"]["threshold"] = cv["model_threshold"]

    print(f"\nTest set ({len(y_te)} entries, {y_te.sum()} fraud). Thresholds chosen by"
          " cross-validation on the training data.\n")
    cols = ["average_precision", "roc_auc", "precision", "recall", "f1", "flagged_share"]
    print(f"{'':42s}" + "".join(f"{c:>18s}" for c in cols))
    for name, r in results.items():
        print(f"{name:42s}" + "".join(f"{r[c]:18.3f}" for c in cols))

    coefs = model[-1].coef_[0] / model[0].scale_
    print("\nWhat each signal adds to the log-odds of fraud (per unit):")
    for name, c in sorted(zip(FEATURES, coefs), key=lambda t: -abs(t[1])):
        print(f"  {name:20s} {c:+.3f}")

    os.makedirs("models", exist_ok=True)
    joblib.dump({"model": model, "features": FEATURES, "threshold": cv["model_threshold"]},
                os.path.join("models", "fraud_model.pkl"))
    with open(os.path.join("models", "metrics.json"), "w") as f:
        json.dump(results, f, indent=2)
    print("\nSaved models/fraud_model.pkl and models/metrics.json")


if __name__ == "__main__":
    main()
