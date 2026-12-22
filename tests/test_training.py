"""The data generator and training pipeline behave as the README describes."""
import numpy as np

from features import feature_row
from generate_data import generate
from train_model import best_f1_threshold, cross_validate, make_model, scores_at


def _data(n=3000, seed=0):
    rows = generate(n=n, fraud_rate=0.08, seed=seed)
    X = np.array([feature_row(r) for r in rows], dtype=float)
    y = np.array([r["fraud"] for r in rows])
    return rows, X, y


def test_generator_is_seeded_and_fraud_is_the_minority():
    a, b = generate(500, seed=3), generate(500, seed=3)
    assert a == b
    _, _, y = _data()
    assert 0.05 < y.mean() < 0.11


def test_best_f1_threshold_separates_perfect_scores():
    y = np.array([0, 0, 1, 1])
    t = best_f1_threshold(y, np.array([0.1, 0.2, 0.8, 0.9]))
    assert 0.2 < t <= 0.8


def test_model_beats_the_rules_on_average_precision():
    _, X, y = _data()
    cv = cross_validate(X, y)
    model_ap = scores_at(y, cv["model_scores"], cv["model_threshold"])["average_precision"]
    rules_ap = scores_at(y, cv["rule_scores"], cv["rule_threshold"])["average_precision"]
    assert model_ap > rules_ap
    assert model_ap > 5 * y.mean()  # far better than flagging at random


def test_trained_model_ranks_obvious_fraud_above_a_normal_entry():
    _, X, y = _data()
    model = make_model().fit(X, y)
    bot = [[60, 1, 1, 1]]
    person = [[3, 0, 0, 0]]
    assert model.predict_proba(bot)[0, 1] > 0.9 > 0.1 > model.predict_proba(person)[0, 1]
