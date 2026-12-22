"""The app and the training script build the same features from an entry."""
import numpy as np

from features import FEATURES, extract_features, feature_row, rule_score


def test_disposable_flag_accepts_numbers_and_words():
    # sample_entries.json stores domain_type as 0/1; older data used "disposable"
    for value in (1, "1", "disposable", True):
        assert feature_row({"domain_type": value})[1] == 1
    for value in (0, "0", "normal", None, ""):
        assert feature_row({"domain_type": value})[1] == 0


def test_asn_becomes_a_hosting_flag_not_a_number():
    assert feature_row({"ip_asn": 34567})[2] == 1   # hosting provider
    assert feature_row({"ip_asn": 12345})[2] == 0   # home broadband
    assert feature_row({"ip_asn": "not a number"})[2] == 0


def test_extract_features_shape_and_order():
    x = extract_features({"actions_per_minute": 30, "domain_type": 1, "ip_asn": 56789,
                          "duplicate_email": 1})
    assert x.shape == (1, len(FEATURES))
    assert x.tolist() == [[30.0, 1.0, 1.0, 1.0]]


def test_rule_score_counts_failed_checks():
    X = np.array([[1, 0, 0, 0], [21, 0, 0, 0], [20, 1, 1, 1], [50, 1, 1, 1]])
    assert rule_score(X).tolist() == [0, 1, 3, 4]
