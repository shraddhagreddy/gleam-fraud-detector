"""Tests for the rule-based checks in fraud_detector.check_entry.

check_entry returns a list of (message, severity) tuples. The IP lookup is
replaced with a stub so the tests run offline and never call ipapi.co.
"""
import pytest

import fraud_detector
from fraud_detector import check_entry


@pytest.fixture(autouse=True)
def offline_ip_lookup(monkeypatch):
    lookups = {"9.9.9.9": {"org": "Example Hosting Ltd"}}
    monkeypatch.setattr(fraud_detector, "ip_lookup", lambda ip: lookups.get(ip, {}))


def messages(flags):
    return [msg for msg, _severity in flags]


def entry(**overrides):
    base = {"email": "someone@gmail.com", "ip": "1.1.1.1", "actions_per_minute": 1}
    base.update(overrides)
    return base


def test_clean_entry_has_no_flags():
    assert check_entry(entry()) == []


def test_disposable_email_flag():
    flags = check_entry(entry(email="abc@mailinator.com"))
    assert ("Disposable email provider detected", "medium") in flags


def test_duplicate_email_is_high_severity():
    flags = check_entry(entry(duplicate_email=True))
    assert ("Duplicate email detected", "high") in flags


def test_hosting_ip_flag():
    flags = check_entry(entry(ip="9.9.9.9"))
    assert "IP from data center/cloud provider" in messages(flags)


def test_bot_behavior_flag():
    flags = check_entry(entry(actions_per_minute=50))
    assert any(m.startswith("Bot-like") for m in messages(flags))


def test_bot_threshold_is_exclusive():
    assert check_entry(entry(actions_per_minute=20)) == []
