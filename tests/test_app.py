"""App start-up: secrets come from the environment, never from fixed strings."""
import importlib
import sys

import pytest


@pytest.fixture
def load_app(monkeypatch, tmp_path):
    def _load(**env):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/test.db")
        for key in ("SECRET_KEY", "ADMIN_PASSWORD", "REVIEWER_PASSWORD"):
            monkeypatch.delenv(key, raising=False)
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        sys.modules.pop("app", None)
        return importlib.import_module("app")
    yield _load
    sys.modules.pop("app", None)


def test_secret_key_is_random_without_env(load_app):
    first = load_app().app.secret_key
    assert first != "supersecretkey" and len(first) >= 32


def test_secret_key_and_passwords_come_from_env(load_app):
    mod = load_app(SECRET_KEY="from-env", ADMIN_PASSWORD="s3cret-admin")
    assert mod.app.secret_key == "from-env"
    with mod.app.app_context():
        admin = mod.User.query.filter_by(username="admin").first()
        assert admin.check_password("s3cret-admin")
        assert not admin.check_password("admin123")
        reviewer = mod.User.query.filter_by(username="reviewer").first()
        assert reviewer.check_password("review123")  # demo password when not set


def test_login_page_loads(load_app):
    client = load_app().app.test_client()
    assert client.get("/login").status_code == 200
