"""Test setup: stub flask_mysqldb with an in-memory FakeDB and import the app.

No MySQL server or mysqlclient build is needed. Run from the project root:
    pip install -r requirements-dev.txt
    pytest -q
"""
import os
import sys
import types

import pytest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TESTS_DIR)
sys.path.insert(0, ROOT)
sys.path.insert(0, TESTS_DIR)

# Must be set before app.py is imported (load_dotenv never overrides it).
os.environ['SECRET_KEY'] = 'pytest-only-secret-key-0123456789abcdef'
os.environ['COOKIE_SECURE'] = 'false'

from fakedb import FakeConnection, FakeDB  # noqa: E402

_current = {'db': None}


class _FakeMySQL:
    def __init__(self, app=None):
        self.app = app

    @property
    def connection(self):
        return FakeConnection(_current['db'])


_stub = types.ModuleType('flask_mysqldb')
_stub.MySQL = _FakeMySQL
sys.modules['flask_mysqldb'] = _stub

import app as app_module  # noqa: E402

CSRF = 'test-csrf-token'


@pytest.fixture
def db():
    fake = FakeDB()
    _current['db'] = fake
    app_module._failed_logins.clear()
    return fake


@pytest.fixture
def client(db):
    app_module.app.config.update(TESTING=True)
    with app_module.app.test_client() as test_client:
        yield test_client


@pytest.fixture
def login(client):
    """Put a user id and CSRF token straight into the session."""
    def _login(user_id):
        with client.session_transaction() as sess:
            sess['user_id'] = user_id
            sess['_csrf'] = CSRF
        return CSRF
    return _login


@pytest.fixture
def flashes(client):
    def _flashes():
        with client.session_transaction() as sess:
            return [message for _, message in sess.get('_flashes', [])]
    return _flashes
