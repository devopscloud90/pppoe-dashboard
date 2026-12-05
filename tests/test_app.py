"""Smoke and regression tests for the code-review fixes.

Every test runs against the in-memory FakeDB (see conftest.py / fakedb.py).
"""
import inspect
import os
import re
import runpy

import dotenv
import pytest
from werkzeug.security import generate_password_hash

import app as app_module
from conftest import CSRF, ROOT
from fakedb import GIB, FakeCursor, FakeDB

ADMIN, OPERATOR, VIEWER = 1, 2, 3


@pytest.fixture
def users(db):
    db.add_user(ADMIN, 'admin', role='admin')
    db.add_user(OPERATOR, 'oper', role='operator')
    db.add_user(VIEWER, 'view', role='viewer')
    return db


def csrf_from_session(client):
    with client.session_transaction() as sess:
        return sess.get('_csrf')


# --------------------------------------------------------------------------- 2.1 % formatting
def test_fake_cursor_reproduces_original_percent_bug():
    """Sanity check: the fake fails exactly like MySQLdb on the original query."""
    # MySQLdb surfaces this as TypeError ("not enough arguments for format string") or ProgrammingError.
    with pytest.raises((TypeError, ValueError)):
        FakeCursor(FakeDB()).execute("SELECT DATE_FORMAT(CURRENT_DATE(),'%Y-%m-01')", ())


def test_db_helpers_default_params_to_none():
    for helper in (app_module.rows, app_module.row, app_module.execute):
        assert inspect.signature(helper).parameters['params'].default is None


def test_subscribers_page_renders(client, users, login):
    users.add_radcheck('alice')
    users.add_profile(1, 'Starter-10M', 10240, 5120)
    login(OPERATOR)
    resp = client.get('/subscribers')
    assert resp.status_code == 200
    assert b'alice' in resp.data
    assert b'Starter-10M' in resp.data


# --------------------------------------------------------------------------- 2.2 route registration
def test_main_block_is_last_in_app_py():
    source = open(os.path.join(ROOT, 'app.py'), encoding='utf-8').read()
    main_at = source.index("if __name__ == '__main__':")
    last_route = max(m.start() for m in re.finditer(r'^@app\.', source, re.M))
    assert main_at > last_route


def test_all_routes_registered():
    endpoints = {rule.endpoint for rule in app_module.app.url_map.iter_rules()}
    assert {'subscribers', 'update_subscriber_policy', 'suspend_subscriber',
            'create_profile', 'enforce_quotas'} <= endpoints


# --------------------------------------------------------------------------- 2.3 error handler
def test_unknown_page_is_404(client, db):
    assert client.get('/does-not-exist').status_code == 404


def test_unknown_api_is_json_404(client, db):
    resp = client.get('/api/does-not-exist')
    assert resp.status_code == 404
    assert 'error' in resp.get_json()


def test_wrong_method_is_405(client, db):
    assert client.get('/logout').status_code == 405


# --------------------------------------------------------------------------- 2.4 input validation
@pytest.mark.parametrize('days', ['abc', '0', '366', '1.5'])
def test_usage_rejects_bad_days(client, users, login, days):
    login(VIEWER)
    assert client.get(f'/api/users/alice/usage?days={days}').status_code == 400


def test_usage_accepts_valid_days(client, users, login):
    login(VIEWER)
    resp = client.get('/api/users/alice/usage?days=30')
    assert resp.status_code == 200
    assert resp.get_json()['username'] == 'alice'


@pytest.mark.parametrize('quota', ['inf', 'nan', '-1', '0', 'abc', '2000000'])
def test_policy_rejects_bad_quota(client, users, login, flashes, quota):
    login(OPERATOR)
    resp = client.post('/subscribers/alice/policy', data={'csrf_token': CSRF, 'quota_gb': quota})
    assert resp.status_code == 302
    assert 'alice' not in users.policies
    assert any('Quota must be' in m for m in flashes())


def test_policy_rejects_unknown_profile(client, users, login, flashes):
    login(OPERATOR)
    client.post('/subscribers/alice/policy', data={'csrf_token': CSRF, 'profile_id': '999'})
    assert 'alice' not in users.policies
    assert any('Invalid bandwidth profile' in m for m in flashes())


@pytest.mark.parametrize('down,up', [('abc', '5'), ('0', '5'), ('10', ''), ('10', '1e3')])
def test_create_profile_rejects_bad_numbers(client, users, login, down, up):
    login(ADMIN)
    resp = client.post('/admin/profiles', data={'csrf_token': CSRF, 'name': 'Bad',
                                                'download_mbps': down, 'upload_mbps': up})
    assert resp.status_code == 302
    assert users.profiles == {}


def test_create_profile_valid(client, users, login):
    login(ADMIN)
    client.post('/admin/profiles', data={'csrf_token': CSRF, 'name': 'Basic',
                                         'download_mbps': '10', 'upload_mbps': '5'})
    (profile,) = users.profiles.values()
    assert profile['name'] == 'Basic'
    assert profile['download_kbps'] == 10 * app_module.KBPS_PER_MBPS
    assert profile['upload_kbps'] == 5 * app_module.KBPS_PER_MBPS


# --------------------------------------------------------------------------- S1 open redirect
@pytest.fixture
def real_admin(db):
    db.add_user(ADMIN, 'admin', generate_password_hash('correct-horse-battery'), role='admin')
    return db


def _post_login(client, password, next_url=None, real_ip=None):
    client.get('/login')
    token = csrf_from_session(client)
    url = '/login' + (f'?next={next_url}' if next_url else '')
    headers = {'X-Real-IP': real_ip} if real_ip else {}
    return client.post(url, data={'csrf_token': token, 'username': 'admin', 'password': password},
                       headers=headers)


@pytest.mark.parametrize('target', ['https://evil.example/', '//evil.example/', '/\\evil.example', 'javascript:alert(1)'])
def test_login_ignores_external_next(client, real_admin, target):
    resp = _post_login(client, 'correct-horse-battery', target)
    assert resp.status_code == 302
    assert resp.headers['Location'] == '/dashboard'


def test_login_follows_local_next(client, real_admin):
    resp = _post_login(client, 'correct-horse-battery', '/subscribers')
    assert resp.headers['Location'] == '/subscribers'


def test_login_bad_password(client, real_admin):
    resp = _post_login(client, 'wrong-password')
    assert resp.status_code == 200
    assert b'Invalid username or password' in resp.data


# --------------------------------------------------------------------------- S2 CSRF
def test_login_form_has_csrf_field(client, db):
    assert b'name="csrf_token"' in client.get('/login').data


def test_dashboard_forms_have_csrf_field(client, users, login):
    login(ADMIN)
    assert b'name="csrf_token"' in client.get('/dashboard').data
    assert b'name="csrf_token"' in client.get('/admin/users').data


def test_post_without_csrf_is_rejected(client, users, login):
    login(ADMIN)
    resp = client.post(f'/admin/users/{VIEWER}/role', data={'role': 'operator'})
    assert resp.status_code == 400
    assert users.users[VIEWER]['role'] == 'viewer'


def test_post_with_wrong_csrf_is_rejected(client, users, login):
    login(ADMIN)
    resp = client.post(f'/admin/users/{VIEWER}/role', data={'role': 'operator', 'csrf_token': 'nope'})
    assert resp.status_code == 400


def test_post_with_csrf_is_accepted(client, users, login):
    login(ADMIN)
    resp = client.post(f'/admin/users/{VIEWER}/role', data={'role': 'operator', 'csrf_token': CSRF})
    assert resp.status_code == 302
    assert users.users[VIEWER]['role'] == 'operator'


# --------------------------------------------------------------------------- S3 session re-validation
def test_disabled_user_is_logged_out(client, users, login):
    login(VIEWER)
    users.users[VIEWER]['enabled'] = 0
    resp = client.get('/dashboard')
    assert resp.status_code == 302
    assert resp.headers['Location'].startswith('/login')
    assert client.get('/api/dashboard').status_code == 401


def test_demoted_admin_loses_access_immediately(client, users, login):
    login(ADMIN)
    with client.session_transaction() as sess:
        sess['role'] = 'admin'
    users.users[ADMIN]['role'] = 'viewer'
    assert client.get('/admin/users').status_code == 403


def test_deleted_user_is_logged_out(client, users, login):
    login(VIEWER)
    del users.users[VIEWER]
    assert client.get('/api/dashboard').status_code == 401


# --------------------------------------------------------------------------- role checks
def test_viewer_cannot_open_subscribers(client, users, login):
    login(VIEWER)
    assert client.get('/subscribers').status_code == 403


def test_operator_cannot_create_profile(client, users, login):
    login(OPERATOR)
    resp = client.post('/admin/profiles', data={'csrf_token': CSRF, 'name': 'X',
                                                'download_mbps': '1', 'upload_mbps': '1'})
    assert resp.status_code == 403
    assert users.profiles == {}


def test_dashboard_api_requires_login(client, db):
    assert client.get('/api/dashboard').status_code == 401


def test_dashboard_api_works(client, users, login):
    login(VIEWER)
    resp = client.get('/api/dashboard')
    assert resp.status_code == 200
    assert resp.get_json()['role'] == 'viewer'


# --------------------------------------------------------------------------- S4 admin lockout
def test_admin_cannot_demote_self(client, users, login, flashes):
    login(ADMIN)
    client.post(f'/admin/users/{ADMIN}/role', data={'role': 'viewer', 'csrf_token': CSRF})
    assert users.users[ADMIN]['role'] == 'admin'
    assert any('own admin role' in m for m in flashes())


def test_admin_cannot_disable_self(client, users, login):
    login(ADMIN)
    client.post(f'/admin/users/{ADMIN}/toggle', data={'csrf_token': CSRF})
    assert users.users[ADMIN]['enabled'] == 1


def test_admin_can_demote_other_admin(client, users, login):
    users.add_user(4, 'admin2', role='admin')
    login(ADMIN)
    client.post('/admin/users/4/role', data={'role': 'viewer', 'csrf_token': CSRF})
    assert users.users[4]['role'] == 'viewer'


def test_toggle_unknown_user_is_404(client, users, login):
    login(ADMIN)
    assert client.post('/admin/users/999/toggle', data={'csrf_token': CSRF}).status_code == 404


# --------------------------------------------------------------------------- S5 SECRET_KEY
@pytest.mark.parametrize('value', [None, '', 'replace-with-a-long-random-secret'])
def test_app_refuses_to_start_without_secret_key(monkeypatch, value):
    monkeypatch.setattr(dotenv, 'load_dotenv', lambda *a, **k: False)
    if value is None:
        monkeypatch.delenv('SECRET_KEY', raising=False)
    else:
        monkeypatch.setenv('SECRET_KEY', value)
    with pytest.raises(RuntimeError, match='SECRET_KEY'):
        runpy.run_path(os.path.join(ROOT, 'app.py'))


# --------------------------------------------------------------------------- S6 deploy bind
def test_gunicorn_binds_localhost_only():
    unit = open(os.path.join(ROOT, 'deploy', 'pppoe-dashboard.service'), encoding='utf-8').read()
    assert '--bind 127.0.0.1:8080' in unit
    assert '0.0.0.0' not in unit


# --------------------------------------------------------------------------- S7 healthz
def test_healthz_ok(client, db):
    resp = client.get('/healthz')
    assert resp.status_code == 200
    assert resp.get_json() == {'status': 'ok', 'database': True}


def test_healthz_hides_db_error(client, db):
    db.fail_on = 'SELECT 1 AS ok'
    resp = client.get('/healthz')
    assert resp.status_code == 503
    assert resp.get_json() == {'status': 'error'}


# --------------------------------------------------------------------------- S8 login throttling
def test_login_is_throttled_after_repeated_failures(client, real_admin):
    for _ in range(app_module.LOGIN_MAX_ATTEMPTS):
        assert _post_login(client, 'wrong-password').status_code == 200
    resp = _post_login(client, 'correct-horse-battery')
    assert resp.status_code == 429
    with client.session_transaction() as sess:
        assert 'user_id' not in sess


def test_successful_login_clears_failures(client, real_admin):
    for _ in range(app_module.LOGIN_MAX_ATTEMPTS - 1):
        _post_login(client, 'wrong-password')
    assert _post_login(client, 'correct-horse-battery').status_code == 302
    assert app_module._failed_logins == {}


# --------------------------------------------------------------------------- data integrity
def test_policy_update_writes_filter_id(client, users, login):
    users.add_radcheck('alice')
    users.add_profile(1, 'Starter-10M', 10240, 5120)
    login(OPERATOR)
    client.post('/subscribers/alice/policy', data={'csrf_token': CSRF, 'profile_id': '1',
                                                   'quota_gb': '5', 'quota_enabled': 'on'})
    policy = users.policies['alice']
    assert policy['profile_id'] == 1
    assert policy['monthly_quota_bytes'] == 5 * GIB
    assert policy['quota_enabled'] == 1
    assert users.filter_ids('alice') == ['10240/5120']


def test_policy_update_is_atomic(client, users, login):
    users.add_radcheck('erin')
    users.add_profile(1, 'Starter-10M', 10240, 5120)
    users.policy('erin')
    users.radreply.append({'id': 1, 'username': 'erin', 'attribute': 'Filter-Id', 'op': ':=', 'value': '1/1'})
    users.fail_on = 'INSERT INTO radreply'
    login(OPERATOR)
    resp = client.post('/subscribers/erin/policy', data={'csrf_token': CSRF, 'profile_id': '1'})
    assert resp.status_code == 500
    assert users.policies['erin']['profile_id'] is None   # policy change rolled back
    assert users.filter_ids('erin') == ['1/1']             # old Filter-Id restored
    assert users.rollbacks >= 1


def test_suspend_toggle_preserves_manual_reject(client, users, login):
    users.add_radcheck('dave', 'Auth-Type', 'Reject')       # added by hand, not by the dashboard
    manual_id = users.rejects('dave')[0]['id']
    login(OPERATOR)

    client.post('/subscribers/dave/suspend', data={'csrf_token': CSRF})
    assert users.policies['dave']['suspended'] == 1
    assert users.policies['dave']['reject_managed'] == 1
    assert len(users.rejects('dave')) == 2

    client.post('/subscribers/dave/suspend', data={'csrf_token': CSRF})
    assert users.policies['dave']['suspended'] == 0
    assert users.policies['dave']['reject_managed'] == 0
    assert [r['id'] for r in users.rejects('dave')] == [manual_id]


def test_policy_save_keeps_manual_reject(client, users, login):
    users.add_radcheck('dave', 'Auth-Type', 'Reject')
    login(OPERATOR)
    client.post('/subscribers/dave/policy', data={'csrf_token': CSRF})
    assert len(users.rejects('dave')) == 1


def test_enforce_quotas_only_suspends_new_offenders(client, users, login, flashes):
    users.policy('alice').update(quota_enabled=1, monthly_quota_bytes=GIB)
    users.policy('bob').update(quota_enabled=1, monthly_quota_bytes=GIB, suspended=1, reject_managed=1)
    users.add_radcheck('bob', 'Auth-Type', 'Reject')
    users.policy('carol').update(quota_enabled=1, monthly_quota_bytes=10 * GIB)
    users.policy('dan').update(quota_enabled=0, monthly_quota_bytes=GIB)
    users.usage.update(alice=2 * GIB, bob=2 * GIB, carol=GIB, dan=5 * GIB)
    login(ADMIN)

    resp = client.post('/admin/quotas/enforce', data={'csrf_token': CSRF})
    assert resp.status_code == 302
    assert users.policies['alice']['suspended'] == 1
    assert len(users.rejects('alice')) == 1
    assert len(users.rejects('bob')) == 1
    assert users.policies['carol']['suspended'] == 0
    assert users.policies['dan']['suspended'] == 0
    assert not any(params == ('bob',) and sql.startswith('UPDATE subscriber_policies SET suspended=1')
                   for sql, params in users.statements)
    assert any('1 subscriber(s)' in m for m in flashes())


# --------------------------------------------------------------------------- URL building
def test_special_character_usernames_round_trip(client, users, login):
    users.add_radcheck('a/b#c')
    login(OPERATOR)
    page = client.get('/subscribers').get_data(as_text=True)
    assert 'action="/subscribers/a/b%23c/policy"' in page
    assert 'action="/subscribers/a/b%23c/suspend"' in page

    client.post('/subscribers/a/b%23c/policy', data={'csrf_token': CSRF})
    assert 'a/b#c' in users.policies


# --------------------------------------------------------------------------- unknown subscribers
def test_policy_for_unknown_subscriber_is_rejected(client, users, login, flashes):
    users.add_profile(1, 'Starter-10M', 10240, 5120)
    login(OPERATOR)
    resp = client.post('/subscribers/ghost/policy', data={'csrf_token': CSRF, 'profile_id': '1',
                                                          'quota_gb': '5', 'quota_enabled': 'on'})
    assert resp.status_code == 302
    assert 'ghost' not in users.policies
    assert any('Unknown subscriber' in m for m in flashes())


def test_suspend_for_unknown_subscriber_is_rejected(client, users, login, flashes):
    login(OPERATOR)
    resp = client.post('/subscribers/ghost/suspend', data={'csrf_token': CSRF})
    assert resp.status_code == 302
    assert 'ghost' not in users.policies
    assert not users.rejects('ghost')
    assert any('Unknown subscriber' in m for m in flashes())


# --------------------------------------------------------------------------- login throttle fixes
def test_throttle_separates_clients_behind_proxy(client, real_admin):
    """Two clients behind the Nginx proxy are throttled independently via X-Real-IP."""
    for _ in range(app_module.LOGIN_MAX_ATTEMPTS):
        resp = _post_login(client, 'wrong-password')
        assert resp.status_code == 200
    # Same worker, different client IP: must not inherit the other client's failures.
    resp = _post_login(client, 'correct-horse-battery', real_ip='192.168.99.50')
    assert resp.status_code == 302
    # And the blocked IP is still throttled.
    assert _post_login(client, 'correct-horse-battery').status_code == 429


def test_failed_login_entries_expire(client, real_admin, monkeypatch):
    clock = {'now': 1000.0}
    monkeypatch.setattr(app_module.time, 'time', lambda: clock['now'])
    app_module._failed_logins.clear()
    for _ in range(app_module.LOGIN_MAX_ATTEMPTS):
        assert _post_login(client, 'wrong-password').status_code == 200
    assert _post_login(client, 'correct-horse-battery').status_code == 429
    clock['now'] += app_module.LOGIN_WINDOW + 1
    app_module._prune_failed_logins(clock['now'])
    assert app_module._failed_logins == {}
    assert _post_login(client, 'correct-horse-battery').status_code == 302


def test_unknown_user_login_verifies_dummy_hash(client, real_admin, monkeypatch):
    """Unknown usernames run the same expensive hash check (no timing enumeration)."""
    calls = []

    def spy(hash_value, password):
        calls.append(hash_value)
        return False

    monkeypatch.setattr(app_module, 'check_password_hash', spy)
    client.get('/login')
    resp = client.post('/login', data={'csrf_token': csrf_from_session(client),
                                       'username': 'no-such-user', 'password': 'whatever-password'})
    assert resp.status_code == 200
    assert b'Invalid username or password' in resp.data
    assert calls == [app_module._DUMMY_HASH]


# --------------------------------------------------------------------------- quota of zero
def test_zero_quota_with_enforce_is_rejected(client, users, login, flashes):
    users.add_radcheck('alice')
    login(OPERATOR)
    client.post('/subscribers/alice/policy', data={'csrf_token': CSRF, 'quota_gb': '0',
                                                   'quota_enabled': 'on'})
    assert 'alice' not in users.policies
    assert any('positive number' in m for m in flashes())


# --------------------------------------------------------------------------- public homepage
def test_homepage_is_public(client, db):
    resp = client.get('/')
    assert resp.status_code == 200
    assert b'AZ Network Services' in resp.data
    assert b'/login' in resp.data


def test_homepage_offers_dashboard_link_when_logged_in(client, users, login):
    login(OPERATOR)
    body = client.get('/').get_data(as_text=True)
    assert '/dashboard' in body
    assert 'Open dashboard' in body


def test_homepage_shows_sign_in_when_anonymous(client, db):
    body = client.get('/').get_data(as_text=True)
    assert 'Sign in' in body
    assert '/dashboard' not in body


def test_dashboard_requires_login(client, db):
    resp = client.get('/dashboard')
    assert resp.status_code == 302
    assert resp.headers['Location'].startswith('/login')


def test_dashboard_renders_for_users(client, users, login):
    login(VIEWER)
    resp = client.get('/dashboard')
    assert resp.status_code == 200
    assert b'PPPoE Subscriber Dashboard' in resp.data
