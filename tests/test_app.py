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

    client.post('/subscribers/dave/suspend', data={'csrf_token': CSRF, 'suspended': '1'})
    assert users.policies['dave']['suspended'] == 1
    assert users.policies['dave']['reject_managed'] == 1
    assert len(users.rejects('dave')) == 2

    client.post('/subscribers/dave/suspend', data={'csrf_token': CSRF, 'suspended': '0'})
    assert users.policies['dave']['suspended'] == 0
    assert users.policies['dave']['reject_managed'] == 0
    assert users.policies['dave']['reject_radcheck_id'] is None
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
    resp = client.post('/subscribers/ghost/suspend', data={'csrf_token': CSRF, 'suspended': '1'})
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


# --------------------------------------------------------------------------- R1 Reject row ownership
def test_unsuspend_keeps_manual_reject_added_after_suspension(client, users, login):
    """A manual Reject added *after* the dashboard's own row must survive unsuspend."""
    users.add_radcheck('frank')
    login(OPERATOR)
    client.post('/subscribers/frank/suspend', data={'csrf_token': CSRF, 'suspended': '1'})
    dashboard_id = users.policies['frank']['reject_radcheck_id']
    assert [r['id'] for r in users.rejects('frank')] == [dashboard_id]

    manual_id = users.add_radcheck('frank', 'Auth-Type', 'Reject')['id']   # newer than the dashboard row
    assert manual_id > dashboard_id

    client.post('/subscribers/frank/suspend', data={'csrf_token': CSRF, 'suspended': '0'})
    assert [r['id'] for r in users.rejects('frank')] == [manual_id]
    assert users.policies['frank']['reject_managed'] == 0


def test_unsuspend_legacy_suspension_without_recorded_id(client, users, login):
    """Suspensions made before reject_radcheck_id existed still unsuspend (newest-row fallback)."""
    users.add_radcheck('gina')
    users.add_radcheck('gina', 'Auth-Type', 'Reject')
    users.policy('gina').update(suspended=1, reject_managed=1)   # reject_radcheck_id is None
    login(OPERATOR)
    client.post('/subscribers/gina/suspend', data={'csrf_token': CSRF, 'suspended': '0'})
    assert users.rejects('gina') == []
    assert users.policies['gina']['suspended'] == 0


# --------------------------------------------------------------------------- R2 Filter-Id ownership
def test_policy_save_keeps_manual_filter_id(client, users, login):
    users.add_radcheck('hank')
    users.add_profile(1, 'Starter-10M', 10240, 5120)
    users.add_profile(2, 'Standard-50M', 51200, 10240)
    users.radreply.append({'id': 1, 'username': 'hank', 'attribute': 'Filter-Id', 'op': ':=', 'value': 'manual'})
    login(OPERATOR)

    client.post('/subscribers/hank/policy', data={'csrf_token': CSRF, 'profile_id': '1'})
    assert sorted(users.filter_ids('hank')) == ['10240/5120', 'manual']
    first_id = users.policies['hank']['filter_radreply_id']

    # Changing the profile replaces only the dashboard's row.
    client.post('/subscribers/hank/policy', data={'csrf_token': CSRF, 'profile_id': '2'})
    assert sorted(users.filter_ids('hank')) == ['51200/10240', 'manual']
    assert users.policies['hank']['filter_radreply_id'] != first_id

    # Going back to "Unshaped" removes the dashboard's row and clears the stored id.
    client.post('/subscribers/hank/policy', data={'csrf_token': CSRF, 'profile_id': ''})
    assert users.filter_ids('hank') == ['manual']
    assert users.policies['hank']['filter_radreply_id'] is None


def test_policy_save_never_deletes_filter_id_by_username():
    """Regression guard: the blanket 'delete every Filter-Id for this user' query is gone."""
    source = inspect.getsource(app_module.sync_radius_policy)
    assert "DELETE FROM radreply WHERE username=%s AND attribute='Filter-Id'" not in source


# --------------------------------------------------------------------------- R3 explicit suspend state
def test_double_suspend_does_not_unsuspend(client, users, login):
    """Double-click / resubmit / second tab: sending 'suspend' twice keeps the user suspended."""
    users.add_radcheck('ivan')
    login(OPERATOR)
    for _ in range(2):
        client.post('/subscribers/ivan/suspend', data={'csrf_token': CSRF, 'suspended': '1'})
    assert users.policies['ivan']['suspended'] == 1
    assert len(users.rejects('ivan')) == 1


def test_double_unsuspend_is_harmless(client, users, login):
    users.add_radcheck('ivan')
    users.add_radcheck('ivan', 'Auth-Type', 'Reject')   # manual
    login(OPERATOR)
    for _ in range(2):
        client.post('/subscribers/ivan/suspend', data={'csrf_token': CSRF, 'suspended': '0'})
    assert users.policies['ivan']['suspended'] == 0
    assert len(users.rejects('ivan')) == 1


@pytest.mark.parametrize('value', [None, '', '2', 'yes', '-1'])
def test_suspend_requires_explicit_state(client, users, login, flashes, value):
    users.add_radcheck('ivan')
    login(OPERATOR)
    data = {'csrf_token': CSRF}
    if value is not None:
        data['suspended'] = value
    resp = client.post('/subscribers/ivan/suspend', data=data)
    assert resp.status_code == 302
    assert 'ivan' not in users.policies
    assert any('Invalid suspension state' in m for m in flashes())


def test_suspend_form_sends_desired_state(client, users, login):
    users.add_radcheck('active1')
    users.add_radcheck('held1')
    users.policy('held1').update(suspended=1)
    login(OPERATOR)
    page = client.get('/subscribers').get_data(as_text=True)
    active_form = page.split('action="/subscribers/active1/suspend"')[1].split('</form>')[0]
    held_form = page.split('action="/subscribers/held1/suspend"')[1].split('</form>')[0]
    assert 'name="suspended" value="1"' in active_form and 'Suspend' in active_form
    assert 'name="suspended" value="0"' in held_form and 'Unsuspend' in held_form


# --------------------------------------------------------------------------- quick wins: templates
@pytest.mark.parametrize('path,role', [('/subscribers', OPERATOR), ('/admin/users', ADMIN)])
def test_dashboard_button_points_to_dashboard(client, users, login, path, role):
    login(role)
    page = client.get(path).get_data(as_text=True)
    assert '<a class="button-link" href="/dashboard">Dashboard</a>' in page
    assert '<a class="button-link" href="/">Dashboard</a>' not in page


def test_quota_input_has_single_min(client, users, login):
    users.add_radcheck('alice')
    login(OPERATOR)
    page = client.get('/subscribers').get_data(as_text=True)
    quota_input = re.search(r'<input name="quota_gb"[^>]*>', page).group(0)
    assert quota_input.count('min=') == 1
    assert 'min="0.1"' in quota_input


# --------------------------------------------------------------------------- quick wins: app
def test_change_role_unknown_user_is_404(client, users, login):
    login(ADMIN)
    resp = client.post('/admin/users/999/role', data={'role': 'viewer', 'csrf_token': CSRF})
    assert resp.status_code == 404


def test_login_redirect_keeps_query_string(client, db):
    from urllib.parse import parse_qs, urlsplit
    resp = client.get('/admin/users?sort=name')
    assert resp.status_code == 302
    location = urlsplit(resp.headers['Location'])
    assert location.path == '/login'
    assert parse_qs(location.query)['next'] == ['/admin/users?sort=name']


def test_login_redirect_without_query_has_no_trailing_question_mark(client, db):
    from urllib.parse import parse_qs, urlsplit
    resp = client.get('/dashboard')
    assert parse_qs(urlsplit(resp.headers['Location']).query)['next'] == ['/dashboard']


def test_page_500_is_html(client, users, login):
    users.add_radcheck('erin')
    users.add_profile(1, 'Starter-10M', 10240, 5120)
    users.fail_on = 'INSERT INTO radreply'
    login(OPERATOR)
    resp = client.post('/subscribers/erin/policy', data={'csrf_token': CSRF, 'profile_id': '1'})
    assert resp.status_code == 500
    assert resp.mimetype == 'text/html'
    assert b'Something went wrong' in resp.data


def test_api_500_is_json(client, users, login):
    users.fail_on = 'FROM radpostauth'
    login(VIEWER)
    resp = client.get('/api/dashboard')
    assert resp.status_code == 500
    assert resp.get_json() == {'error': 'Internal server error'}


# --------------------------------------------------------------------------- quick wins: schema
def _sql(name):
    return open(os.path.join(ROOT, name), encoding='utf-8').read()


def test_fresh_schema_has_ownership_columns():
    schema = _sql('schema_quota.sql')
    for column in ('reject_managed', 'reject_radcheck_id', 'filter_radreply_id'):
        assert column in schema


@pytest.mark.parametrize('name', ['schema_upgrade_v2.sql', 'schema_upgrade_v3.sql', 'schema_upgrade_v4.sql'])
def test_upgrade_scripts_are_idempotent(name):
    """Every ALTER / CREATE INDEX must be guarded by an information_schema check."""
    for line in _sql(name).splitlines():
        stripped = line.strip().upper()
        assert not stripped.startswith('ALTER TABLE'), f'unguarded statement in {name}: {line}'
        assert not stripped.startswith('CREATE INDEX'), f'unguarded statement in {name}: {line}'
    assert 'information_schema' in _sql(name)


def test_upgrade_v3_adds_ownership_columns():
    script = _sql('schema_upgrade_v3.sql')
    assert 'ADD COLUMN reject_radcheck_id' in script
    assert 'ADD COLUMN filter_radreply_id' in script


# --------------------------------------------------------------------------- R4 usage rollup / quotas
def test_rollup_counts_only_growth_of_long_running_session(db):
    """A session online since last month counts only this month's traffic, not its lifetime total."""
    db.add_session(1, 'alice', 40 * GIB, 60 * GIB)       # lifetime counters at last rollup
    db.progress[1] = (40 * GIB, 60 * GIB)
    db.add_session(1, 'alice', 41 * GIB, 63 * GIB)       # NAS interim update today
    result = app_module.rollup_usage()
    assert db.daily('alice') == [1 * GIB, 3 * GIB]
    assert result == {'sessions': 1, 'bytes': 4 * GIB}
    assert db.progress[1] == (41 * GIB, 63 * GIB)


def test_rollup_new_session_counted_in_full(db):
    db.add_session(2, 'bob', 100, 900)
    app_module.rollup_usage()
    assert db.daily('bob') == [100, 900]


def test_rollup_is_idempotent(db):
    db.add_session(2, 'bob', 100, 900)
    app_module.rollup_usage()
    result = app_module.rollup_usage()
    assert db.daily('bob') == [100, 900]
    assert result == {'sessions': 0, 'bytes': 0}


def test_rollup_attributes_bytes_to_report_day(db):
    """Traffic reported on different days lands in different daily buckets."""
    db.add_session(3, 'carol', 10, 10, usage_date='2026-11-30')
    app_module.rollup_usage()
    db.add_session(3, 'carol', 15, 30, usage_date='2026-12-01')
    app_module.rollup_usage()
    assert db.daily('carol', '2026-11-30') == [10, 10]
    assert db.daily('carol', '2026-12-01') == [5, 20]


def test_rollup_never_subtracts_when_counters_drop(db):
    db.add_session(4, 'dan', 500, 500)
    db.progress[4] = (500, 500)
    db.add_session(4, 'dan', 400, 600)
    app_module.rollup_usage()
    assert db.daily('dan') == [0, 100]
    assert db.progress[4] == (400, 600)      # new baseline


def test_rollup_counts_final_bytes_of_closed_session(db):
    db.add_session(5, 'erin', 10, 10)
    db.progress[5] = (10, 10)
    db.add_session(5, 'erin', 12, 20, stopped_days_ago=0)  # Stop record with final counters
    app_module.rollup_usage()
    assert db.daily('erin') == [2, 10]


def test_rollup_prunes_old_and_purged_sessions(db):
    db.add_session(6, 'old', 1, 1, stopped_days_ago=30)
    db.progress[6] = (1, 1)
    db.progress[7] = (5, 5)                  # radacct row purged by FreeRADIUS
    db.add_session(8, 'live', 1, 1)
    app_module.rollup_usage()
    assert set(db.progress) == {8}
    assert db.daily('old') == [0, 0]


def test_rollup_skips_when_lock_is_held(db):
    db.lock_free = False
    db.add_session(9, 'fay', 1, 1)
    assert app_module.rollup_usage() is None
    assert db.usage_daily == {} and db.progress == {}


def test_rollup_failure_changes_nothing_and_next_run_counts_once(db):
    db.add_session(10, 'gus', 100, 200)
    db.fail_on = 'INSERT INTO usage_progress'
    with pytest.raises(RuntimeError):
        app_module.rollup_usage()
    assert db.usage_daily == {} and db.progress == {}
    assert db.lock_releases == 1             # lock released even on failure
    db.fail_on = None
    app_module.rollup_usage()
    assert db.daily('gus') == [100, 200]


def test_rollup_cli_command(db):
    db.add_session(11, 'hal', 1, 2)
    result = app_module.app.test_cli_runner().invoke(args=['rollup-usage'])
    assert result.exit_code == 0, result.output
    assert '1 session(s) updated, 3 byte(s) added' in result.output
    db.lock_free = False
    result = app_module.app.test_cli_runner().invoke(args=['rollup-usage'])
    assert 'skipped' in result.output


def test_dashboard_today_uses_rollup(client, users, login):
    users.usage_daily[('alice', users.today)] = [3, 7]
    users.usage_daily[('alice', '2000-01-01')] = [100, 100]   # not today
    login(VIEWER)
    today = client.get('/api/dashboard').get_json()['today']
    assert today == {'upload_bytes': 3, 'download_bytes': 7, 'total_bytes': 10}


def test_user_usage_daily_uses_rollup(client, users, login):
    users.usage_daily[('alice', '2026-12-01')] = [1, 2]
    users.usage_daily[('bob', '2026-12-01')] = [9, 9]
    login(VIEWER)
    daily = client.get('/api/users/alice/usage?days=30').get_json()['daily']
    assert daily == [{'usage_date': '2026-12-01', 'upload_bytes': 1, 'download_bytes': 2, 'total_bytes': 3}]


def test_month_usage_no_longer_reads_session_start_time():
    assert 'acctstarttime' not in app_module.MONTH_USAGE_SQL
    assert 'FROM usage_daily' in app_module.MONTH_USAGE_SQL


def test_usage_schema_is_rerunnable_and_seeds_once():
    schema = _sql('schema_usage.sql')
    assert 'CREATE TABLE IF NOT EXISTS usage_daily' in schema
    assert 'CREATE TABLE IF NOT EXISTS usage_progress' in schema
    assert 'SET @seed = (SELECT COUNT(*) = 0 FROM usage_progress)' in schema
    assert schema.count('WHERE @seed') == 2


def test_rollup_timer_runs_cli_command():
    unit = open(os.path.join(ROOT, 'deploy', 'pppoe-usage-rollup.service'), encoding='utf-8').read()
    timer = open(os.path.join(ROOT, 'deploy', 'pppoe-usage-rollup.timer'), encoding='utf-8').read()
    assert 'Type=oneshot' in unit             # a run never overlaps the next one
    assert 'flask --app app rollup-usage' in unit
    assert 'OnUnitActiveSec=1min' in timer


# --------------------------------------------------------------------------- R7 automatic quota enforcement
class FakeRadclient:
    """Stands in for subprocess.run(radclient ...); records every Disconnect-Request."""

    def __init__(self, reply='Received Disconnect-ACK Id 1', returncode=0, error=None):
        self.calls, self.reply, self.returncode, self.error = [], reply, returncode, error

    def __call__(self, args, input=None, **kwargs):
        self.calls.append({'args': args, 'input': input, 'kwargs': kwargs})
        if self.error:
            raise self.error
        return app_module.subprocess.CompletedProcess(args, self.returncode, stdout=self.reply, stderr='')


@pytest.fixture
def radclient(monkeypatch):
    fake = FakeRadclient()
    monkeypatch.setattr(app_module, 'COA_SECRET_FILE', '/opt/pppoe-dashboard/coa_secret')
    monkeypatch.setattr(app_module.subprocess, 'run', fake)
    return fake


def _over_quota(db, name, used=2 * GIB, quota=GIB, **policy):
    db.policy(name).update(quota_enabled=1, monthly_quota_bytes=quota, **policy)
    db.usage[name] = used


def test_enforcement_suspends_with_quota_reason(db):
    _over_quota(db, 'alice')
    suspended, restored = app_module.enforce_quotas_now()
    assert (suspended, restored) == (['alice'], [])
    assert db.policies['alice']['suspended'] == 1
    assert db.policies['alice']['suspend_reason'] == 'quota'
    assert len(db.rejects('alice')) == 1


def test_enforcement_is_idempotent(db):
    _over_quota(db, 'alice')
    app_module.enforce_quotas_now()
    assert app_module.enforce_quotas_now() == ([], [])
    assert len(db.rejects('alice')) == 1


def test_new_month_lifts_quota_suspension(db):
    _over_quota(db, 'alice')
    app_module.enforce_quotas_now()
    db.usage['alice'] = 0                    # 1st of the month: usage_daily has nothing for this month yet
    assert app_module.enforce_quotas_now() == ([], ['alice'])
    assert db.policies['alice']['suspended'] == 0
    assert db.policies['alice']['suspend_reason'] is None
    assert db.rejects('alice') == []


def test_raising_quota_or_disabling_enforce_lifts_quota_suspension(db):
    _over_quota(db, 'alice')
    _over_quota(db, 'bob')
    app_module.enforce_quotas_now()
    db.policies['alice']['monthly_quota_bytes'] = 10 * GIB
    db.policies['bob']['quota_enabled'] = 0
    assert sorted(app_module.enforce_quotas_now()[1]) == ['alice', 'bob']


def test_manual_suspension_is_never_lifted(db):
    db.add_radcheck('carol')
    db.add_radcheck('carol', 'Auth-Type', 'Reject')
    db.policy('carol').update(quota_enabled=1, monthly_quota_bytes=10 * GIB, suspended=1,
                              suspend_reason='manual', reject_managed=1)
    db.usage['carol'] = 0
    assert app_module.enforce_quotas_now() == ([], [])
    assert db.policies['carol']['suspended'] == 1
    assert len(db.rejects('carol')) == 1


def test_manual_suspension_over_quota_is_not_relabelled(db):
    _over_quota(db, 'dan', suspended=1, suspend_reason='manual')
    assert app_module.enforce_quotas_now() == ([], [])
    assert db.policies['dan']['suspend_reason'] == 'manual'


def test_enforcement_rechecks_under_row_lock(db):
    """A subscriber suspended by someone else after the candidate query is skipped, not re-suspended."""
    _over_quota(db, 'erin')
    real_dispatch = db.dispatch

    def dispatch(s, p, cur):
        if s.startswith('SELECT suspended, suspend_reason FROM subscriber_policies'):
            db.policies['erin'].update(suspended=1, suspend_reason='manual')   # concurrent operator action
        return real_dispatch(s, p, cur)

    db.dispatch = dispatch
    assert app_module.enforce_quotas_now() == ([], [])
    assert db.policies['erin']['suspend_reason'] == 'manual'
    assert not any(sql.startswith("UPDATE subscriber_policies SET suspended=1") for sql, _ in db.statements)


def test_enforcement_failure_rolls_back_everything(db):
    _over_quota(db, 'alice')
    _over_quota(db, 'bob')
    db.fail_on = 'INSERT INTO radcheck'
    with pytest.raises(RuntimeError):
        app_module.enforce_quotas_now()
    assert db.policies['alice']['suspended'] == 0 and db.policies['bob']['suspended'] == 0


def test_enforcement_disconnects_active_sessions(db, radclient):
    _over_quota(db, 'alice')
    db.add_session(1, 'alice', 0, 0, nas='192.168.99.1', framed='100.64.0.7', session_id='abc123')
    db.add_session(2, 'alice', 0, 0, stopped_days_ago=0)       # closed: not disconnected
    result = app_module.run_quota_enforcement()
    assert result == {'suspended': ['alice'], 'restored': [], 'acked': 1, 'attempted': 1}
    (call,) = radclient.calls
    assert call['args'] == ['/usr/bin/radclient', '-x', '-r', '2', '-t', '3', '-S',
                            '/opt/pppoe-dashboard/coa_secret', '192.168.99.1:3799', 'disconnect']
    assert 'User-Name = "alice"' in call['input']
    assert 'Acct-Session-Id = "abc123"' in call['input']
    assert 'Framed-IP-Address = 100.64.0.7' in call['input']
    assert 'timeout' in call['kwargs']


def test_disconnect_is_skipped_when_not_configured(db, monkeypatch):
    monkeypatch.setattr(app_module, 'COA_SECRET_FILE', '')
    monkeypatch.setattr(app_module.subprocess, 'run', lambda *a, **k: pytest.fail('radclient must not run'))
    _over_quota(db, 'alice')
    db.add_session(1, 'alice', 0, 0)
    assert app_module.run_quota_enforcement()['attempted'] == 0
    assert db.policies['alice']['suspended'] == 1


def test_unacknowledged_or_failed_disconnect_does_not_undo_suspension(db, radclient):
    radclient.reply, radclient.returncode = 'No reply from server', 1
    _over_quota(db, 'alice')
    db.add_session(1, 'alice', 0, 0)
    assert app_module.run_quota_enforcement()['acked'] == 0
    assert db.policies['alice']['suspended'] == 1
    radclient.error = OSError('radclient not installed')
    assert app_module.disconnect_sessions('alice') == (0, 1)


def test_disconnect_escapes_and_validates_values(db, radclient):
    db.add_session(1, 'we"ird\\user', 0, 0, session_id='s"1')
    db.add_session(2, 'we"ird\\user', 0, 0, nas='not-an-ip')         # skipped, logged
    db.add_session(3, 'we"ird\\user', 0, 0, session_id='x\nSecret = 1')  # injection attempt: skipped
    assert app_module.disconnect_sessions('we"ird\\user') == (1, 3)
    (call,) = radclient.calls
    assert 'User-Name = "we\\"ird\\\\user"' in call['input']
    assert 'Acct-Session-Id = "s\\"1"' in call['input']


def test_disconnect_ipv6_nas(db, radclient):
    db.add_session(1, 'v6', 0, 0, nas='2001:db8::1', framed='')
    app_module.disconnect_sessions('v6')
    assert radclient.calls[0]['args'][-2] == '[2001:db8::1]:3799'
    assert 'Framed-IP-Address' not in radclient.calls[0]['input']


def test_enforce_button_reports_suspended_and_restored(client, users, login, flashes):
    _over_quota(users, 'alice')
    _over_quota(users, 'bob', used=0, suspended=1, suspend_reason='quota')
    login(ADMIN)
    client.post('/admin/quotas/enforce', data={'csrf_token': CSRF})
    assert any('1 subscriber(s) newly suspended, 1 restored' in m for m in flashes())


def test_enforce_quotas_cli(db):
    _over_quota(db, 'alice')
    result = app_module.app.test_cli_runner().invoke(args=['enforce-quotas'])
    assert result.exit_code == 0, result.output
    assert 'Quota enforcement: 1 suspended, 0 restored' in result.output


def test_manual_suspend_records_reason_and_disconnects(client, users, login, radclient, flashes):
    users.add_radcheck('frank')
    users.add_session(1, 'frank', 0, 0)
    login(OPERATOR)
    client.post('/subscribers/frank/suspend', data={'csrf_token': CSRF, 'suspended': '1'})
    assert users.policies['frank']['suspend_reason'] == 'manual'
    assert len(radclient.calls) == 1
    assert any('1 active session(s) disconnected' in m for m in flashes())
    client.post('/subscribers/frank/suspend', data={'csrf_token': CSRF, 'suspended': '0'})
    assert users.policies['frank']['suspend_reason'] is None


def test_unsuspend_over_quota_warns(client, users, login, flashes):
    users.add_radcheck('gina')
    _over_quota(users, 'gina', suspended=1, suspend_reason='quota')
    login(OPERATOR)
    client.post('/subscribers/gina/suspend', data={'csrf_token': CSRF, 'suspended': '0'})
    assert any('still over this month' in m for m in flashes())


def test_subscribers_page_labels_quota_suspension(client, users, login):
    users.add_radcheck('hank')
    users.policy('hank').update(suspended=1, suspend_reason='quota')
    login(OPERATOR)
    assert 'Suspended (quota)' in client.get('/subscribers').get_data(as_text=True)


def test_timer_runs_enforcement_after_rollup():
    unit = open(os.path.join(ROOT, 'deploy', 'pppoe-usage-rollup.service'), encoding='utf-8').read()
    rollup = unit.index('flask --app app rollup-usage')
    enforce = unit.index('flask --app app enforce-quotas')
    assert rollup < enforce


def test_schema_has_suspend_reason():
    assert "suspend_reason ENUM('manual','quota')" in _sql('schema_quota.sql')
    assert "SET suspend_reason='manual' WHERE suspended=1" in _sql('schema_upgrade_v4.sql')
