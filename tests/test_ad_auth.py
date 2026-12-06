"""Active Directory integration tests (aznetlab.com).

The LDAP layer itself is mocked: these tests cover the login flow, role
mapping, auto-provisioning and the emergency local-admin fallback.
"""
import pytest

import app as app_module
from conftest import CSRF


@pytest.fixture
def ad_enabled(monkeypatch):
    monkeypatch.setattr(app_module, 'AD_ENABLED', True)
    monkeypatch.setattr(app_module, 'AD_ADMIN_GROUP', 'PPPoE-Dashboard-Admins')
    monkeypatch.setattr(app_module, 'AD_OPERATOR_GROUP', 'PPPoE-Dashboard-Operators')


GOOD_PASSWORD = 'DomainPass1!'


def _token_of(client):
    with client.session_transaction() as sess:
        return sess.get('_csrf')


def _ad_login(client, monkeypatch, role='operator', username='jdoe', password=GOOD_PASSWORD):
    monkeypatch.setattr(app_module, 'ad_authenticate',
                        lambda u, p: (role, f'CN={u},DC=aznetlab,DC=com') if p == GOOD_PASSWORD else None)
    client.get('/login')
    with client.session_transaction() as sess:
        token = sess.get('_csrf')
    return client.post('/login', data={'csrf_token': token, 'username': username, 'password': password})


# --------------------------------------------------------------------------- role mapping
def test_admin_group_wins_over_operator():
    assert app_module.role_from_groups([
        'CN=PPPoE-Dashboard-Operators,OU=Groups,DC=aznetlab,DC=com',
        'CN=PPPoE-Dashboard-Admins,OU=Groups,DC=aznetlab,DC=com',
    ]) == 'admin'


def test_operator_group_maps_to_operator():
    assert app_module.role_from_groups(
        ['CN=PPPoE-Dashboard-Operators,OU=Groups,DC=aznetlab,DC=com']) == 'operator'


def test_plain_group_names_accepted():
    assert app_module.role_from_groups(['pppoe-dashboard-admins']) == 'admin'


def test_unrelated_groups_get_viewer():
    assert app_module.role_from_groups(
        ['CN=Domain Users,DC=aznetlab,DC=com', 'CN=VPN-Users,DC=aznetlab,DC=com']) == 'viewer'
    assert app_module.role_from_groups([]) == 'viewer'
    assert app_module.role_from_groups(None) == 'viewer'


# --------------------------------------------------------------------------- login flow
def test_ad_login_provisions_operator(db, client, ad_enabled, monkeypatch):
    resp = _ad_login(client, monkeypatch, role='operator')
    assert resp.status_code == 302
    assert resp.headers['Location'] == '/dashboard'
    jdoe = next(u for u in db.users.values() if u['username'] == 'jdoe')
    assert jdoe['role'] == 'operator'
    assert jdoe['auth_source'] == 'ad'
    assert jdoe['password_hash'] is None
    # session works and the role is enforced
    assert client.get('/dashboard').status_code == 200
    assert client.get('/subscribers').status_code == 200
    token = _token_of(client)
    assert client.post('/admin/profiles', data={'csrf_token': token, 'name': 'X',
                                               'download_mbps': '1', 'upload_mbps': '1'}).status_code == 403


def test_ad_admin_role_refreshed_on_each_login(db, client, ad_enabled, monkeypatch):
    _ad_login(client, monkeypatch, role='viewer')
    _ad_login(client, monkeypatch, role='admin')      # promoted via AD group
    jdoe = next(u for u in db.users.values() if u['username'] == 'jdoe')
    assert jdoe['role'] == 'admin'
    token = _token_of(client)
    assert client.post('/admin/profiles', data={'csrf_token': token, 'name': 'OK',
                                                'download_mbps': '1', 'upload_mbps': '1'}).status_code == 302


def test_ad_wrong_password_rejected(db, client, ad_enabled, monkeypatch):
    resp = _ad_login(client, monkeypatch, password='wrong')
    assert resp.status_code == 200
    assert b'Invalid username or password' in resp.data
    assert not any(u['username'] == 'jdoe' for u in db.users.values())


def test_ad_failures_are_throttled(db, client, ad_enabled, monkeypatch):
    for _ in range(app_module.LOGIN_MAX_ATTEMPTS):
        assert _ad_login(client, monkeypatch, password='wrong').status_code == 200
    assert _ad_login(client, monkeypatch).status_code == 429


def test_ad_username_injection_rejected(db, client, ad_enabled, monkeypatch):
    # the real ad_authenticate rejects usernames outside [A-Za-z0-9._-]; the mock
    # mimics that so a filter-injection attempt cannot authenticate
    monkeypatch.setattr(app_module, 'ad_authenticate',
                        lambda u, p: None if ('*' in u or '(' in u or ')' in u) else ('admin', 'x'))
    client.get('/login')
    with client.session_transaction() as sess:
        token = sess.get('_csrf')
    resp = client.post('/login', data={'csrf_token': token,
                                       'username': 'jdoe)(objectClass=*',
                                       'password': 'DomainPass1!'})
    assert resp.status_code == 200
    assert b'Invalid username or password' in resp.data


def test_local_admin_works_when_ad_is_down(db, client, ad_enabled, monkeypatch):
    """Emergency access: the local admin logs in even if AD is unreachable."""
    from werkzeug.security import generate_password_hash
    db.add_user(1, 'admin', generate_password_hash('correct-horse-battery'), role='admin')

    def _fail(u, p):
        raise RuntimeError('AD unreachable')     # ad_authenticate never raises; worst case
    monkeypatch.setattr(app_module, 'ad_authenticate', _fail)
    client.get('/login')
    with client.session_transaction() as sess:
        token = sess.get('_csrf')
    resp = client.post('/login', data={'csrf_token': token, 'username': 'admin',
                                       'password': 'correct-horse-battery'})
    assert resp.status_code == 302
    assert resp.headers['Location'] == '/dashboard'
    assert client.get('/admin/users').status_code == 200


def test_ad_disabled_keeps_local_only_flow(db, client, monkeypatch):
    monkeypatch.setattr(app_module, 'AD_ENABLED', False)
    assert app_module.ad_authenticate('jdoe', 'x') is None
