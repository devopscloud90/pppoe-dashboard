import ipaddress
import math
import os
import re
import secrets
import subprocess
import time
from collections import defaultdict
from datetime import datetime
from functools import wraps
from urllib.parse import urlsplit

import click
from dotenv import load_dotenv
from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)
from flask_mysqldb import MySQL
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()

SECRET_KEY = os.getenv('SECRET_KEY')
if not SECRET_KEY or SECRET_KEY.startswith('replace-with'):
    raise RuntimeError('SECRET_KEY must be set to a long random value in .env')

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config.update(
    MYSQL_HOST=os.getenv('DB_HOST', '127.0.0.1'),
    MYSQL_PORT=int(os.getenv('DB_PORT', '3306')),
    MYSQL_USER=os.getenv('DB_USER', 'radius_dashboard'),
    MYSQL_PASSWORD=os.getenv('DB_PASSWORD', ''),
    MYSQL_DB=os.getenv('DB_NAME', 'radius'),
    MYSQL_CURSORCLASS='DictCursor',
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.getenv('COOKIE_SECURE', 'false').lower() == 'true',
)
mysql = MySQL(app)
ROLE_LEVEL = {'viewer': 10, 'operator': 20, 'admin': 30}
# Existing seeded profiles use 1 Mbps = 1024 kbps; kept for consistency with VyOS config.
KBPS_PER_MBPS = int(os.getenv('KBPS_PER_MBPS', '1024'))
GIB = 1024 ** 3

# Login throttling (per worker process): LOGIN_MAX_ATTEMPTS failures within LOGIN_WINDOW seconds.
LOGIN_MAX_ATTEMPTS = int(os.getenv('LOGIN_MAX_ATTEMPTS', '5'))
LOGIN_WINDOW = int(os.getenv('LOGIN_WINDOW_SECONDS', '300'))
_failed_logins = defaultdict(list)

# --------------------------------------------------------------------------- Active Directory
# Domain accounts authenticate against aznetlab.com (radius01 is joined via SSSD);
# local accounts always authenticate first, so a domain outage cannot lock out
# the emergency administrator.
AD_ENABLED = os.getenv('AD_ENABLED', 'false').lower() == 'true'
AD_SERVER = os.getenv('AD_SERVER', '172.16.10.1')
AD_DOMAIN = os.getenv('AD_DOMAIN', 'aznetlab.com')
AD_BASE_DN = os.getenv('AD_BASE_DN', 'DC=aznetlab,DC=com')
AD_BIND_DN = os.getenv('AD_BIND_DN', '')            # service account, e.g. svc-pppoedash@aznetlab.com
AD_BIND_PASSWORD = os.getenv('AD_BIND_PASSWORD', '')
AD_ADMIN_GROUP = os.getenv('AD_ADMIN_GROUP', 'PPPoE-Dashboard-Admins')
AD_OPERATOR_GROUP = os.getenv('AD_OPERATOR_GROUP', 'PPPoE-Dashboard-Operators')
AD_STARTTLS = os.getenv('AD_STARTTLS', 'true').lower() == 'true'
# Set AD_TLS_VALIDATE=true once the lab has a trusted CA (e.g. AD CS deployed);
# the lab DC currently uses a self-signed certificate.
AD_TLS_VALIDATE = os.getenv('AD_TLS_VALIDATE', 'false').lower() == 'true'

_AD_USERNAME_RE = re.compile(r'^[A-Za-z0-9._-]{1,64}$')


def role_from_groups(groups):
    """Map AD group memberships (DNs or plain names) to a dashboard role."""
    names = set()
    for g in groups or []:
        name = g.split(',')[0]
        if '=' in name:
            name = name.split('=', 1)[1]
        names.add(name.strip().lower())
    if AD_ADMIN_GROUP.lower() in names:
        return 'admin'
    if AD_OPERATOR_GROUP.lower() in names:
        return 'operator'
    return 'viewer'


def ad_authenticate(username, password):
    """Verify a domain user's password against AD and derive their dashboard role.

    Returns (role, user_dn) on success, None otherwise. Never raises.
    """
    if not AD_ENABLED or not AD_BIND_DN or not password:
        return None
    if not _AD_USERNAME_RE.match(username or ''):
        return None
    try:
        import ssl as _ssl
        from ldap3 import ALL, Connection, Server, SUBTREE, Tls

        tls = Tls(validate=_ssl.CERT_REQUIRED if AD_TLS_VALIDATE else _ssl.CERT_NONE)
        server = Server(AD_SERVER, port=389 if AD_STARTTLS else 636,
                        use_ssl=not AD_STARTTLS, tls=tls, get_info=ALL, connect_timeout=5)
        # 1. service-account search for the user and their groups
        with Connection(server, user=AD_BIND_DN, password=AD_BIND_PASSWORD, auto_bind=True) as svc:
            svc.search(AD_BASE_DN, f'(sAMAccountName={username})', SUBTREE,
                       attributes=['memberOf', 'userAccountControl'])
            if not svc.entries:
                return None
            entry = svc.entries[0]
            uac = int(entry.userAccountControl.value or 0)
            if uac & 0x2:                      # ACCOUNTDISABLE
                return None
            user_dn = entry.entry_dn
            groups = list(entry.memberOf.values or [])
        # 2. the real password check: bind as the user
        with Connection(server, user=user_dn, password=password, auto_bind=True):
            pass
        return role_from_groups(groups), user_dn
    except Exception:
        app.logger.exception('AD authentication failed for %s', username)
        return None


# --------------------------------------------------------------------------- DB helpers
# params default to None so MySQLdb does not %-format queries containing a literal '%'.
def rows(query, params=None):
    cur = mysql.connection.cursor()
    try:
        cur.execute(query, params)
        return cur.fetchall()
    finally:
        cur.close()


def row(query, params=None):
    result = rows(query, params)
    return result[0] if result else {}


def execute(query, params=None, commit=True):
    cur = mysql.connection.cursor()
    try:
        cur.execute(query, params)
        if commit:
            mysql.connection.commit()
        return cur.lastrowid
    finally:
        cur.close()


def in_transaction(work):
    """Run work() and commit once; roll back everything on failure."""
    try:
        result = work()
        mysql.connection.commit()
        return result
    except Exception:
        mysql.connection.rollback()
        raise


def iso(value):
    return value.isoformat() if hasattr(value, 'isoformat') else value


# --------------------------------------------------------------------------- input validation
def parse_int(value, minimum=None, maximum=None):
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    if minimum is not None and number < minimum:
        return None
    if maximum is not None and number > maximum:
        return None
    return number


def parse_nonneg_float(value):
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) and number >= 0 else None


def safe_next(target):
    """Allow only local, relative redirect targets (prevents open redirects)."""
    if not target:
        return None
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not target.startswith('/') or target.startswith('//') or '\\' in target:
        return None
    return target


# --------------------------------------------------------------------------- CSRF
def csrf_token():
    token = session.get('_csrf')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf'] = token
    return token


app.jinja_env.globals['csrf_token'] = csrf_token
app.jinja_env.globals['auth_ad'] = AD_ENABLED


@app.before_request
def csrf_protect():
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        sent = request.form.get('csrf_token') or request.headers.get('X-CSRF-Token', '')
        expected = session.get('_csrf', '')
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400, description='Invalid or missing CSRF token. Reload the page and try again.')


# --------------------------------------------------------------------------- auth
def load_current_user():
    """Re-validate the session against the database on every request."""
    user_id = session.get('user_id')
    if not user_id:
        return None
    user = row('SELECT id, username, role, enabled FROM dashboard_users WHERE id=%s', (user_id,))
    if not user or not user['enabled']:
        session.clear()
        return None
    session['role'] = user['role']
    session['username'] = user['username']
    return user


def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        g.user = load_current_user()
        if not g.user:
            if request.path.startswith('/api/'):
                return jsonify(error='Authentication required'), 401
            # full_path keeps the query string; Werkzeug appends a bare '?' when there is none.
            return redirect(url_for('login', next=request.full_path.rstrip('?')))
        return fn(*args, **kwargs)
    return wrapped


def role_required(min_role):
    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrapped(*args, **kwargs):
            if ROLE_LEVEL.get(g.user['role'], 0) < ROLE_LEVEL[min_role]:
                if request.path.startswith('/api/'):
                    return jsonify(error='Insufficient role'), 403
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorator


@app.context_processor
def auth_context():
    return {'auth_user': session.get('username'), 'auth_role': session.get('role'),
            'auth_user_id': session.get('user_id')}


def _client_ip():
    # Behind the Nginx proxy every request appears to come from 127.0.0.1, so the
    # per-IP part of the throttle only works if we honour X-Real-IP, which the
    # proxy sets (deploy/nginx.conf). The app itself binds to 127.0.0.1 only.
    return request.headers.get('X-Real-IP') or request.remote_addr


def _throttle_key(username):
    return f"{_client_ip()}|{username.lower()}"


def _prune_failed_logins(now):
    """Drop expired entries so the dict cannot grow without bound."""
    for key in list(_failed_logins):
        attempts = [t for t in _failed_logins[key] if now - t < LOGIN_WINDOW]
        if attempts:
            _failed_logins[key] = attempts
        else:
            _failed_logins.pop(key, None)


def _is_throttled(key):
    now = time.time()
    attempts = [t for t in _failed_logins.get(key, []) if now - t < LOGIN_WINDOW]
    if attempts:
        _failed_logins[key] = attempts
    else:
        _failed_logins.pop(key, None)
    return len(attempts) >= LOGIN_MAX_ATTEMPTS


# Compared when the username does not exist so that unknown and wrong-password
# attempts take the same time (prevents username enumeration via timing).
_DUMMY_HASH = generate_password_hash(secrets.token_hex(32))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        key = _throttle_key(username)
        _prune_failed_logins(time.time())
        if _is_throttled(key):
            flash('Too many failed attempts. Try again later.', 'error')
            return render_template('login.html'), 429
        user = row('SELECT id, username, password_hash, role, enabled FROM dashboard_users WHERE username=%s', (username,))
        local_hash = bool(user and user['enabled'] and user['password_hash'])
        if local_hash:
            ok = check_password_hash(user['password_hash'], password)
        else:
            ok = False
            check_password_hash(_DUMMY_HASH, password)   # equal timing for unknown users
        if not ok and AD_ENABLED:
            # domain account: authenticate against AD and (re)provision the local row
            result = ad_authenticate(username, password)
            if result:
                role, _dn = result
                execute('INSERT INTO dashboard_users(username,password_hash,role,enabled,auth_source) '
                        'VALUES(%s,NULL,%s,1,"ad") '
                        'ON DUPLICATE KEY UPDATE role=VALUES(role), enabled=1, auth_source="ad"',
                        (username, role))
                user = row('SELECT id, username, password_hash, role, enabled FROM dashboard_users '
                           'WHERE username=%s', (username,))
                ok = bool(user and user['enabled'])
        if ok:
            _failed_logins.pop(key, None)
            session.clear()
            session.update(user_id=user['id'], username=user['username'], role=user['role'])
            csrf_token()
            execute('UPDATE dashboard_users SET last_login=NOW() WHERE id=%s', (user['id'],))
            return redirect(safe_next(request.args.get('next')) or url_for('dashboard_page'))
        _failed_logins[key].append(time.time())
        flash('Invalid username or password.', 'error')
    return render_template('login.html')


@app.post('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# --------------------------------------------------------------------------- home page
@app.get('/')
def home():
    return render_template('home.html', logged_in=bool(session.get('user_id')))


# --------------------------------------------------------------------------- dashboard
@app.get('/dashboard')
@login_required
def dashboard_page():
    refresh = parse_int(os.getenv('REFRESH_SECONDS', '5'), 2, 3600) or 5
    return render_template('index.html', refresh_seconds=refresh)


@app.get('/healthz')
def healthz():
    try:
        result = row('SELECT 1 AS ok')
        return jsonify(status='ok', database=bool(result.get('ok')))
    except Exception:
        app.logger.exception('Health check failed')
        return jsonify(status='error'), 503


@app.get('/api/dashboard')
@login_required
def dashboard():
    summary = row('SELECT SUM(acctstoptime IS NULL) online, COUNT(*) sessions, '
                  'COALESCE(SUM(acctinputoctets),0) upload_bytes, COALESCE(SUM(acctoutputoctets),0) download_bytes, '
                  'COALESCE(SUM(acctinputoctets+acctoutputoctets),0) total_bytes FROM radacct')
    # Traffic actually transferred today (from the usage rollup), not "bytes of sessions that started today".
    today = row('SELECT COALESCE(SUM(upload_bytes),0) upload_bytes, COALESCE(SUM(download_bytes),0) download_bytes, '
                'COALESCE(SUM(upload_bytes+download_bytes),0) total_bytes FROM usage_daily '
                'WHERE usage_date = CURRENT_DATE()')
    active = rows(
        'SELECT radacctid, username, framedipaddress, nasipaddress, callingstationid, acctsessionid, '
        'acctstarttime, acctupdatetime, '
        'TIMESTAMPDIFF(SECOND,acctstarttime,NOW()) session_seconds, '
        'TIMESTAMPDIFF(SECOND,acctupdatetime,NOW()) update_age_seconds, '
        'COALESCE(acctinputoctets,0) upload_bytes, COALESCE(acctoutputoctets,0) download_bytes, '
        'COALESCE(acctinputoctets,0)+COALESCE(acctoutputoctets,0) total_bytes '
        'FROM radacct WHERE acctstoptime IS NULL ORDER BY acctstarttime')
    recent_auth = rows('SELECT id,username,reply,authdate FROM radpostauth ORDER BY id DESC LIMIT 10')
    for item in active:
        item['acctstarttime'] = iso(item.get('acctstarttime'))
        item['acctupdatetime'] = iso(item.get('acctupdatetime'))
    for item in recent_auth:
        item['authdate'] = iso(item.get('authdate'))
    return jsonify(generated_at=datetime.now().isoformat(), summary=summary, today=today,
                   active_sessions=active, recent_auth=recent_auth, role=g.user['role'])


@app.get('/api/users/<path:username>/usage')
@login_required
def user_usage(username):
    days = parse_int(request.args.get('days', 30), 1, 365)
    if days is None:
        return jsonify(error='days must be an integer between 1 and 365'), 400
    totals = row('SELECT username,COUNT(*) sessions,COALESCE(SUM(acctinputoctets),0) upload_bytes,'
                 'COALESCE(SUM(acctoutputoctets),0) download_bytes,'
                 'COALESCE(SUM(acctinputoctets+acctoutputoctets),0) total_bytes '
                 'FROM radacct WHERE username=%s GROUP BY username', (username,))
    daily = rows('SELECT usage_date, upload_bytes, download_bytes, upload_bytes+download_bytes total_bytes '
                 'FROM usage_daily WHERE username=%s '
                 'AND usage_date>=DATE_SUB(CURRENT_DATE(),INTERVAL %s DAY) ORDER BY usage_date',
                 (username, days))
    for item in daily:
        item['usage_date'] = iso(item.get('usage_date'))
    return jsonify(username=username, totals=totals, daily=daily)


# --------------------------------------------------------------------------- dashboard users
def enabled_admins(exclude_id=None):
    query = "SELECT COUNT(*) n FROM dashboard_users WHERE role='admin' AND enabled=1"
    params = None
    if exclude_id is not None:
        query += ' AND id<>%s'
        params = (exclude_id,)
    return int(row(query, params).get('n') or 0)


@app.get('/admin/users')
@role_required('admin')
def admin_users():
    users = rows('SELECT id,username,role,enabled,auth_source,created_at,last_login FROM dashboard_users ORDER BY username')
    return render_template('users.html', users=users, roles=ROLE_LEVEL.keys())


@app.post('/admin/users')
@role_required('admin')
def create_user():
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    role = request.form.get('role', 'viewer')
    if not username or len(username) > 64 or len(password) < 12 or role not in ROLE_LEVEL:
        flash('Username required (max 64 chars); password must be at least 12 characters; choose a valid role.', 'error')
    else:
        try:
            execute('INSERT INTO dashboard_users(username,password_hash,role,enabled) VALUES(%s,%s,%s,1)',
                    (username, generate_password_hash(password), role))
            flash('User created.', 'success')
        except Exception:
            mysql.connection.rollback()
            flash('Could not create user. Username may already exist.', 'error')
    return redirect(url_for('admin_users'))


@app.post('/admin/users/<int:user_id>/role')
@role_required('admin')
def change_role(user_id):
    role = request.form.get('role')
    target = row('SELECT id, role, enabled FROM dashboard_users WHERE id=%s', (user_id,))
    if not target:
        abort(404)
    if role not in ROLE_LEVEL:
        flash('Invalid role.', 'error')
    elif user_id == g.user['id'] and role != 'admin':
        flash('You cannot remove your own admin role.', 'error')
    elif role != 'admin' and enabled_admins(exclude_id=user_id) == 0:
        flash('At least one enabled admin must remain.', 'error')
    else:
        execute('UPDATE dashboard_users SET role=%s WHERE id=%s', (role, user_id))
        flash('Role updated.', 'success')
    return redirect(url_for('admin_users'))


@app.post('/admin/users/<int:user_id>/toggle')
@role_required('admin')
def toggle_user(user_id):
    target = row('SELECT id, role, enabled FROM dashboard_users WHERE id=%s', (user_id,))
    if not target:
        abort(404)
    if user_id == g.user['id']:
        flash('You cannot disable your own account.', 'error')
    elif target['enabled'] and target['role'] == 'admin' and enabled_admins(exclude_id=user_id) == 0:
        flash('At least one enabled admin must remain.', 'error')
    else:
        execute('UPDATE dashboard_users SET enabled=NOT enabled WHERE id=%s', (user_id,))
        flash('Account status updated.', 'success')
    return redirect(url_for('admin_users'))


# --------------------------------------------------------------------------- subscriber policies
def subscriber_exists(username):
    return bool(row('SELECT 1 FROM radcheck WHERE username=%s LIMIT 1', (username,)))


# Calendar-month usage per user, from the per-day rollup (see rollup_usage). Bytes are counted on
# the day they were transferred, so long-running sessions that started in an earlier month count
# toward this month's quota. '%%' is required because these queries are executed with params.
MONTH_USAGE_SQL = ("SELECT username, SUM(upload_bytes+download_bytes) used "
                   "FROM usage_daily WHERE usage_date >= DATE_FORMAT(CURRENT_DATE(),'%%Y-%%m-01') "
                   "GROUP BY username")


def sync_radius_policy(username):
    """Write Filter-Id / Reject rows for one user. Does NOT commit: the caller owns the transaction.

    The dashboard only ever deletes rows it created itself. Their ids are stored in
    subscriber_policies.filter_radreply_id and .reject_radcheck_id, so Filter-Id and
    Auth-Type := Reject rows added by hand are never touched.
    """
    policy = row('SELECT sp.username, sp.suspended, sp.reject_managed, sp.reject_radcheck_id, '
                 'sp.filter_radreply_id, bp.download_kbps, bp.upload_kbps '
                 'FROM subscriber_policies sp LEFT JOIN bandwidth_profiles bp ON bp.id=sp.profile_id '
                 'WHERE sp.username=%s FOR UPDATE', (username,))
    if not policy:
        return

    # --- bandwidth (Filter-Id): replace only the dashboard's own row
    if policy.get('filter_radreply_id'):
        execute("DELETE FROM radreply WHERE id=%s AND username=%s AND attribute='Filter-Id'",
                (policy['filter_radreply_id'], username), commit=False)
    filter_id = None
    if policy.get('download_kbps') and policy.get('upload_kbps'):
        filter_id = execute("INSERT INTO radreply(username,attribute,op,value) VALUES(%s,'Filter-Id',':=',%s)",
                            (username, f"{policy['download_kbps']}/{policy['upload_kbps']}"), commit=False)
    if filter_id != policy.get('filter_radreply_id'):
        execute('UPDATE subscriber_policies SET filter_radreply_id=%s WHERE username=%s',
                (filter_id, username), commit=False)

    # --- suspension (Auth-Type := Reject): add / remove only the dashboard's own row
    if policy.get('suspended') and not policy.get('reject_managed'):
        reject_id = execute("INSERT INTO radcheck(username,attribute,op,value) VALUES(%s,'Auth-Type',':=','Reject')",
                            (username,), commit=False)
        execute('UPDATE subscriber_policies SET reject_managed=1, reject_radcheck_id=%s WHERE username=%s',
                (reject_id, username), commit=False)
    elif not policy.get('suspended') and policy.get('reject_managed'):
        if policy.get('reject_radcheck_id'):
            execute("DELETE FROM radcheck WHERE id=%s AND username=%s AND attribute='Auth-Type' AND value='Reject'",
                    (policy['reject_radcheck_id'], username), commit=False)
        else:
            # Legacy suspension made before reject_radcheck_id existed: fall back to the newest Reject row.
            execute("DELETE FROM radcheck WHERE username=%s AND attribute='Auth-Type' AND value='Reject' "
                    "ORDER BY id DESC LIMIT 1", (username,), commit=False)
        execute('UPDATE subscriber_policies SET reject_managed=0, reject_radcheck_id=NULL WHERE username=%s',
                (username,), commit=False)


@app.get('/subscribers')
@role_required('operator')
def subscribers():
    data = rows(
        'SELECT rc.username, sp.profile_id, sp.monthly_quota_bytes, sp.quota_enabled, sp.suspended, sp.suspend_reason, '
        'bp.name profile_name, bp.download_kbps, bp.upload_kbps, COALESCE(u.used,0) used_bytes '
        "FROM (SELECT DISTINCT username FROM radcheck WHERE username<>'') rc "
        'LEFT JOIN subscriber_policies sp ON sp.username=rc.username '
        'LEFT JOIN bandwidth_profiles bp ON bp.id=sp.profile_id '
        f'LEFT JOIN ({MONTH_USAGE_SQL}) u ON u.username=rc.username '
        'ORDER BY rc.username', ())
    profiles = rows('SELECT * FROM bandwidth_profiles ORDER BY download_kbps')
    return render_template('subscribers.html', subscribers=data, profiles=profiles,
                           kbps_per_mbps=KBPS_PER_MBPS, gib=GIB)


@app.post('/subscribers/<path:username>/policy')
@role_required('operator')
def update_subscriber_policy(username):
    raw_profile = request.form.get('profile_id', '').strip()
    profile_id = None
    if raw_profile:
        profile_id = parse_int(raw_profile, 1)
        if profile_id is None or not row('SELECT id FROM bandwidth_profiles WHERE id=%s', (profile_id,)):
            flash('Invalid bandwidth profile.', 'error')
            return redirect(url_for('subscribers'))
    quota_gb = request.form.get('quota_gb', '').strip()
    quota_bytes = None
    if quota_gb:
        value = parse_nonneg_float(quota_gb)
        if value is None or value <= 0 or value > 1_000_000:
            flash('Quota must be a positive number up to 1,000,000 GiB (leave empty for unlimited).', 'error')
            return redirect(url_for('subscribers'))
        quota_bytes = int(round(value * GIB))
    quota_enabled = 1 if request.form.get('quota_enabled') else 0
    if not subscriber_exists(username):
        flash('Unknown subscriber.', 'error')
        return redirect(url_for('subscribers'))

    def work():
        execute('INSERT INTO subscriber_policies(username,profile_id,monthly_quota_bytes,quota_enabled) '
                'VALUES(%s,%s,%s,%s) ON DUPLICATE KEY UPDATE profile_id=VALUES(profile_id), '
                'monthly_quota_bytes=VALUES(monthly_quota_bytes), quota_enabled=VALUES(quota_enabled)',
                (username, profile_id, quota_bytes, quota_enabled), commit=False)
        sync_radius_policy(username)

    in_transaction(work)
    flash('Subscriber policy updated. Rate changes apply on the next PPPoE authentication.', 'success')
    return redirect(url_for('subscribers'))


@app.post('/subscribers/<path:username>/suspend')
@role_required('operator')
def suspend_subscriber(username):
    # The form sends the desired state explicitly, so a double-click, a resubmitted form or a
    # stale second tab can never flip the subscriber back (the old SQL toggled with NOT suspended).
    desired = parse_int(request.form.get('suspended'), 0, 1)
    if desired is None:
        flash('Invalid suspension state.', 'error')
        return redirect(url_for('subscribers'))
    if not subscriber_exists(username):
        flash('Unknown subscriber.', 'error')
        return redirect(url_for('subscribers'))

    def work():
        # suspend_reason 'manual' is never lifted automatically; 'quota' suspensions are (see enforce_quotas_now).
        execute('INSERT INTO subscriber_policies(username,suspended,suspend_reason) VALUES(%s,%s,%s) '
                'ON DUPLICATE KEY UPDATE suspended=VALUES(suspended), suspend_reason=VALUES(suspend_reason)',
                (username, desired, 'manual' if desired else None), commit=False)
        sync_radius_policy(username)

    in_transaction(work)
    if desired:
        flash(f'{username} is suspended. {describe_disconnect(*disconnect_sessions(username))}', 'success')
    else:
        flash(f'{username} is unsuspended (manually added Reject rules, if any, still apply).', 'success')
        quota = row('SELECT sp.quota_enabled, sp.monthly_quota_bytes, COALESCE(u.used,0) used '
                    f'FROM subscriber_policies sp LEFT JOIN ({MONTH_USAGE_SQL}) u ON u.username=sp.username '
                    'WHERE sp.username=%s', (username,))
        if quota.get('quota_enabled') and quota.get('monthly_quota_bytes') is not None \
                and int(quota.get('used') or 0) >= int(quota['monthly_quota_bytes']):
            flash(f'{username} is still over this month\'s quota, so automatic enforcement will suspend them '
                  'again within a minute. Raise the quota or turn off Enforce to let them stay online.', 'error')
    return redirect(url_for('subscribers'))


@app.post('/admin/profiles')
@role_required('admin')
def create_profile():
    name = request.form.get('name', '').strip()
    down = parse_int(request.form.get('download_mbps'), 1, 100000)
    up = parse_int(request.form.get('upload_mbps'), 1, 100000)
    if not name or len(name) > 64 or down is None or up is None:
        flash('Profile name (max 64 chars) and download/upload Mbps (1-100000) are required.', 'error')
        return redirect(url_for('subscribers'))
    try:
        execute('INSERT INTO bandwidth_profiles(name,download_kbps,upload_kbps,description) VALUES(%s,%s,%s,%s)',
                (name, down * KBPS_PER_MBPS, up * KBPS_PER_MBPS, request.form.get('description', '')[:255]))
        flash('Bandwidth profile created.', 'success')
    except Exception:
        mysql.connection.rollback()
        flash('Could not create profile. Name may already exist.', 'error')
    return redirect(url_for('subscribers'))


# --------------------------------------------------------------------------- quota enforcement
# RFC 5176 Disconnect-Request via FreeRADIUS' radclient (package freeradius-utils). Disabled unless
# COA_SECRET_FILE points at a file holding the NAS dynamic-authorization secret; the secret is read
# from that file (-S) so it never appears in the process list.
COA_SECRET_FILE = os.getenv('COA_SECRET_FILE', '')
COA_PORT = parse_int(os.getenv('COA_PORT', '3799'), 1, 65535) or 3799
RADCLIENT = os.getenv('RADCLIENT', '/usr/bin/radclient')


def _radius_string(value):
    text = str(value or '')
    if any(ch in text for ch in '\r\n\0'):
        raise ValueError('control character in RADIUS attribute value')
    return '"' + text.replace('\\', '\\\\').replace('"', '\\"') + '"'


def disconnect_sessions(username):
    """Disconnect the subscriber's open PPPoE sessions. Returns (acknowledged, attempted).

    Best effort: failures are logged and never raise, because the RADIUS Reject row is already
    committed, so the subscriber is blocked from reconnecting either way.
    """
    if not COA_SECRET_FILE:
        return 0, 0
    sessions = rows('SELECT acctsessionid, nasipaddress, framedipaddress FROM radacct '
                    'WHERE username=%s AND acctstoptime IS NULL', (username,))
    acked = 0
    for s in sessions:
        try:
            nas = ipaddress.ip_address(str(s.get('nasipaddress') or '').strip())
            attrs = [f'User-Name = {_radius_string(username)}',
                     f"Acct-Session-Id = {_radius_string(s.get('acctsessionid'))}"]
            framed = str(s.get('framedipaddress') or '').strip()
            if framed:
                attrs.append(f'Framed-IP-Address = {ipaddress.ip_address(framed)}')
            target = f'[{nas}]:{COA_PORT}' if nas.version == 6 else f'{nas}:{COA_PORT}'
            result = subprocess.run(
                [RADCLIENT, '-x', '-r', '2', '-t', '3', '-S', COA_SECRET_FILE, target, 'disconnect'],
                input='\n'.join(attrs) + '\n', capture_output=True, text=True, timeout=20, check=False)
        except (ValueError, OSError, subprocess.SubprocessError):
            app.logger.exception('Disconnect-Request for %s failed', username)
            continue
        if result.returncode == 0 and 'Disconnect-ACK' in result.stdout:
            acked += 1
        else:
            app.logger.warning('Disconnect-Request for %s on %s not acknowledged: %s', username, nas,
                               (result.stdout + result.stderr).strip()[-300:])
    return acked, len(sessions)


def describe_disconnect(acked, attempted):
    if not COA_SECRET_FILE:
        return 'Existing sessions stay up until they reconnect (RADIUS disconnect is not configured).'
    if not attempted:
        return 'No active sessions.'
    if acked == attempted:
        return f'{acked} active session(s) disconnected.'
    return f'{acked} of {attempted} active session(s) disconnected; the rest stay up until they reconnect (see logs).'


def enforce_quotas_now():
    """Suspend subscribers over their monthly quota; lift quota suspensions that no longer apply.

    A quota suspension is lifted when the subscriber is back under quota (a new month started, the
    quota was raised) or enforcement was turned off for them. Manual suspensions are never lifted.
    Each candidate is re-checked under a row lock, so a concurrent run or operator action can't
    cause a double suspension or override a manual one. Returns (suspended, restored) usernames.
    """
    over = rows(
        'SELECT sp.username FROM subscriber_policies sp '
        f'LEFT JOIN ({MONTH_USAGE_SQL}) u ON u.username=sp.username '
        'WHERE sp.quota_enabled=1 AND sp.suspended=0 AND sp.monthly_quota_bytes IS NOT NULL '
        'AND COALESCE(u.used,0) >= sp.monthly_quota_bytes', ())
    lift = rows(
        'SELECT sp.username, sp.suspend_reason FROM subscriber_policies sp '
        f'LEFT JOIN ({MONTH_USAGE_SQL}) u ON u.username=sp.username '
        "WHERE sp.suspended=1 AND sp.suspend_reason='quota' AND (sp.quota_enabled=0 "
        'OR sp.monthly_quota_bytes IS NULL OR COALESCE(u.used,0) < sp.monthly_quota_bytes)', ())
    suspended, restored = [], []

    def current(username):
        return row('SELECT suspended, suspend_reason FROM subscriber_policies WHERE username=%s FOR UPDATE',
                   (username,))

    def work():
        for item in over:
            state = current(item['username'])
            if not state or state['suspended']:
                continue
            execute("UPDATE subscriber_policies SET suspended=1, suspend_reason='quota' WHERE username=%s",
                    (item['username'],), commit=False)
            sync_radius_policy(item['username'])
            suspended.append(item['username'])
        for item in lift:
            state = current(item['username'])
            if not state or not state['suspended'] or state.get('suspend_reason') != 'quota':
                continue
            execute('UPDATE subscriber_policies SET suspended=0, suspend_reason=NULL WHERE username=%s',
                    (item['username'],), commit=False)
            sync_radius_policy(item['username'])
            restored.append(item['username'])

    in_transaction(work)
    return suspended, restored


def run_quota_enforcement():
    """Enforce quotas, then disconnect newly suspended subscribers (after the commit)."""
    suspended, restored = enforce_quotas_now()
    acked = attempted = 0
    for username in suspended:
        a, n = disconnect_sessions(username)
        acked, attempted = acked + a, attempted + n
    if suspended or restored:
        app.logger.info('Quota enforcement: suspended %s; restored %s', suspended, restored)
    return {'suspended': suspended, 'restored': restored, 'acked': acked, 'attempted': attempted}


@app.post('/admin/quotas/enforce')
@role_required('admin')
def enforce_quotas():
    result = run_quota_enforcement()
    message = (f"Quota enforcement completed: {len(result['suspended'])} subscriber(s) newly suspended, "
               f"{len(result['restored'])} restored.")
    if result['suspended']:
        message += ' ' + describe_disconnect(result['acked'], result['attempted'])
    flash(message, 'success')
    return redirect(url_for('subscribers'))


@app.cli.command('enforce-quotas')
def enforce_quotas_command():
    """Suspend subscribers over quota and lift expired quota suspensions (run after rollup-usage)."""
    result = run_quota_enforcement()
    click.echo(f"Quota enforcement: {len(result['suspended'])} suspended, {len(result['restored'])} restored, "
               f"{result['acked']}/{result['attempted']} session(s) disconnected.")


# --------------------------------------------------------------------------- usage rollup
# radacct only holds running totals per session, so "usage this month" can't be read from it
# directly: a session that started last month and is still online would count zero (or all of
# its bytes would land on its start date). The rollup records the counters it last saw for each
# session in usage_progress, and adds only the growth since then to usage_daily, on the day the
# NAS reported it. Run it every minute (deploy/pppoe-usage-rollup.timer).
USAGE_LOOKBACK_DAYS = parse_int(os.getenv('USAGE_LOOKBACK_DAYS', '7'), 1, 365) or 7
ROLLUP_LOCK = 'pppoe_usage_rollup'

ROLLUP_CANDIDATES_SQL = (
    'SELECT r.radacctid, r.username, COALESCE(r.acctinputoctets,0) input_octets, '
    'COALESCE(r.acctoutputoctets,0) output_octets, '
    'DATE(COALESCE(r.acctstoptime, r.acctupdatetime, r.acctstarttime, NOW())) usage_date, '
    'p.input_octets seen_input, p.output_octets seen_output '
    'FROM radacct r LEFT JOIN usage_progress p ON p.radacctid=r.radacctid '
    'WHERE r.acctstoptime IS NULL OR r.acctstoptime >= DATE_SUB(NOW(), INTERVAL %s DAY)')


def rollup_usage(lookback_days=None):
    """Add traffic reported since the last run to usage_daily.

    Returns {'sessions': n, 'bytes': n}, or None when another rollup holds the lock.
    All writes (usage buckets, new baselines, pruning) happen in one transaction, so a
    failed run changes nothing and the next run picks the same traffic up exactly once.
    """
    lookback = lookback_days or USAGE_LOOKBACK_DAYS
    if not row(f"SELECT GET_LOCK('{ROLLUP_LOCK}', 0) got").get('got'):
        return None
    try:
        buckets = defaultdict(lambda: [0, 0])   # (username, day) -> [upload, download]
        baselines = []
        for s in rows(ROLLUP_CANDIDATES_SQL, (lookback,)):
            cur_in, cur_out = int(s['input_octets'] or 0), int(s['output_octets'] or 0)
            if s.get('seen_input') is None:
                d_in, d_out = cur_in, cur_out          # first time we see this session
            else:
                seen_in, seen_out = int(s['seen_input']), int(s['seen_output'])
                if (cur_in, cur_out) == (seen_in, seen_out):
                    continue                           # nothing new
                # Counters never go down for one session; if a NAS corrects one, don't subtract.
                d_in, d_out = max(0, cur_in - seen_in), max(0, cur_out - seen_out)
            if d_in or d_out:
                bucket = buckets[(s['username'], s['usage_date'])]
                bucket[0] += d_in
                bucket[1] += d_out
            baselines.append((s['radacctid'], cur_in, cur_out))

        def work():
            for (username, day), (up, down) in buckets.items():
                execute('INSERT INTO usage_daily(username,usage_date,upload_bytes,download_bytes) '
                        'VALUES(%s,%s,%s,%s) ON DUPLICATE KEY UPDATE '
                        'upload_bytes=upload_bytes+VALUES(upload_bytes), '
                        'download_bytes=download_bytes+VALUES(download_bytes)',
                        (username, day, up, down), commit=False)
            for baseline in baselines:
                execute('INSERT INTO usage_progress(radacctid,input_octets,output_octets) VALUES(%s,%s,%s) '
                        'ON DUPLICATE KEY UPDATE input_octets=VALUES(input_octets), '
                        'output_octets=VALUES(output_octets)', baseline, commit=False)
            # Forget sessions that closed before the look-back window (they are never read again)
            # and sessions FreeRADIUS has purged from radacct.
            execute('DELETE p FROM usage_progress p LEFT JOIN radacct r ON r.radacctid=p.radacctid '
                    'WHERE r.radacctid IS NULL OR r.acctstoptime < DATE_SUB(NOW(), INTERVAL %s DAY)',
                    (lookback,), commit=False)

        in_transaction(work)
        return {'sessions': len(baselines), 'bytes': sum(up + down for up, down in buckets.values())}
    finally:
        row(f"SELECT RELEASE_LOCK('{ROLLUP_LOCK}') released")


@app.cli.command('rollup-usage')
def rollup_usage_command():
    """Add new RADIUS accounting traffic to usage_daily (run every minute)."""
    result = rollup_usage()
    if result is None:
        click.echo('Another usage rollup is running; skipped.')
    else:
        click.echo(f"Usage rollup: {result['sessions']} session(s) updated, {result['bytes']} byte(s) added.")


# --------------------------------------------------------------------------- errors
@app.errorhandler(Exception)
def unhandled(exc):
    if isinstance(exc, HTTPException):
        if request.path.startswith('/api/'):
            return jsonify(error=exc.description), exc.code
        return exc
    app.logger.exception('Unhandled error')
    try:
        mysql.connection.rollback()
    except Exception:
        pass
    if request.path.startswith('/api/'):
        return jsonify(error='Internal server error'), 500
    return ('<!doctype html><title>Server error</title><h1>Something went wrong</h1>'
            '<p>The error was logged. <a href="/dashboard">Back to the dashboard</a></p>',
            500, {'Content-Type': 'text/html; charset=utf-8'})


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=int(os.getenv('PORT', '8080')), debug=False)
