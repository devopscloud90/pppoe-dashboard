import math
import os
import secrets
import time
from collections import defaultdict
from datetime import datetime
from functools import wraps
from urllib.parse import urlsplit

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
            return redirect(url_for('login', next=request.path))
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
        if user and user['enabled']:
            ok = check_password_hash(user['password_hash'], password)
        else:
            ok = False
            check_password_hash(_DUMMY_HASH, password)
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
    today = row('SELECT COALESCE(SUM(acctinputoctets),0) upload_bytes, COALESCE(SUM(acctoutputoctets),0) download_bytes, '
                'COALESCE(SUM(acctinputoctets+acctoutputoctets),0) total_bytes FROM radacct WHERE acctstarttime >= CURRENT_DATE()')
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
    daily = rows('SELECT DATE(acctstarttime) usage_date,COALESCE(SUM(acctinputoctets),0) upload_bytes,'
                 'COALESCE(SUM(acctoutputoctets),0) download_bytes,'
                 'COALESCE(SUM(acctinputoctets+acctoutputoctets),0) total_bytes FROM radacct '
                 'WHERE username=%s AND acctstarttime>=DATE_SUB(CURRENT_DATE(),INTERVAL %s DAY) '
                 'GROUP BY DATE(acctstarttime) ORDER BY usage_date', (username, days))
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
    users = rows('SELECT id,username,role,enabled,created_at,last_login FROM dashboard_users ORDER BY username')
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


# Calendar-month usage per user. '%%' is required because these queries are executed with params.
MONTH_USAGE_SQL = ("SELECT username, SUM(COALESCE(acctinputoctets,0)+COALESCE(acctoutputoctets,0)) used "
                   "FROM radacct WHERE acctstarttime >= DATE_FORMAT(CURRENT_DATE(),'%%Y-%%m-01') "
                   "GROUP BY username")


def sync_radius_policy(username):
    """Write Filter-Id / Reject rows for one user. Does NOT commit: the caller owns the transaction.

    Only the Reject row created by the dashboard (tracked via subscriber_policies.reject_managed)
    is ever removed, so manually added Reject rules are preserved.
    """
    policy = row('SELECT sp.username, sp.suspended, sp.reject_managed, bp.download_kbps, bp.upload_kbps '
                 'FROM subscriber_policies sp LEFT JOIN bandwidth_profiles bp ON bp.id=sp.profile_id '
                 'WHERE sp.username=%s FOR UPDATE', (username,))
    execute("DELETE FROM radreply WHERE username=%s AND attribute='Filter-Id'", (username,), commit=False)
    if not policy:
        return
    if policy.get('download_kbps') and policy.get('upload_kbps'):
        execute("INSERT INTO radreply(username,attribute,op,value) VALUES(%s,'Filter-Id',':=',%s)",
                (username, f"{policy['download_kbps']}/{policy['upload_kbps']}"), commit=False)
    if policy.get('suspended') and not policy.get('reject_managed'):
        execute("INSERT INTO radcheck(username,attribute,op,value) VALUES(%s,'Auth-Type',':=','Reject')",
                (username,), commit=False)
        execute('UPDATE subscriber_policies SET reject_managed=1 WHERE username=%s', (username,), commit=False)
    elif not policy.get('suspended') and policy.get('reject_managed'):
        execute("DELETE FROM radcheck WHERE username=%s AND attribute='Auth-Type' AND value='Reject' "
                "ORDER BY id DESC LIMIT 1", (username,), commit=False)
        execute('UPDATE subscriber_policies SET reject_managed=0 WHERE username=%s', (username,), commit=False)


@app.get('/subscribers')
@role_required('operator')
def subscribers():
    data = rows(
        'SELECT rc.username, sp.profile_id, sp.monthly_quota_bytes, sp.quota_enabled, sp.suspended, '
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
    if not subscriber_exists(username):
        flash('Unknown subscriber.', 'error')
        return redirect(url_for('subscribers'))

    def work():
        execute('INSERT INTO subscriber_policies(username,suspended) VALUES(%s,1) '
                'ON DUPLICATE KEY UPDATE suspended=NOT suspended', (username,), commit=False)
        sync_radius_policy(username)

    in_transaction(work)
    flash('Subscriber suspension state updated; reconnect is required.', 'success')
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


@app.post('/admin/quotas/enforce')
@role_required('admin')
def enforce_quotas():
    exceeded = rows(
        'SELECT sp.username FROM subscriber_policies sp '
        f'LEFT JOIN ({MONTH_USAGE_SQL}) u ON u.username=sp.username '
        'WHERE sp.quota_enabled=1 AND sp.suspended=0 AND sp.monthly_quota_bytes IS NOT NULL '
        'AND COALESCE(u.used,0) >= sp.monthly_quota_bytes', ())

    def work():
        for item in exceeded:
            execute('UPDATE subscriber_policies SET suspended=1 WHERE username=%s', (item['username'],), commit=False)
            sync_radius_policy(item['username'])

    in_transaction(work)
    flash(f"Quota enforcement completed: {len(exceeded)} subscriber(s) newly suspended. "
          "Existing sessions require disconnect/reconnect.", 'success')
    return redirect(url_for('subscribers'))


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
    return jsonify(error='Internal server error'), 500


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=int(os.getenv('PORT', '8080')), debug=False)
