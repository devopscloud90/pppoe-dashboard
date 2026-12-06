"""In-memory stand-in for the MySQL database used by the dashboard.

FakeCursor imitates MySQLdb's parameter handling:
  * with params (even an empty tuple) the query is %-formatted, so a literal
    '%Y' raises ValueError exactly like the real driver;
  * without params the query is sent as-is, so a '%%' would reach MySQL
    unchanged (an error we also flag).

FakeDB implements only the SQL statements app.py issues. Any other statement
fails the test loudly, so a changed query can't pass by accident.
Writes are transactional: rollback() restores the state of the last commit().
"""
import copy
import datetime

GIB = 1024 ** 3


class FakeDB:
    STATE = ('users', 'profiles', 'policies', 'radcheck', 'radreply', 'usage_daily', 'progress')

    def __init__(self):
        self.users = {}       # id -> {id, username, password_hash, role, enabled}
        self.profiles = {}    # id -> {id, name, download_kbps, upload_kbps, description}
        self.policies = {}    # username -> policy dict
        self.radcheck = []    # {id, username, attribute, op, value}
        self.radreply = []
        self.usage = {}       # username -> bytes used this calendar month
        self.radacct = []     # {radacctid, username, input, output, usage_date, stopped_days_ago}
        self.usage_daily = {}  # (username, 'YYYY-MM-DD') -> [upload, download]
        self.progress = {}    # radacctid -> (input_octets, output_octets)
        self.today = datetime.date.today().isoformat()
        self.lock_free = True
        self.lock_releases = 0
        self.statements = []  # (sql, params) executed, for assertions
        self.fail_on = None   # substring: raise when a statement contains it
        self.commits = 0
        self.rollbacks = 0
        self._snapshot = None
        self._next_id = 1000

    # ------------------------------------------------------------ helpers for tests
    def nid(self):
        self._next_id += 1
        return self._next_id

    def add_user(self, user_id, username, password_hash='x', role='viewer', enabled=1):
        self.users[user_id] = {'id': user_id, 'username': username, 'password_hash': password_hash,
                               'role': role, 'enabled': enabled}
        return self.users[user_id]

    def add_profile(self, profile_id, name, down_kbps, up_kbps):
        self.profiles[profile_id] = {'id': profile_id, 'name': name, 'download_kbps': down_kbps,
                                     'upload_kbps': up_kbps, 'description': ''}
        return self.profiles[profile_id]

    def add_radcheck(self, username, attribute='Cleartext-Password', value='secret', op=':='):
        entry = {'id': self.nid(), 'username': username, 'attribute': attribute, 'op': op, 'value': value}
        self.radcheck.append(entry)
        return entry

    def policy(self, username):
        return self.policies.setdefault(username, {
            'username': username, 'profile_id': None, 'monthly_quota_bytes': None,
            'quota_enabled': 0, 'suspended': 0, 'suspend_reason': None, 'reject_managed': 0,
            'reject_radcheck_id': None, 'filter_radreply_id': None})

    def rejects(self, username):
        return [r for r in self.radcheck
                if r['username'] == username and r['attribute'] == 'Auth-Type' and r['value'] == 'Reject']

    def filter_ids(self, username):
        return [r['value'] for r in self.radreply if r['username'] == username and r['attribute'] == 'Filter-Id']

    def add_session(self, radacctid, username, upload, download, usage_date=None, stopped_days_ago=None,
                    nas='192.168.99.1', framed='100.64.0.10', session_id=None):
        """A radacct row. usage_date is the day of its latest report (stop/update time)."""
        self.radacct = [r for r in self.radacct if r['radacctid'] != radacctid]
        self.radacct.append({'radacctid': radacctid, 'username': username, 'input': upload,
                             'output': download, 'usage_date': usage_date or self.today,
                             'stopped_days_ago': stopped_days_ago, 'nas': nas, 'framed': framed,
                             'session_id': session_id or f'sess-{radacctid}'})

    def daily(self, username, day=None):
        return self.usage_daily.get((username, day or self.today), [0, 0])

    # ------------------------------------------------------------ transactions
    def _begin(self):
        if self._snapshot is None:
            self._snapshot = copy.deepcopy({k: getattr(self, k) for k in self.STATE})

    def commit(self):
        self._snapshot = None
        self.commits += 1

    def rollback(self):
        if self._snapshot is not None:
            for key, value in self._snapshot.items():
                setattr(self, key, value)
        self._snapshot = None
        self.rollbacks += 1

    # ------------------------------------------------------------ SQL dispatch
    def dispatch(self, s, p, cur):  # noqa: C901 - deliberately a flat lookup table
        # --- health / dashboard
        if s == 'SELECT 1 AS ok':
            return [{'ok': 1}]
        if s.startswith('SELECT SUM(acctstoptime IS NULL) online'):
            return [{'online': 0, 'sessions': 0, 'upload_bytes': 0, 'download_bytes': 0, 'total_bytes': 0}]
        if s.startswith('SELECT COALESCE(SUM(upload_bytes),0) upload_bytes'):
            assert 'FROM usage_daily' in s and 'usage_date = CURRENT_DATE()' in s
            up = sum(v[0] for (u, d), v in self.usage_daily.items() if d == self.today)
            down = sum(v[1] for (u, d), v in self.usage_daily.items() if d == self.today)
            return [{'upload_bytes': up, 'download_bytes': down, 'total_bytes': up + down}]
        if s.startswith('SELECT radacctid'):
            return []
        if s.startswith('SELECT id,username,reply,authdate FROM radpostauth'):
            return []
        if s.startswith('SELECT username,COUNT(*) sessions'):
            return []
        if s.startswith('SELECT usage_date, upload_bytes, download_bytes'):
            assert 'FROM usage_daily WHERE username=%s' in s
            return [{'usage_date': d, 'upload_bytes': v[0], 'download_bytes': v[1], 'total_bytes': v[0] + v[1]}
                    for (u, d), v in sorted(self.usage_daily.items()) if u == p[0]]

        # --- usage rollup
        if s.startswith("SELECT GET_LOCK('pppoe_usage_rollup', 0) got"):
            return [{'got': 1 if self.lock_free else 0}]
        if s.startswith("SELECT RELEASE_LOCK('pppoe_usage_rollup') released"):
            self.lock_releases += 1
            return [{'released': 1}]
        if s.startswith('SELECT r.radacctid, r.username, COALESCE(r.acctinputoctets,0) input_octets'):
            assert 'LEFT JOIN usage_progress p ON p.radacctid=r.radacctid' in s
            out = []
            for r in self.radacct:
                if r['stopped_days_ago'] is not None and r['stopped_days_ago'] > p[0]:
                    continue
                seen = self.progress.get(r['radacctid'])
                out.append({'radacctid': r['radacctid'], 'username': r['username'],
                            'input_octets': r['input'], 'output_octets': r['output'],
                            'usage_date': r['usage_date'],
                            'seen_input': seen[0] if seen else None, 'seen_output': seen[1] if seen else None})
            return out
        if s.startswith('INSERT INTO usage_daily(username,usage_date,upload_bytes,download_bytes)'):
            assert 'upload_bytes=upload_bytes+VALUES(upload_bytes)' in s
            self._begin()
            bucket = self.usage_daily.setdefault((p[0], p[1]), [0, 0])
            bucket[0] += p[2]
            bucket[1] += p[3]
            return []
        if s.startswith('INSERT INTO usage_progress(radacctid,input_octets,output_octets)'):
            self._begin()
            self.progress[p[0]] = (p[1], p[2])
            return []
        if s.startswith('DELETE p FROM usage_progress p LEFT JOIN radacct r'):
            self._begin()
            by_id = {r['radacctid']: r for r in self.radacct}
            for rid in list(self.progress):
                r = by_id.get(rid)
                if r is None or (r['stopped_days_ago'] is not None and r['stopped_days_ago'] > p[0]):
                    del self.progress[rid]
            return []

        # --- dashboard users
        if s.startswith('SELECT id, username, password_hash, role, enabled FROM dashboard_users WHERE username=%s'):
            return [dict(u) for u in self.users.values() if u['username'] == p[0]]
        if s.startswith('INSERT INTO dashboard_users(username,password_hash,role,enabled,auth_source)'):
            self._begin()
            if any(u['username'] == p[0] for u in self.users.values()):
                user = next(u for u in self.users.values() if u['username'] == p[0])
                user['role'] = p[1]
                user['enabled'] = 1
                user['auth_source'] = 'ad'
                user['password_hash'] = None
                return []
            uid = self.nid()
            self.users[uid] = {'id': uid, 'username': p[0], 'password_hash': None, 'role': p[1],
                               'enabled': 1, 'auth_source': 'ad'}
            cur.lastrowid = uid
            return []
        if (s.startswith('SELECT id, username, role, enabled FROM dashboard_users WHERE id=%s')
                or s.startswith('SELECT id, role, enabled FROM dashboard_users WHERE id=%s')):
            user = self.users.get(p[0])
            return [user] if user else []
        if s.startswith('UPDATE dashboard_users SET last_login=NOW()'):
            return []
        if s.startswith("SELECT COUNT(*) n FROM dashboard_users WHERE role='admin' AND enabled=1"):
            exclude = p[0] if p else None
            return [{'n': sum(1 for u in self.users.values()
                              if u['role'] == 'admin' and u['enabled'] and u['id'] != exclude)}]
        if s.startswith('SELECT id,username,role,enabled,auth_source,created_at,last_login FROM dashboard_users'):
            return [dict(u, created_at=None, last_login=None, auth_source=u.get('auth_source', 'local'))
                    for u in sorted(self.users.values(), key=lambda u: u['username'])]
        if s.startswith('INSERT INTO dashboard_users'):
            self._begin()
            if any(u['username'] == p[0] for u in self.users.values()):
                raise RuntimeError('Duplicate entry for username')
            uid = self.nid()
            self.users[uid] = {'id': uid, 'username': p[0], 'password_hash': p[1], 'role': p[2], 'enabled': 1}
            cur.lastrowid = uid
            return []
        if s.startswith('UPDATE dashboard_users SET role=%s WHERE id=%s'):
            self._begin()
            self.users[p[1]]['role'] = p[0]
            return []
        if s.startswith('UPDATE dashboard_users SET enabled=NOT enabled WHERE id=%s'):
            self._begin()
            user = self.users[p[0]]
            user['enabled'] = 0 if user['enabled'] else 1
            return []

        # --- bandwidth profiles
        if s.startswith('SELECT * FROM bandwidth_profiles'):
            return sorted(self.profiles.values(), key=lambda x: x['download_kbps'])
        if s.startswith('SELECT id FROM bandwidth_profiles WHERE id=%s'):
            return [{'id': p[0]}] if p[0] in self.profiles else []
        if s.startswith('INSERT INTO bandwidth_profiles'):
            self._begin()
            if any(x['name'] == p[0] for x in self.profiles.values()):
                raise RuntimeError('Duplicate entry for profile name')
            pid = self.nid()
            self.profiles[pid] = {'id': pid, 'name': p[0], 'download_kbps': p[1], 'upload_kbps': p[2],
                                  'description': p[3]}
            return []

        # --- subscriber list
        if 'FROM (SELECT DISTINCT username FROM radcheck' in s:
            assert "DATE_FORMAT(CURRENT_DATE(),'%Y-%m-01')" in s.replace('%%', '%')
            assert 'FROM usage_daily' in s, 'monthly usage must come from the usage rollup'
            out = []
            for name in sorted({r['username'] for r in self.radcheck if r['username']}):
                sp = self.policies.get(name, {})
                bp = self.profiles.get(sp.get('profile_id')) or {}
                out.append({'username': name, 'profile_id': sp.get('profile_id'),
                            'monthly_quota_bytes': sp.get('monthly_quota_bytes'),
                            'quota_enabled': sp.get('quota_enabled', 0), 'suspended': sp.get('suspended', 0),
                            'suspend_reason': sp.get('suspend_reason'),
                            'profile_name': bp.get('name'), 'download_kbps': bp.get('download_kbps'),
                            'upload_kbps': bp.get('upload_kbps'), 'used_bytes': self.usage.get(name, 0)})
            return out

        # --- subscriber policies
        if s.startswith('INSERT INTO subscriber_policies(username,profile_id,monthly_quota_bytes,quota_enabled)'):
            self._begin()
            self.policy(p[0]).update(profile_id=p[1], monthly_quota_bytes=p[2], quota_enabled=p[3])
            return []
        if s.startswith('INSERT INTO subscriber_policies(username,suspended,suspend_reason)'):
            # ON DUPLICATE KEY UPDATE suspended=VALUES(suspended): set, never toggle.
            assert 'NOT suspended' not in s, 'suspension must be set explicitly, not toggled'
            self._begin()
            self.policy(p[0]).update(suspended=p[1], suspend_reason=p[2])
            return []
        if s.startswith('SELECT sp.username, sp.suspended, sp.reject_managed, sp.reject_radcheck_id'):
            assert s.endswith('FOR UPDATE'), 'policy row should be locked during sync'
            sp = self.policies.get(p[0])
            if not sp:
                return []
            bp = self.profiles.get(sp['profile_id']) or {}
            return [{'username': p[0], 'suspended': sp['suspended'], 'reject_managed': sp['reject_managed'],
                     'reject_radcheck_id': sp.get('reject_radcheck_id'),
                     'filter_radreply_id': sp.get('filter_radreply_id'),
                     'download_kbps': bp.get('download_kbps'), 'upload_kbps': bp.get('upload_kbps')}]
        if s.startswith('UPDATE subscriber_policies SET reject_managed=1, reject_radcheck_id=%s WHERE username=%s'):
            self._begin()
            self.policies[p[1]].update(reject_managed=1, reject_radcheck_id=p[0])
            return []
        if s.startswith('UPDATE subscriber_policies SET reject_managed=0, reject_radcheck_id=NULL WHERE username=%s'):
            self._begin()
            self.policies[p[0]].update(reject_managed=0, reject_radcheck_id=None)
            return []
        if s.startswith('UPDATE subscriber_policies SET filter_radreply_id=%s WHERE username=%s'):
            self._begin()
            self.policies[p[1]]['filter_radreply_id'] = p[0]
            return []
        if s.startswith("UPDATE subscriber_policies SET suspended=1, suspend_reason='quota' WHERE username=%s"):
            self._begin()
            self.policies[p[0]].update(suspended=1, suspend_reason='quota')
            return []
        if s.startswith('UPDATE subscriber_policies SET suspended=0, suspend_reason=NULL WHERE username=%s'):
            self._begin()
            self.policies[p[0]].update(suspended=0, suspend_reason=None)
            return []
        if s.startswith('SELECT suspended, suspend_reason FROM subscriber_policies WHERE username=%s'):
            assert s.endswith('FOR UPDATE'), 'enforcement must re-check under a row lock'
            sp = self.policies.get(p[0])
            return [{'suspended': sp['suspended'], 'suspend_reason': sp.get('suspend_reason')}] if sp else []
        if s.startswith('SELECT sp.username, sp.suspend_reason FROM subscriber_policies sp'):
            assert 'FROM usage_daily' in s and "sp.suspend_reason='quota'" in s
            return [{'username': n, 'suspend_reason': sp.get('suspend_reason')} for n, sp in self.policies.items()
                    if sp['suspended'] == 1 and sp.get('suspend_reason') == 'quota'
                    and (sp['quota_enabled'] == 0 or sp['monthly_quota_bytes'] is None
                         or self.usage.get(n, 0) < sp['monthly_quota_bytes'])]
        if s.startswith('SELECT sp.quota_enabled, sp.monthly_quota_bytes, COALESCE(u.used,0) used'):
            assert 'FROM usage_daily' in s
            sp = self.policies.get(p[0])
            return [{'quota_enabled': sp['quota_enabled'], 'monthly_quota_bytes': sp['monthly_quota_bytes'],
                     'used': self.usage.get(p[0], 0)}] if sp else []
        if s.startswith('SELECT acctsessionid, nasipaddress, framedipaddress FROM radacct'):
            assert 'acctstoptime IS NULL' in s
            return [{'acctsessionid': r['session_id'], 'nasipaddress': r['nas'], 'framedipaddress': r['framed']}
                    for r in self.radacct if r['username'] == p[0] and r['stopped_days_ago'] is None]
        if s.startswith('SELECT sp.username FROM subscriber_policies sp'):
            assert 'sp.suspended=0' in s
            assert 'FROM usage_daily' in s, 'quota enforcement must use the usage rollup'
            return [{'username': n} for n, sp in self.policies.items()
                    if sp['quota_enabled'] == 1 and sp['suspended'] == 0
                    and sp['monthly_quota_bytes'] is not None
                    and self.usage.get(n, 0) >= sp['monthly_quota_bytes']]

        # --- RADIUS tables
        if s.startswith('SELECT 1 FROM radcheck WHERE username=%s'):
            return [{'1': 1}] if any(r['username'] == p[0] for r in self.radcheck) else []
        if s.startswith("DELETE FROM radreply WHERE id=%s AND username=%s AND attribute='Filter-Id'"):
            self._begin()
            self.radreply = [r for r in self.radreply
                             if not (r['id'] == p[0] and r['username'] == p[1] and r['attribute'] == 'Filter-Id')]
            return []
        if s.startswith("INSERT INTO radreply(username,attribute,op,value) VALUES(%s,'Filter-Id',':=',%s)"):
            self._begin()
            rid = self.nid()
            self.radreply.append({'id': rid, 'username': p[0], 'attribute': 'Filter-Id', 'op': ':=',
                                  'value': p[1]})
            cur.lastrowid = rid
            return []
        if s.startswith("INSERT INTO radcheck(username,attribute,op,value) VALUES(%s,'Auth-Type',':=','Reject')"):
            self._begin()
            cur.lastrowid = self.add_radcheck(p[0], 'Auth-Type', 'Reject')['id']
            return []
        if s.startswith("DELETE FROM radcheck WHERE id=%s AND username=%s AND attribute='Auth-Type' AND value='Reject'"):
            self._begin()
            self.radcheck = [r for r in self.radcheck
                             if not (r['id'] == p[0] and r['username'] == p[1]
                                     and r['attribute'] == 'Auth-Type' and r['value'] == 'Reject')]
            return []
        if s.startswith("DELETE FROM radcheck WHERE username=%s AND attribute='Auth-Type' AND value='Reject'"):
            # Legacy fallback (no reject_radcheck_id recorded): ORDER BY id DESC LIMIT 1
            self._begin()
            matches = self.rejects(p[0])
            if matches:
                self.radcheck.remove(max(matches, key=lambda r: r['id']))
            return []

        raise AssertionError(f'Unexpected SQL in FakeDB: {s}')


class FakeCursor:
    def __init__(self, db):
        self.db = db
        self._rows = []
        self.lastrowid = None

    def execute(self, query, params=None):
        if params is not None:
            # Same behaviour as MySQLdb: raises ValueError on a stray '%Y' etc.
            query % tuple("'x'" for _ in params)
        elif '%%' in query:
            raise AssertionError("'%%' sent without params would reach MySQL literally")
        sql = ' '.join(query.split())
        params = tuple(params or ())
        self.db.statements.append((sql, params))
        if self.db.fail_on and self.db.fail_on in sql:
            raise RuntimeError('simulated DB failure')
        self._rows = self.db.dispatch(sql, params, self)

    def fetchall(self):
        return [dict(r) for r in self._rows]

    def close(self):
        pass


class FakeConnection:
    def __init__(self, db):
        self.db = db

    def cursor(self):
        return FakeCursor(self.db)

    def commit(self):
        self.db.commit()

    def rollback(self):
        self.db.rollback()
