# PPPoE FreeRADIUS Dashboard

Flask dashboard for FreeRADIUS MySQL accounting (`radacct`, `radpostauth`) with login, roles, bandwidth profiles and monthly quotas.

## 1. Create a least-privilege database user

```sql
CREATE USER 'radius_dashboard'@'127.0.0.1' IDENTIFIED BY 'USE-A-NEW-STRONG-PASSWORD';
GRANT SELECT ON radius.radacct TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT ON radius.radpostauth TO 'radius_dashboard'@'127.0.0.1';
FLUSH PRIVILEGES;
```

## 2. Install on radius01

```bash
sudo apt update
sudo apt install -y python3-venv python3-dev default-libmysqlclient-dev build-essential pkg-config nginx
sudo useradd --system --home /opt/pppoe-dashboard --shell /usr/sbin/nologin pppoedash
sudo mkdir -p /opt/pppoe-dashboard
sudo cp -a . /opt/pppoe-dashboard/
sudo chown -R pppoedash:pppoedash /opt/pppoe-dashboard
sudo -u pppoedash python3 -m venv /opt/pppoe-dashboard/venv
sudo -u pppoedash /opt/pppoe-dashboard/venv/bin/pip install -r /opt/pppoe-dashboard/requirements.txt
sudo cp /opt/pppoe-dashboard/.env.example /opt/pppoe-dashboard/.env
sudo chmod 600 /opt/pppoe-dashboard/.env
sudo nano /opt/pppoe-dashboard/.env
```

## 3. Start with systemd

```bash
sudo cp /opt/pppoe-dashboard/deploy/pppoe-dashboard.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pppoe-dashboard
curl http://127.0.0.1:8080/healthz
```

## 4. Optional Nginx reverse proxy

```bash
sudo cp /opt/pppoe-dashboard/deploy/nginx.conf /etc/nginx/sites-available/pppoe-dashboard
sudo ln -s /etc/nginx/sites-available/pppoe-dashboard /etc/nginx/sites-enabled/pppoe-dashboard
sudo nginx -t
sudo systemctl reload nginx
```

Open `http://192.168.99.20/` from the management network.

## API

- `GET /` — public company homepage (AZ Network Services branding, no login required)
- `GET /dashboard` — the dashboard (login required; `/` used to be the dashboard)
- `GET /healthz`
- `GET /api/dashboard`
- `GET /api/users/sqltest/usage?days=30`

## Accounting timing

The page refreshes every 5 seconds, but data changes when VyOS sends RADIUS interim updates. A 60-second `accounting-interim-interval` is practical for this lab.

# Authentication and roles

The application now requires login. Passwords are stored as Werkzeug PBKDF2 hashes, never plaintext.

Roles:
- `viewer`: dashboard and usage APIs.
- `operator`: monitoring plus subscriber policy management (profile, quota, suspend/unsuspend).
- `admin`: everything operators can do, plus bandwidth profile creation, quota enforcement, and dashboard user management.

## Upgrade database grants

The application DB user now needs access to the local dashboard authentication table as well as read-only RADIUS accounting data:

```sql
GRANT SELECT ON radius.radacct TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT ON radius.radpostauth TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE ON radius.dashboard_users TO 'radius_dashboard'@'127.0.0.1';
FLUSH PRIVILEGES;
```

## Initialize authentication

After copying the upgraded application and configuring `.env`:

```bash
mysql -u root -p radius < /opt/pppoe-dashboard/schema_auth.sql
sudo -u pppoedash /opt/pppoe-dashboard/venv/bin/python /opt/pppoe-dashboard/create_admin.py
sudo systemctl restart pppoe-dashboard
```

Generate `SECRET_KEY` with:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

For plain HTTP on the isolated lab management network leave `COOKIE_SECURE=false`. Once Nginx is configured with HTTPS, set `COOKIE_SECURE=true`.

# Quotas and bandwidth profiles

Import `schema_quota.sql`, then grant the application managed write access:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.bandwidth_profiles TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.subscriber_policies TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.radreply TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.radcheck TO 'radius_dashboard'@'127.0.0.1';
FLUSH PRIVILEGES;
```

Bandwidth profiles are written as `Filter-Id := download_kbps/upload_kbps`. Ensure VyOS PPPoE RADIUS rate limiting is configured to consume `Filter-Id`. Profile and suspension changes apply on the next PPPoE authentication. Quota enforcement is calendar-month based and is run explicitly from the admin UI; automate it later with a protected CLI/job before treating it as billing enforcement.

# Security & reliability upgrade (v2)

Changes in this release:

- `SECRET_KEY` is now **required**; the app refuses to start without it.
- All POST forms are CSRF-protected (session token, `csrf_token()` in templates).
- `?next=` after login only accepts local paths (no open redirect).
- The user's role and enabled flag are re-checked against the database on every request.
- Admins cannot demote/disable themselves or remove the last enabled admin.
- Failed logins are throttled (`LOGIN_MAX_ATTEMPTS` per `LOGIN_WINDOW_SECONDS`, per IP+username, per worker).
- `/healthz` no longer exposes database error text.
- Gunicorn binds to `127.0.0.1:8080`; access is through Nginx, which now terminates HTTPS.
- Subscriber policy changes and RADIUS `radreply`/`radcheck` updates happen in a single transaction.
- Only the dashboard's own `Auth-Type := Reject` row is removed on unsuspend (`reject_managed` column); manual rejects are preserved.
- Quota enforcement skips already-suspended subscribers.
- Numeric inputs are validated; bad input shows an error instead of HTTP 500.
- 404/405 responses are no longer turned into 500s.

## Upgrade steps

```bash
mysql -u root -p radius < /opt/pppoe-dashboard/schema_upgrade_v2.sql   # safe to re-run
sudo cp /opt/pppoe-dashboard/deploy/pppoe-dashboard.service /etc/systemd/system/
sudo systemctl daemon-reload
```

Create a certificate (self-signed is fine for the lab). The subjectAltName entry lets browsers match it whether you open the dashboard by IP or by hostname:

```bash
sudo openssl req -x509 -nodes -days 825 -newkey rsa:2048 \
  -keyout /etc/ssl/private/pppoe-dashboard.key \
  -out /etc/ssl/certs/pppoe-dashboard.crt \
  -subj "/CN=radius01" \
  -addext "subjectAltName=IP:192.168.99.20,DNS:radius01"
sudo chmod 600 /etc/ssl/private/pppoe-dashboard.key
sudo cp /opt/pppoe-dashboard/deploy/nginx.conf /etc/nginx/sites-available/pppoe-dashboard
sudo nginx -t && sudo systemctl reload nginx
```

Then set `COOKIE_SECURE=true` in `.env` and restart: `sudo systemctl restart pppoe-dashboard`.
Health check is now local only: `curl http://127.0.0.1:8080/healthz`.

Full grant set required by the application user:

```sql
GRANT SELECT ON radius.radacct TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT ON radius.radpostauth TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE ON radius.dashboard_users TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.bandwidth_profiles TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.subscriber_policies TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.radreply TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.radcheck TO 'radius_dashboard'@'127.0.0.1';
FLUSH PRIVILEGES;
```

# Accurate quota accounting (usage rollup)

`radacct` only stores running totals per session. Before this change, monthly quotas and "today's" traffic
were summed by **session start date**, so an always-on PPPoE session that started last month counted nothing
toward this month's quota.

Now a small job, `flask rollup-usage`, runs every minute. It remembers the counters it last saw for each
session (`usage_progress`) and adds only the growth to `usage_daily`, on the day the NAS reported it.
Monthly quotas, quota enforcement, "Today's upload/download" and `/api/users/<name>/usage` all read
`usage_daily`.

Install:

```bash
mysql -u root -p radius < /opt/pppoe-dashboard/schema_usage.sql   # safe to re-run; seeds history once
```

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.usage_daily TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.usage_progress TO 'radius_dashboard'@'127.0.0.1';
FLUSH PRIVILEGES;
```

```bash
sudo cp /opt/pppoe-dashboard/deploy/pppoe-usage-rollup.service /opt/pppoe-dashboard/deploy/pppoe-usage-rollup.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pppoe-usage-rollup.timer
sudo systemctl start pppoe-usage-rollup.service && journalctl -u pppoe-usage-rollup -n 5
```

Notes:
- **The timer is required.** Without it, "this month" and "today" stop increasing.
- Figures lag by up to the rollup interval plus the NAS `accounting-interim-interval` (about 1–2 minutes with the defaults).
- History from before the upgrade is loaded once by session start date (same as the old behaviour); everything
  after is counted on the day it was transferred.
- `USAGE_LOOKBACK_DAYS` (default 7) sets how long closed sessions are re-checked for late Stop records. If the
  rollup is stopped for longer than this, traffic of sessions that ended in the meantime is not counted.
- Only one rollup runs at a time (MySQL `GET_LOCK`), and each run is a single transaction.
- The all-time totals on the dashboard still come from `radacct`.

# Automatic quota enforcement

The rollup timer now also runs `flask enforce-quotas` every minute, right after `rollup-usage`
(only if the rollup succeeded). For every subscriber with **Enforce** ticked:

- reaching the monthly quota → suspended automatically (`suspend_reason='quota'`, shown as "Suspended (quota)");
- back under quota (the 1st of the month, quota raised) or Enforce turned off → **restored automatically**.

Suspensions made with the Suspend button (`suspend_reason='manual'`) are never lifted automatically.
Unsuspending a subscriber who is still over quota shows a warning: they'll be suspended again within a minute
unless you raise the quota or turn off Enforce. The "Enforce exceeded quotas now" button runs the same logic.

Upgrade:

```bash
mysql -u root -p radius < /opt/pppoe-dashboard/schema_upgrade_v4.sql   # existing suspensions become 'manual'
sudo cp /opt/pppoe-dashboard/deploy/pppoe-usage-rollup.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl restart pppoe-dashboard
```

## Optional: disconnect sessions immediately (RADIUS Disconnect-Request, RFC 5176)

Without this, a suspended subscriber stays online until their session drops, and is rejected when they
reconnect. To cut them off immediately, the dashboard can send a Disconnect-Request to the NAS for each
active session, using `radclient`:

```bash
sudo apt install -y freeradius-utils           # provides /usr/bin/radclient
echo -n 'YOUR-DYNAMIC-AUTH-SECRET' | sudo tee /opt/pppoe-dashboard/coa_secret >/dev/null
sudo chown pppoedash:pppoedash /opt/pppoe-dashboard/coa_secret && sudo chmod 600 /opt/pppoe-dashboard/coa_secret
```

Add to `.env`, then restart `pppoe-dashboard`:

```
COA_SECRET_FILE=/opt/pppoe-dashboard/coa_secret
COA_PORT=3799
```

On VyOS, allow dynamic authorization from radius01 with the same secret. On VyOS 1.4 this is roughly:
`set service pppoe-server authentication radius dynamic-author server 192.168.99.20`, `... dynamic-author port 3799`,
`... dynamic-author key YOUR-DYNAMIC-AUTH-SECRET`. Check the docs for your VyOS version.

- The secret is passed to radclient with `-S <file>`, so it never shows in the process list.
- Disconnects are best effort: a NAS that doesn't answer is logged (`journalctl -u pppoe-usage-rollup`), and the
  suspension stays in place either way.
- Manual suspensions disconnect too.
- Test from radius01:
  `echo 'User-Name = "sqltest"' | radclient -x -S /opt/pppoe-dashboard/coa_secret 192.168.99.1:3799 disconnect`

# RADIUS row ownership upgrade (v3)

- The dashboard now records the exact `radcheck` (Reject) and `radreply` (Filter-Id) rows it creates
  (`subscriber_policies.reject_radcheck_id` / `filter_radreply_id`) and only ever deletes those rows.
  Manually added `Auth-Type := Reject` and `Filter-Id` rows are never touched, whatever order they were added in.
- Suspend/Unsuspend sends the desired state (`suspended=1|0`) instead of toggling, so a double-click,
  a resubmitted form or a stale second tab can't reverse the action.
- The "Dashboard" button on the Users and Subscribers pages goes to `/dashboard`.
- Login redirects keep the query string; non-API 500 errors show an HTML page; changing the role of an
  unknown user returns 404.
- `schema_upgrade_v2.sql` and `schema_upgrade_v3.sql` are idempotent (safe to re-run, MySQL and MariaDB).

Upgrade an existing database (fresh installs get the columns from `schema_quota.sql`):

```bash
mysql -u root -p radius < /opt/pppoe-dashboard/schema_upgrade_v2.sql
mysql -u root -p radius < /opt/pppoe-dashboard/schema_upgrade_v3.sql
sudo systemctl restart pppoe-dashboard
```

v3 backfills the new columns from existing rows. Suspensions it can't match fall back to the old
"remove the newest Reject row" behaviour on unsuspend.

## Running the tests

The tests use an in-memory fake database (`tests/fakedb.py`), so no MySQL server or mysqlclient build is needed.

```bash
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
pytest -q
```

The same tests run automatically on GitHub Actions (`.github/workflows/tests.yml`) for every push to `main`/`master` and every pull request, on Python 3.11 and 3.12. A JUnit report is attached to each run as an artifact.

# Running the dashboard from a workstation (remote database)

The database runs on `192.168.99.20` (radius01). To run the dashboard from another
machine on the management network (e.g. `192.168.99.1`), create a grant for that
client and copy `.env` with `DB_HOST=192.168.99.20`:

```sql
-- On radius01, as MySQL root. Grant the same rights as the 127.0.0.1 user,
-- but for the workstation's address (or the whole subnet with '192.168.99.%').
CREATE USER 'radius_dashboard'@'192.168.99.1' IDENTIFIED BY 'USE-A-NEW-STRONG-PASSWORD';
GRANT SELECT ON radius.radacct TO 'radius_dashboard'@'192.168.99.1';
GRANT SELECT ON radius.radpostauth TO 'radius_dashboard'@'192.168.99.1';
GRANT SELECT, INSERT, UPDATE ON radius.dashboard_users TO 'radius_dashboard'@'192.168.99.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.bandwidth_profiles TO 'radius_dashboard'@'192.168.99.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.subscriber_policies TO 'radius_dashboard'@'192.168.99.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.radreply TO 'radius_dashboard'@'192.168.99.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.radcheck TO 'radius_dashboard'@'192.168.99.1';
FLUSH PRIVILEGES;
```

MySQL must also be listening on the management interface (`bind-address` in
`/etc/mysql/…/mysqld.cnf` must not be `127.0.0.1` only; port 3306 must be allowed
by any host firewall on radius01). Set `DB_HOST=192.168.99.20` and the matching
`DB_PASSWORD` in the workstation's `.env`, then start the app with
`python app.py` (it binds to `127.0.0.1:8080`).
