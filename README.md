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
mysql -u root -p radius < /opt/pppoe-dashboard/schema_upgrade_v2.sql   # ignore "duplicate key name" if an index exists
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

Note: usage is attributed to the session start date (calendar month). This is fine for monitoring, but don't treat it as billing-grade accounting.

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
