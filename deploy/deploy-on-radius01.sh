#!/usr/bin/env bash
# AZ Network Services — PPPoE dashboard deployment for radius01.
#
# Safe to re-run: every step is idempotent (fresh install or in-place upgrade).
# Run as root:  sudo bash deploy-on-radius01.sh
#
# What it does:
#   1. system packages (python, nginx, build deps)
#   2. 'pppoedash' system user
#   3. code: git clone (first run) or git pull (upgrades) into /opt/pppoe-dashboard
#   4. python venv + requirements
#   5. .env (created once, preserved on upgrades)
#   6. schemas: auth, quota, usage rollup, upgrade v2/v3/v4
#   7. least-privilege DB grants for 'radius_dashboard'@'127.0.0.1' (incl. usage tables)
#   8. systemd: dashboard + per-minute usage rollup timer
#   9. nginx HTTPS with self-signed cert, COOKIE_SECURE=true
#  10. interactive admin bootstrap (skipped if an admin already exists)
#  11. health check
set -euo pipefail

REPO_URL="https://github.com/devopscloud90/pppoe-dashboard.git"
APP_DIR="/opt/pppoe-dashboard"
DB_NAME="radius"
APP_DB_USER="radius_dashboard"

[ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo bash $0"; exit 1; }

echo "== 1/11 system packages"
apt-get update -qq
apt-get install -y -qq python3-venv python3-dev default-libmysqlclient-dev build-essential \
                        pkg-config git nginx openssl mysql-client >/dev/null

echo "== 2/11 service user"
id -u pppoedash >/dev/null 2>&1 || useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin pppoedash
mkdir -p "$APP_DIR"

echo "== 3/11 application code"
if [ -d "$APP_DIR/.git" ]; then
  git -C "$APP_DIR" pull --ff-only
else
  rm -rf "$APP_DIR.tmp"
  git clone "$REPO_URL" "$APP_DIR.tmp"
  # preserve a previous .env when moving a fresh clone into place
  [ -f "$APP_DIR/.env" ] && cp "$APP_DIR/.env" "$APP_DIR.tmp/.env" || true
  rm -rf "$APP_DIR" && mv "$APP_DIR.tmp" "$APP_DIR"
fi
cd "$APP_DIR"

echo "== 4/11 python environment"
[ -d venv ] || sudo -u pppoedash python3 -m venv venv
sudo -u pppoedash venv/bin/pip install -q --upgrade pip
sudo -u pppoedash venv/bin/pip install -q -r requirements.txt

echo "== 5/11 configuration"
if [ ! -f .env ]; then
  cp .env.example .env
  SECRET=$(openssl rand -hex 32)
  DBPASS=$(openssl rand -base64 24 | tr -d '/+=' | cut -c1-24)
  sed -i "s|^SECRET_KEY=.*|SECRET_KEY=$SECRET|" .env
  sed -i "s|^DB_PASSWORD=.*|DB_PASSWORD=$DBPASS|" .env
  sed -i "s|^COOKIE_SECURE=.*|COOKIE_SECURE=true|" .env   # nginx terminates HTTPS
  NEW_DBPASS=1
else
  NEW_DBPASS=0
fi
chown pppoedash:pppoedash .env && chmod 600 .env

read -rsp "MySQL root password (for schemas and grants): " MYSQL_ROOT; echo
MYSQL="mysql -u root -p$MYSQL_ROOT"

echo "== 6/11 schemas (auth, quota, usage, upgrades v2-v4)"
$MYSQL "$DB_NAME" < schema_auth.sql
$MYSQL "$DB_NAME" < schema_quota.sql
$MYSQL "$DB_NAME" < schema_usage.sql
$MYSQL "$DB_NAME" < schema_upgrade_v2.sql 2>/dev/null || \
  $MYSQL "$DB_NAME" < schema_upgrade_v2.sql   # duplicate-index warnings are fine
$MYSQL "$DB_NAME" < schema_upgrade_v3.sql
$MYSQL "$DB_NAME" < schema_upgrade_v4.sql

echo "== 7/11 database grants"
if [ "${NEW_DBPASS:-0}" = "1" ]; then
  DBPASS=$(grep '^DB_PASSWORD=' .env | cut -d= -f2)
  $MYSQL <<SQL
CREATE USER IF NOT EXISTS '$APP_DB_USER'@'127.0.0.1' IDENTIFIED BY '$DBPASS';
ALTER USER '$APP_DB_USER'@'127.0.0.1' IDENTIFIED BY '$DBPASS';
GRANT SELECT ON $DB_NAME.radacct        TO '$APP_DB_USER'@'127.0.0.1';
GRANT SELECT ON $DB_NAME.radpostauth    TO '$APP_DB_USER'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE ON $DB_NAME.dashboard_users TO '$APP_DB_USER'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON $DB_NAME.bandwidth_profiles  TO '$APP_DB_USER'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON $DB_NAME.subscriber_policies TO '$APP_DB_USER'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON $DB_NAME.radreply  TO '$APP_DB_USER'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON $DB_NAME.radcheck  TO '$APP_DB_USER'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON $DB_NAME.usage_daily    TO '$APP_DB_USER'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON $DB_NAME.usage_progress TO '$APP_DB_USER'@'127.0.0.1';
FLUSH PRIVILEGES;
SQL
else
  echo "   .env kept: grants assumed to exist already (run once with a fresh .env to (re)create)."
fi

echo "== 8/11 systemd units"
install -m 644 deploy/pppoe-dashboard.service      /etc/systemd/system/
install -m 644 deploy/pppoe-usage-rollup.service    /etc/systemd/system/
install -m 644 deploy/pppoe-usage-rollup.timer      /etc/systemd/system/
chown -R pppoedash:pppoedash "$APP_DIR"
systemctl daemon-reload
systemctl enable --now pppoe-usage-rollup.timer
systemctl restart pppoe-dashboard
systemctl restart pppoe-usage-rollup.timer

echo "== 9/11 nginx (HTTPS, self-signed)"
[ -f /etc/ssl/certs/pppoe-dashboard.crt ] || openssl req -x509 -nodes -days 825 -newkey rsa:2048 \
  -keyout /etc/ssl/private/pppoe-dashboard.key \
  -out    /etc/ssl/certs/pppoe-dashboard.crt \
  -subj "/CN=radius01" \
  -addext "subjectAltName=IP:192.168.99.20,DNS:radius01"
chmod 600 /etc/ssl/private/pppoe-dashboard.key
install -m 644 deploy/nginx.conf /etc/nginx/sites-available/pppoe-dashboard
ln -sf /etc/nginx/sites-available/pppoe-dashboard /etc/nginx/sites-enabled/pppoe-dashboard
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl reload nginx

echo "== 10/11 admin account"
ADMINS=$($MYSQL -N -B -e "SELECT COUNT(*) FROM $DB_NAME.dashboard_users WHERE role='admin' AND enabled=1")
if [ "$ADMINS" = "0" ]; then
  sudo -u pppoedash venv/bin/python create_admin.py
else
  echo "   $ADMINS enabled admin(s) already exist; skipping."
fi
systemctl restart pppoe-dashboard

echo "== 11/11 health check"
sleep 2
if curl -fsS http://127.0.0.1:8080/healthz; then
  echo; echo "Deployment complete. Dashboard: https://192.168.99.20/"
else
  echo "Health check FAILED — inspect: journalctl -u pppoe-dashboard -n 50"; exit 1
fi
