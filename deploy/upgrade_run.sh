#!/bin/bash
# One-shot upgrade of the existing /opt/pppoe-dashboard install.
# Runs as root. Keeps: .env, venv. Replaces: code. Then: schemas, grants, units, restart.
set -euo pipefail
APP=/opt/pppoe-dashboard
TS=$(date +%Y%m%d-%H%M%S)

echo "== 1/9 backup"
mysqldump radius > /root/radius-backup-$TS.sql
cp -a $APP $APP.backup-$TS
echo "   backup: /root/radius-backup-$TS.sql and $APP.backup-$TS"

echo "== 2/9 code"
cd $APP
tar -xzf /tmp/deploy.tar.gz
# ensure nothing stale from the old layout lingers in code dirs
rm -rf __pycache__ .cache .vscode app.py.backup-*
chown -R pppoedash:pppoedash $APP
chmod 600 $APP/.env
grep -q '^COOKIE_SECURE=true' $APP/.env || sed -i 's/^COOKIE_SECURE=.*/COOKIE_SECURE=true/' $APP/.env

echo "== 3/9 python deps"
sudo -u pppoedash $APP/venv/bin/pip install -q -r $APP/requirements.txt

echo "== 4/9 schemas"
mysql radius < $APP/schema_auth.sql
mysql radius < $APP/schema_quota.sql
mysql radius < $APP/schema_usage.sql
for s in schema_upgrade_v2.sql schema_upgrade_v3.sql schema_upgrade_v4.sql; do
  out=$(mysql radius < $APP/$s 2>&1 || true)
  echo "$out" | grep -v -e "Duplicate key name" -e "Duplicate column name" -e "^$" -e "^Warning" || true
done
echo "   subscriber_policies columns now:"
mysql -N radius -e "SHOW COLUMNS FROM subscriber_policies" | awk '{print "   " $1}'

echo "== 5/9 grants"
mysql <<'SQL'
GRANT SELECT, INSERT, UPDATE ON radius.dashboard_users TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.bandwidth_profiles  TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.subscriber_policies TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.radreply  TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.radcheck  TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.usage_daily    TO 'radius_dashboard'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON radius.usage_progress TO 'radius_dashboard'@'127.0.0.1';
FLUSH PRIVILEGES;
SQL

echo "== 6/9 systemd units"
install -m 644 $APP/deploy/pppoe-dashboard.service   /etc/systemd/system/
install -m 644 $APP/deploy/pppoe-usage-rollup.service /etc/systemd/system/
install -m 644 $APP/deploy/pppoe-usage-rollup.timer   /etc/systemd/system/
systemctl daemon-reload

echo "== 7/9 restart services"
systemctl restart pppoe-dashboard
systemctl enable --now pppoe-usage-rollup.timer
systemctl start pppoe-usage-rollup.service
sleep 3
systemctl is-active pppoe-dashboard
systemctl is-active pppoe-usage-rollup.timer

echo "== 8/9 health"
curl -fsS http://127.0.0.1:8080/healthz
echo
curl -sk -o /dev/null -w "https home: %{http_code}\n" https://192.168.99.20/
curl -sk -o /dev/null -w "https login: %{http_code}\n" https://192.168.99.20/login

echo "== 9/9 rollup check"
mysql -N radius -e "SELECT COUNT(*) AS usage_daily_rows FROM usage_daily"
journalctl -u pppoe-usage-rollup.service -n 5 --no-pager | tail -5
echo "DONE"
