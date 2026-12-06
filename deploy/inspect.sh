#!/bin/bash
echo "=== app version markers"
grep -c "rollup-usage" /opt/pppoe-dashboard/app.py 2>/dev/null || echo "no rollup command in app.py"
md5sum /opt/pppoe-dashboard/app.py | cut -c1-12
echo "=== DB tables"
mysql -N radius -e "SHOW TABLES"
echo "=== columns"
mysql -N radius -e "SHOW COLUMNS FROM subscriber_policies" | awk '{print $1}'
echo "=== usage tables rows"
mysql -N radius -e "SELECT COUNT(*) FROM usage_daily" 2>/dev/null || echo "no usage_daily"
mysql -N radius -e "SELECT COUNT(*) FROM usage_progress" 2>/dev/null || echo "no usage_progress"
echo "=== systemd"
systemctl list-unit-files --no-legend | grep -i pppoe
systemctl is-active pppoe-dashboard
echo "=== app health"
curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8080/healthz
echo
curl -sk -o /dev/null -w "%{http_code}" https://192.168.99.20/ 2>/dev/null || true
echo
echo "=== admin count"
mysql -N radius -e "SELECT COUNT(*) FROM dashboard_users WHERE role='admin' AND enabled=1"
echo "=== db user"
mysql -N -e "SELECT user,host FROM mysql.user WHERE user LIKE 'radius%'"
