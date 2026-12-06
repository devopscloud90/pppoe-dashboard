#!/bin/bash
# Phase 1 hardening, take 2. Passwords are embedded (no CRLF file parsing).
set -euo pipefail
umask 077

NEW_ADMIN='c1SWYJF0uZQ2TihUXMdPjVoR'
NEW_DASH='AyNXYq40acTPCKH5sWlhb8DV'
NEW_REMOTE='3GFqoNdP9bl2mpCkTEvxK5DQ'

echo "== 1/6 rotate radiusadmin"
echo "radiusadmin:$NEW_ADMIN" | chpasswd

echo "== 2/6 rotate MySQL app users"
mysql <<SQL
ALTER USER 'radius_dashboard'@'127.0.0.1' IDENTIFIED BY '$NEW_DASH';
ALTER USER 'radius_remote'@'192.168.99.1' IDENTIFIED BY '$NEW_REMOTE';
FLUSH PRIVILEGES;
SQL

echo "== 3/6 update app .env and restart"
sed -i "s|^DB_PASSWORD=.*|DB_PASSWORD=$NEW_DASH|" /opt/pppoe-dashboard/.env
chown pppoedash:pppoedash /opt/pppoe-dashboard/.env
systemctl restart pppoe-dashboard
sleep 3
curl -fsS http://127.0.0.1:8080/healthz; echo

echo "== 4/6 restrict deployment key to the workstation"
sed -i 's|^\(ssh-ed25519.*kiro-deploy.*\)$|from="192.168.99.1" \1|' /home/radiusadmin/.ssh/authorized_keys
grep kiro-deploy /home/radiusadmin/.ssh/authorized_keys | cut -c1-60

echo "== 5/6 backup recovery test"
mysql -e "DROP DATABASE IF EXISTS radius_restore_test; CREATE DATABASE radius_restore_test"
mysql radius_restore_test < /root/radius-backup-20261206-100823.sql
mysql -N -e "SELECT 'live', COUNT(*) FROM radius.radacct UNION ALL SELECT 'restored', COUNT(*) FROM radius_restore_test.radacct"
mysql -N -e "SELECT 'live', COUNT(*) FROM radius.dashboard_users UNION ALL SELECT 'restored', COUNT(*) FROM radius_restore_test.dashboard_users"
mysql -e "DROP DATABASE radius_restore_test"
echo "   restore test OK"

echo "== 6/6 cleanup and sshd posture"
rm -f /tmp/newpws
sshd -T 2>/dev/null | grep -E "^(permitrootlogin|passwordauthentication|maxauthtries)"
echo "HARDENING2-DONE"

