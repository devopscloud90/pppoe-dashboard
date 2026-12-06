#!/bin/bash
# Phase 1 security hardening on radius01. Run as root.
set -euo pipefail
umask 077

NEW_ADMIN=$(grep '^radiusadmin=' /tmp/newpws | cut -d= -f2-)
NEW_DASH=$(grep '^mysql_radius_dashboard=' /tmp/newpws | cut -d= -f2-)
NEW_REMOTE=$(grep '^mysql_radius_remote=' /tmp/newpws | cut -d= -f2-)

echo "== 1/6 rotate radiusadmin password"
echo "radiusadmin:$NEW_ADMIN" | chpasswd

echo "== 2/6 rotate MySQL app passwords"
mysql <<SQL
ALTER USER 'radius_dashboard'@'127.0.0.1' IDENTIFIED BY '$NEW_DASH';
ALTER USER 'radius_remote'@'192.168.99.1'   IDENTIFIED BY '$NEW_REMOTE';
FLUSH PRIVILEGES;
SQL
sed -i "s|^DB_PASSWORD=.*|DB_PASSWORD=$NEW_DASH|" /opt/pppoe-dashboard/.env
chown pppoedash:pppoedash /opt/pppoe-dashboard/.env
systemctl restart pppoe-dashboard
sleep 2
curl -fsS http://127.0.0.1:8080/healthz; echo

echo "== 3/6 restrict deployment key to the management workstation"
KEYLINE="from=\"192.168.99.1\" $(grep kiro-deploy /home/radiusadmin/.ssh/authorized_keys)"
grep -q '^from="192.168.99.1".*kiro-deploy' /home/radiusadmin/.ssh/authorized_keys || \
  sed -i "s|^ssh-ed25519.*kiro-deploy.*$|$KEYLINE|" /home/radiusadmin/.ssh/authorized_keys
grep kiro-deploy /home/radiusadmin/.ssh/authorized_keys

echo "== 4/6 backup recovery test"
mysql -e "DROP DATABASE IF EXISTS radius_restore_test; CREATE DATABASE radius_restore_test"
mysql radius_restore_test < /root/radius-backup-20261206-100823.sql
echo "   table counts in restored copy:"
for t in radacct radcheck radreply dashboard_users subscriber_policies; do
  printf "   %-20s %s\n" "$t" "$(mysql -N radius_restore_test -e "SELECT COUNT(*) FROM $t")"
done
echo "   live vs restored radacct:"
mysql -N -e "SELECT 'live', COUNT(*) FROM radius.radacct UNION ALL SELECT 'restored', COUNT(*) FROM radius_restore_test.radacct"
mysql -e "DROP DATABASE radius_restore_test"
echo "   restore test OK, scratch database dropped"

echo "== 5/6 sshd hardening check"
sshd -T 2>/dev/null | grep -E "^(permitrootlogin|passwordauthentication|maxauthtries)" || true

echo "== 6/6 cleanup"
rm -f /tmp/newpws
echo "HARDENING-DONE"
