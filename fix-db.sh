#!/bin/bash
set -e
echo "Setting radius_dashboard MySQL password and syncing .env"
mysql <<SQL
ALTER USER 'radius_dashboard'@'127.0.0.1' IDENTIFIED BY 'AyNXYq40acTPCKH5sWlhb8DV';
ALTER USER 'radius_remote'@'192.168.99.1' IDENTIFIED BY '3GFqoNdP9bl2mpCkTEvxK5DQ';
FLUSH PRIVILEGES;
SQL
sed -i 's|^DB_PASSWORD=.*|DB_PASSWORD=AyNXYq40acTPCKH5sWlhb8DV|' /opt/pppoe-dashboard/.env
chown pppoedash:pppoedash /opt/pppoe-dashboard/.env
systemctl restart pppoe-dashboard
sleep 3
curl -fsS http://127.0.0.1:8080/healthz && echo && echo FIX-OK