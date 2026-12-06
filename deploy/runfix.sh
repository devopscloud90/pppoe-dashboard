#!/bin/bash
set -e
echo "== collations before"
mysql -N radius < /tmp/collation_check.sql
echo "== converting"
mysql radius < /tmp/collation_fix.sql
echo "== collations after"
mysql -N radius < /tmp/collation_check.sql
echo "== restart rollup"
systemctl start pppoe-usage-rollup.service && echo ROLLUP-OK
systemctl is-active pppoe-usage-rollup.timer
echo "== usage rows"
mysql -N radius -e "SELECT COUNT(*) FROM usage_daily"
echo "== health"
curl -fsS http://127.0.0.1:8080/healthz; echo
curl -sk -o /dev/null -w "https home: %{http_code}\n" https://192.168.99.20/
curl -sk -o /dev/null -w "https login: %{http_code}\n" https://192.168.99.20/login
