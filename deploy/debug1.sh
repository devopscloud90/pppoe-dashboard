#!/bin/bash
grep ^DB_PASSWORD /opt/pppoe-dashboard/.env | cut -c1-16
systemctl is-active pppoe-dashboard
journalctl -u pppoe-dashboard -n 10 --no-pager | tail -8
