#!/bin/bash
echo "app health:"; curl -fsS http://127.0.0.1:8080/healthz; echo
echo "deploy key line:"; grep kiro-deploy /home/radiusadmin/.ssh/authorized_keys | cut -c1-60
echo "tmp newpws removed:"; ls /tmp/newpws 2>/dev/null || echo yes
echo "restore test db gone:"; mysql -N -e "SHOW DATABASES LIKE 'radius_restore_test'" | wc -l
echo "sshd:"; sshd -T 2>/dev/null | grep -E "^(permitrootlogin|passwordauthentication|maxauthtries)"
echo "radiusadmin pw age:"; chage -l radiusadmin | head -1
