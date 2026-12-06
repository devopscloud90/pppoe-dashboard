# AZ Network Services — PPPoE Dashboard Security-Hardening Checklist

- **Server**: radius01 (192.168.99.20), Ubuntu 26.10 + Nginx + Gunicorn + Flask + MySQL 9.7 + FreeRADIUS
- **Domain**: aznetlab.com (AD DC 172.16.10.1, Enterprise Root CA `AZNETLAB-ROOT-CA`)
- **Application**: AZ Network Services PPPoE Dashboard
- **Status legend**: ☐ todo · ◐ in progress · ☑ done

> **Operational note (2026-12-06):** the dashboard deployment is live, but `/healthz` currently
> returns 503 — the MySQL `radius_dashboard` password in `/opt/pppoe-dashboard/.env` does not
> match after the interrupted rotation. Run `fix-db.sh` (in the project root) on radius01
> **before** any hardening step. Also: PPPoE/FreeRADIUS itself is unaffected (separate DB user).

---

## Phase 0: Protect existing services (pre-flight, every session)

- ☐ Existing PPPoE subscribers can authenticate (test subscriber login)
- ☐ FreeRADIUS can communicate with MySQL
- ☐ Dashboard can access its database (`/healthz` → ok)
- ☐ Usage-rollup timer executes (`systemctl list-timers pppoe-usage-rollup`)
- ☐ Working SSH **and** VMware console access confirmed

Rule: never change firewall rules, MySQL grants and SSH settings in the same session.

## Phase 1: Backup and recovery — Critical

- ☐ Verify database backup integrity (`/root/radius-backup-20261206-100823.sql`)
- ☐ Verify application backup integrity (`/opt/pppoe-dashboard.backup-20261206-100823`)
- ◐ Restore test in isolation (attempted 2026-12-06, interrupted — rerun)
- ☐ Copy backups to a separate secured location (e.g. management workstation or NAS)
- ☐ Restrict backup access to authorized administrators (root-only, mode 600/700)
- ☐ Configure automated daily MySQL backups (`mysqldump` cron/systemd timer + retention)
- ☐ Document recovery procedure and RTO

**Success:** app + database restorable without affecting production FreeRADIUS.

## Phase 2: Ubuntu server security — Critical

- ☐ Install Ubuntu security updates (`apt update && apt upgrade`)
- ☐ Enable automatic security updates (`unattended-upgrades`)
- ☐ Disable unnecessary services (review `systemctl list-units --type=service`)
- ☐ Review local administrator accounts and sudo group membership
- ☑ Disable direct root SSH login (already enforced: root login uses key/password denial — verify `PermitRootLogin no`)
- ☐ Configure SSH key-based authentication for administrators
- ☐ Disable SSH password authentication **after** key access is verified
- ☑ Review deployment key — `kiro-deploy@azns` **removed** 2026-12-06; password login only
- ☐ Host firewall (ufw) rules: allow 22 (mgmt hosts), 80/443 (dashboard clients), 1812/1813 udp (NAS), 3306 (app hosts only)
- ☐ Enable audit logging (`auditd`: sudo, sshd, mysql)
- ☐ Verify AppArmor enforcement (`aa-status`)
- ◐ Passwords: `radiusadmin` rotated (user-held); MySQL app users — clean rotation pending (`fix-db.sh`)

**Success:** only authorized admins reach radius01; no unnecessary exposure.

## Phase 3: Network security — Critical (management network 192.168.99.0/24)

| Service | Port | Allowed from |
|---|---|---|
| SSH | 22 | authorized management hosts only |
| HTTPS | 443 | approved dashboard clients |
| HTTP | 80 | redirect only |
| MySQL | 3306 | 127.0.0.1 + 192.168.99.1 (dev) |
| Gunicorn | 8080 | localhost only |
| RADIUS auth/acct | 1812/1813 udp | authorized NAS only |

- ☐ Review OPNsense firewall policies
- ☐ Review VyOS access-control rules
- ☐ Restrict MySQL remote access to 192.168.99.1 only (bind/network rules)
- ☑ Gunicorn binds 127.0.0.1:8080 (verified in unit + tests)
- ☐ Restrict SSH source addresses (ufw / sshd AllowUsers)
- ☐ Verify FreeRADIUS auth + accounting still functional after changes
- ☐ Document all firewall exceptions

## Phase 4: MySQL security — Critical

- ◐ Rotate exposed MySQL passwords (`fix-db.sh` sets `radius_dashboard`, `radius_remote`; verify healthz after)
- ☐ Review all users and grants (`SELECT user,host FROM mysql.user` + `SHOW GRANTS`)
- ◐ `radius_remote@192.168.99.1` remains SELECT-only (extend only if PC-side writes needed)
- ☐ Separate accounts: FreeRADIUS (`radius`), dashboard runtime, dev/migrations — never shared
- ☐ Least-privilege verification per account
- ☐ Remote MySQL only from 192.168.99.1; TLS for remote (`require_secure_transport` considerations)
- ☐ Review MySQL error/auth logs
- ☐ Verify `utf8mb4_unicode_ci` on all dashboard tables (fixed 2026-12-06 — re-verify)
- ☑ No DB passwords in Git (`.env` gitignored; credentials file local-only)
- ☐ FreeRADIUS SQL user password rotation (requires matching `rlm_sql` config update)

## Phase 5: Flask application security — High

- ☑ DEBUG=False (never enabled)
- ☐ Rotate `SECRET_KEY` (generate + redeploy; sessions invalidate)
- ☑ Cookies: Secure, HttpOnly, SameSite=Lax (`COOKIE_SECURE=true` on server)
- ☑ CSRF on all state-changing requests (tested)
- ☑ PBKDF2 password hashing, dummy hash for unknown users
- ☑ Login throttling (per-IP+username, windowed)
- ☐ Progressive delays / account lockout hardening
- ☑ Server-side authorization on admin endpoints (tested)
- ☑ Input validation, parameterized SQL (FakeDB enforces)
- ☑ No sensitive info in error messages
- ☐ Session expiration (PERMANENT_SESSION_LIFETIME — to add)
- ☐ File/directory permissions review (`/opt/pppoe-dashboard` 750, `.env` 600)
- ☑ Secrets excluded from Git
- ☐ Dependency audit (`pip-audit` against requirements.txt)

## Phase 6: Nginx and HTTPS — High

- ☑ TLS 1.2/1.3 only, self-signed cert currently in place
- ☐ Disable weak ciphers (Mozilla intermediate profile)
- ☐ Security headers (X-Frame-Options, nosniff, Referrer-Policy present; add CSP)
- ☐ HSTS after cert trust confirmed
- ☐ Restrict HTTP methods, request-size limits, rate limiting
- ☑ No exposure of `.env`/`.git`/backups via nginx (static only; verify)
- ☐ Log retention
- ☐ Cert renewal procedure

**Enterprise CA integration (`AZNETLAB-ROOT-CA`)**
- ☐ Server-authentication certificate template on the CA
- ☐ Issue cert for dashboard DNS hostname (e.g. `pppoe.aznetlab.com`)
- ☐ Configure nginx with issued cert
- ☐ Verify chain and CRL accessibility
- ☐ Browser access without warnings
- ☐ Add DNS record + update `server_name` (use hostname, not the IP URL)

## Phase 7: Active Directory integration — Medium

- ☐ SSSD domain connectivity (`sssctl domain-status aznetlab.com`)
- ☐ Create AD groups `PPPoE-Dashboard-Admins`, `PPPoE-Dashboard-Operators`
- ☐ Select web auth method (LDAP bind via service account — implemented in app, `ldap3`)
- ☐ Map AD groups → roles (implemented: `role_from_groups`)
- ☐ Restrict privileged dashboard functions to mapped admins (implemented + tested)
- ☐ Authentication auditing (log AD auth successes/failures)
- ☐ Emergency access: local admin account, password in password manager (implemented + tested)
- ☐ Test: disable AD account → dashboard access revoked on next login (implemented: UAC check)
- ◐ Code complete, untested against live DC — deploy after `fix-db.sh`

## Phase 8: FreeRADIUS and PPPoE security — High

- ☐ Review configured RADIUS clients (`clients.conf`)
- ☐ Restrict to authorized NAS addresses
- ☐ Rotate weak/exposed shared secrets (coordinate with VyOS)
- ☐ Review FreeRADIUS DB permissions (own account, least privilege)
- ☐ Audit trail: subscriber create/modify, profile changes, quota changes, suspend/reactivate
- ☐ Prevent unauthorized direct changes to `radcheck`/`radreply` (DB grants + audit)
- ☐ Verify accounting records intact
- ☐ Test authentication after changes

## Phase 9: Systemd services — High

- ☑ Dedicated unprivileged account (`pppoedash`)
- ☐ Application directory permissions (750, owner pppoedash)
- ☑ `.env` mode 600, owner pppoedash
- ☑ Sandbox options (NoNewPrivileges, PrivateTmp, ProtectSystem=strict, ProtectHome, ReadWritePaths)
- ☑ Restart=on-failure recovery
- ☑ Rollup timer verified running
- ☐ Prevent overlapping rollup runs (systemd handles oneshot; verify flock if needed)
- ☐ Monitor service failures (→ Phase 10)
- ☐ Journal permissions and retention (`SystemMaxUse`)

## Phase 10: Zabbix security monitoring — Medium (Zabbix 8.0)

- ☐ HTTPS availability (host `https://192.168.99.20/`, later DNS name)
- ☐ `/healthz` (JSON item, trigger on status≠ok)
- ☐ Gunicorn service status (systemd unit probe)
- ☐ Nginx service status
- ☐ MySQL availability (`mysql.ping`)
- ☐ FreeRADIUS availability
- ☐ Failed SSH auth attempts (log item / `system.run` with agent)
- ☐ Filesystem utilization
- ☐ TLS certificate expiry (cert expiry check)
- ☐ Usage-rollup timer failures (unit state / last-run age)
- ☐ Email notifications for critical events

## Implementation order

1. **Fix DB password (`fix-db.sh`) + verify healthz** ← current blocker
2. Phase 1 backups and recovery test
3. Phase 2 Ubuntu updates + SSH hardening
4. Phase 3 firewall restrictions
5. Phase 4 MySQL account review
6. Phase 5 Flask session expiration + secret rotation
7. Phase 6 nginx/CA certificate
8. Phase 8 FreeRADIUS
9. Phase 9 systemd polish
10. Phase 7 AD (code ready; needs DC-side groups + service account)
11. Phase 10 Zabbix
12. Final validation
