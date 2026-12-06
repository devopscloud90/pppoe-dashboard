-- Upgrade v5: Active Directory integration. Run after schema_upgrade_v4.sql.
-- Safe to run more than once, on MySQL and MariaDB.
--
-- auth_source distinguishes local accounts (password login, emergency admin)
-- from accounts auto-provisioned from aznetlab.com. Role changes made in the
-- dashboard to an 'ad' account are overwritten at that user's next domain login
-- (their role is derived from AD group membership every time).

SET @sql = (SELECT IF(COUNT(*) = 0,
  'ALTER TABLE dashboard_users ADD COLUMN auth_source ENUM(''local'',''ad'') NOT NULL DEFAULT ''local'' AFTER enabled',
  'DO 0') FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'dashboard_users' AND column_name = 'auth_source');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;
