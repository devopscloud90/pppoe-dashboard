-- Upgrade v4: automatic quota enforcement. Run after schema_upgrade_v3.sql.
-- Safe to run more than once, on MySQL and MariaDB.
--
-- suspend_reason tells automatic enforcement which suspensions it may lift:
--   'quota'  - set by quota enforcement; lifted automatically once the subscriber is back under quota
--              (new month, quota raised) or enforcement is turned off for them.
--   'manual' - set by an operator; never lifted automatically.

SET @sql = (SELECT IF(COUNT(*) = 0,
  'ALTER TABLE subscriber_policies ADD COLUMN suspend_reason ENUM(''manual'',''quota'') NULL AFTER suspended',
  'DO 0') FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'subscriber_policies' AND column_name = 'suspend_reason');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

-- Existing suspensions can't be told apart, so treat them as manual: nothing is lifted unexpectedly.
UPDATE subscriber_policies SET suspend_reason='manual' WHERE suspended=1 AND suspend_reason IS NULL;
