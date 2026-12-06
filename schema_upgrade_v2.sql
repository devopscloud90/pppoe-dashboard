-- Upgrade for code-review fixes (v2). Safe to run more than once, on MySQL and MariaDB:
-- every ALTER / CREATE INDEX is skipped when the column or index already exists.

-- Tracks Reject rows written by the dashboard so manual rejects are never removed.
SET @sql = (SELECT IF(COUNT(*) = 0,
  'ALTER TABLE subscriber_policies ADD COLUMN reject_managed TINYINT(1) NOT NULL DEFAULT 0 AFTER suspended',
  'DO 0') FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'subscriber_policies' AND column_name = 'reject_managed');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

-- Mark existing dashboard suspensions as managed (they were created by the dashboard).
UPDATE subscriber_policies sp SET reject_managed=1
 WHERE sp.suspended=1 AND sp.reject_managed=0
   AND EXISTS (SELECT 1 FROM radcheck rc WHERE rc.username=sp.username AND rc.attribute='Auth-Type' AND rc.value='Reject');

-- Performance indexes for dashboard queries.
SET @sql = (SELECT IF(COUNT(*) = 0, 'CREATE INDEX idx_radacct_stoptime ON radacct (acctstoptime)', 'DO 0')
  FROM information_schema.statistics
  WHERE table_schema = DATABASE() AND table_name = 'radacct' AND index_name = 'idx_radacct_stoptime');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql = (SELECT IF(COUNT(*) = 0, 'CREATE INDEX idx_radacct_starttime ON radacct (acctstarttime)', 'DO 0')
  FROM information_schema.statistics
  WHERE table_schema = DATABASE() AND table_name = 'radacct' AND index_name = 'idx_radacct_starttime');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql = (SELECT IF(COUNT(*) = 0, 'CREATE INDEX idx_radacct_user_start ON radacct (username, acctstarttime)', 'DO 0')
  FROM information_schema.statistics
  WHERE table_schema = DATABASE() AND table_name = 'radacct' AND index_name = 'idx_radacct_user_start');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;
