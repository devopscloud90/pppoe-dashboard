-- Upgrade v3: the dashboard records the exact radcheck / radreply rows it owns, so it never
-- deletes a Reject or Filter-Id row that was added by hand. Run after schema_upgrade_v2.sql.
-- Safe to run more than once, on MySQL and MariaDB.

SET @sql = (SELECT IF(COUNT(*) = 0,
  'ALTER TABLE subscriber_policies ADD COLUMN reject_radcheck_id INT UNSIGNED NULL AFTER reject_managed',
  'DO 0') FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'subscriber_policies' AND column_name = 'reject_radcheck_id');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

SET @sql = (SELECT IF(COUNT(*) = 0,
  'ALTER TABLE subscriber_policies ADD COLUMN filter_radreply_id INT UNSIGNED NULL AFTER reject_radcheck_id',
  'DO 0') FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'subscriber_policies' AND column_name = 'filter_radreply_id');
PREPARE stmt FROM @sql; EXECUTE stmt; DEALLOCATE PREPARE stmt;

-- Backfill: until now the dashboard kept exactly one Filter-Id row per subscriber with a profile
-- (it deleted all Filter-Id rows before writing its own), so the newest one is the dashboard's.
UPDATE subscriber_policies sp
  JOIN (SELECT username, MAX(id) id FROM radreply WHERE attribute='Filter-Id' GROUP BY username) rr
    ON rr.username = sp.username
   SET sp.filter_radreply_id = rr.id
 WHERE sp.profile_id IS NOT NULL AND sp.filter_radreply_id IS NULL;

-- Backfill: the dashboard's Reject row was the newest one when it suspended the subscriber.
-- Rows that stay NULL fall back to "delete the newest Reject row" on unsuspend (old behaviour).
UPDATE subscriber_policies sp
  JOIN (SELECT username, MAX(id) id FROM radcheck WHERE attribute='Auth-Type' AND value='Reject' GROUP BY username) rc
    ON rc.username = sp.username
   SET sp.reject_radcheck_id = rc.id
 WHERE sp.reject_managed = 1 AND sp.reject_radcheck_id IS NULL;
