-- Upgrade for code-review fixes (run once).
-- Tracks Reject rows written by the dashboard so manual rejects are never removed.
ALTER TABLE subscriber_policies ADD COLUMN reject_managed TINYINT(1) NOT NULL DEFAULT 0 AFTER suspended;
-- Mark existing dashboard suspensions as managed (they were created by the dashboard).
UPDATE subscriber_policies sp SET reject_managed=1
 WHERE sp.suspended=1 AND EXISTS (SELECT 1 FROM radcheck rc WHERE rc.username=sp.username AND rc.attribute='Auth-Type' AND rc.value='Reject');
-- Performance indexes for dashboard queries (skip any that already exist).
CREATE INDEX idx_radacct_stoptime ON radacct (acctstoptime);
CREATE INDEX idx_radacct_starttime ON radacct (acctstarttime);
CREATE INDEX idx_radacct_user_start ON radacct (username, acctstarttime);
