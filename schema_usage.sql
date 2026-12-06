-- Per-day usage rollup (quota accounting). Safe to run more than once, on MySQL and MariaDB.
--
-- usage_daily    : bytes actually transferred per subscriber per day (filled by `flask rollup-usage`).
-- usage_progress : the radacct counters the rollup last saw for each session, so each run adds
--                  only the growth since the previous run.

CREATE TABLE IF NOT EXISTS usage_daily (
  username VARCHAR(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  usage_date DATE NOT NULL,
  upload_bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
  download_bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (username, usage_date),
  KEY idx_usage_daily_date (usage_date)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS usage_progress (
  radacctid BIGINT NOT NULL,
  input_octets BIGINT UNSIGNED NOT NULL,
  output_octets BIGINT UNSIGNED NOT NULL,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (radacctid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- One-time seed, only when the rollup has never run (usage_progress is empty):
--  1. record every existing session's current counters as the baseline, then
--  2. load that same history into usage_daily by session start date (the best we can do for the
--     past, and identical to what the dashboard showed before this upgrade).
-- From then on the rollup adds only new traffic, on the day it was reported.
SET @seed = (SELECT COUNT(*) = 0 FROM usage_progress);

INSERT INTO usage_progress(radacctid, input_octets, output_octets)
SELECT radacctid, COALESCE(acctinputoctets,0), COALESCE(acctoutputoctets,0)
  FROM radacct
 WHERE @seed;

INSERT INTO usage_daily(username, usage_date, upload_bytes, download_bytes)
SELECT r.username, DATE(COALESCE(r.acctstarttime, r.acctstoptime, CURRENT_DATE())),
       SUM(p.input_octets), SUM(p.output_octets)
  FROM usage_progress p JOIN radacct r ON r.radacctid = p.radacctid
 WHERE @seed AND r.username <> ''
 GROUP BY r.username, DATE(COALESCE(r.acctstarttime, r.acctstoptime, CURRENT_DATE()))
ON DUPLICATE KEY UPDATE upload_bytes = upload_bytes + VALUES(upload_bytes),
                        download_bytes = download_bytes + VALUES(download_bytes);
