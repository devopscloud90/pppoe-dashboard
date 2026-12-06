-- Align the new tables with the pre-existing FreeRADIUS collation so joins on
-- username do not mix utf8mb4_0900_ai_ci with utf8mb4_unicode_ci (MySQL error 1267).
ALTER TABLE usage_daily    CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
ALTER TABLE usage_progress CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
ALTER TABLE dashboard_users      CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
ALTER TABLE subscriber_policies  CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
ALTER TABLE bandwidth_profiles   CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
