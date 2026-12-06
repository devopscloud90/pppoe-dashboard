CREATE TABLE IF NOT EXISTS bandwidth_profiles (
 id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
 name VARCHAR(64) NOT NULL UNIQUE,
 download_kbps INT UNSIGNED NOT NULL,
 upload_kbps INT UNSIGNED NOT NULL,
 description VARCHAR(255) NULL,
 created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS subscriber_policies (
 username VARCHAR(64) PRIMARY KEY,
 profile_id INT UNSIGNED NULL,
 monthly_quota_bytes BIGINT UNSIGNED NULL,
 quota_enabled TINYINT(1) NOT NULL DEFAULT 0,
 suspended TINYINT(1) NOT NULL DEFAULT 0,
 suspend_reason ENUM('manual','quota') NULL,
 reject_managed TINYINT(1) NOT NULL DEFAULT 0,
 reject_radcheck_id INT UNSIGNED NULL,
 filter_radreply_id INT UNSIGNED NULL,
 updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
 CONSTRAINT fk_policy_profile FOREIGN KEY(profile_id) REFERENCES bandwidth_profiles(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
INSERT IGNORE INTO bandwidth_profiles(name,download_kbps,upload_kbps,description) VALUES
 ('Starter-10M',10240,5120,'10 Mbps download / 5 Mbps upload'),
 ('Standard-50M',51200,10240,'50 Mbps download / 10 Mbps upload'),
 ('Premium-100M',102400,20480,'100 Mbps download / 20 Mbps upload');
