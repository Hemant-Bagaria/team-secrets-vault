CREATE SCHEMA IF NOT EXISTS team_vault DEFAULT CHARACTER SET utf8mb4;
USE team_vault;

-- For an existing users table, check for usernames that collide under the new collation before running:
-- ALTER TABLE users MODIFY username VARCHAR(50) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_ci NOT NULL;
CREATE TABLE IF NOT EXISTS users (
    id                    BIGINT       AUTO_INCREMENT PRIMARY KEY,
    username              VARCHAR(50) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_ci NOT NULL UNIQUE,
    password_hash         VARCHAR(255) NOT NULL,
    key_material          VARCHAR(255) NOT NULL,
    recovery_data         VARCHAR(255) NOT NULL,
    failed_login_attempts INT          NOT NULL DEFAULT 0,
    locked_until          DATETIME(3)  NULL COMMENT 'UTC wall-clock value written and read by JdbcUserRepository',
    created_at            TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
);
