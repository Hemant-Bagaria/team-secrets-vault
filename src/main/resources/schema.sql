CREATE SCHEMA IF NOT EXISTS team_vault DEFAULT CHARACTER SET utf8mb4;
USE team_vault;

-- For an existing users table, check for usernames that collide under the new collation before running:
-- ALTER TABLE users MODIFY username VARCHAR(50) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_ci NOT NULL;
-- ALTER TABLE secrets MODIFY name VARCHAR(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_ci NOT NULL;
CREATE TABLE IF NOT EXISTS users (
    id                    BIGINT       AUTO_INCREMENT PRIMARY KEY,
    username              VARCHAR(50) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_ci NOT NULL UNIQUE,
    password_hash         VARCHAR(255) NOT NULL,
    key_material          VARCHAR(255) NOT NULL,
    recovery_data         VARCHAR(255) NOT NULL,
    public_key            TEXT         NOT NULL,
    encrypted_private_key TEXT         NOT NULL,
    failed_login_attempts INT          NOT NULL DEFAULT 0,
    locked_until          DATETIME(3)  NULL COMMENT 'UTC wall-clock value written and read by JdbcUserRepository',
    created_at            TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS secrets (
    id              BIGINT       AUTO_INCREMENT PRIMARY KEY,
    name            VARCHAR(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_ci NOT NULL,
    encrypted_value TEXT         NOT NULL,
    owner_id        BIGINT       NOT NULL,
    is_private      BOOLEAN      NOT NULL DEFAULT FALSE,
    expires_at      DATE         NULL,
    created_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_secrets_owner_name (owner_id, name),
    FOREIGN KEY (owner_id) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS secret_keys (
    secret_id     BIGINT NOT NULL,
    user_id       BIGINT NOT NULL,
    encrypted_key TEXT   NOT NULL,
    PRIMARY KEY (secret_id, user_id),
    FOREIGN KEY (secret_id) REFERENCES secrets(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS secret_shares (
    secret_id BIGINT    NOT NULL,
    user_id   BIGINT    NOT NULL,
    shared_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (secret_id, user_id),
    FOREIGN KEY (secret_id) REFERENCES secrets(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- Existing databases must resolve duplicate pending requests before adding the generated column and unique key:
-- ALTER TABLE access_requests ADD COLUMN pending_requester_id BIGINT GENERATED ALWAYS AS (CASE WHEN status = 'PENDING' THEN requester_id ELSE NULL END), ADD UNIQUE KEY uq_pending_request (secret_id, pending_requester_id);
CREATE TABLE IF NOT EXISTS access_requests (
    id           BIGINT       AUTO_INCREMENT PRIMARY KEY,
    secret_id    BIGINT       NOT NULL,
    requester_id BIGINT       NOT NULL,
    reason       VARCHAR(500) NOT NULL,
    status       VARCHAR(20)  NOT NULL DEFAULT 'PENDING',
    pending_requester_id BIGINT GENERATED ALWAYS AS (CASE WHEN status = 'PENDING' THEN requester_id ELSE NULL END),
    requester_notified BOOLEAN NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    decided_at   DATETIME(3)  NULL,
    UNIQUE KEY uq_pending_request (secret_id, pending_requester_id),
    FOREIGN KEY (secret_id) REFERENCES secrets(id) ON DELETE CASCADE,
    FOREIGN KEY (requester_id) REFERENCES users(id)
);

-- For an existing ownership_transfers table, use migrations/ownership-transfers.sql.
CREATE TABLE IF NOT EXISTS ownership_transfers (
    id            BIGINT      AUTO_INCREMENT PRIMARY KEY,
    secret_id     BIGINT      NOT NULL,
    from_user_id  BIGINT      NOT NULL,
    to_user_id    BIGINT      NOT NULL,
    encrypted_key TEXT        NULL,
    sender_key_fingerprint CHAR(64) NULL,
    status        VARCHAR(20) NOT NULL DEFAULT 'PENDING',
    pending_secret_id BIGINT GENERATED ALWAYS AS (CASE WHEN status = 'PENDING' THEN secret_id ELSE NULL END),
    batch_id      VARCHAR(36) NULL,
    created_at    TIMESTAMP   NOT NULL DEFAULT CURRENT_TIMESTAMP,
    responded_at  DATETIME(3) NULL,
    UNIQUE KEY uq_pending_transfer (pending_secret_id),
    FOREIGN KEY (secret_id) REFERENCES secrets(id) ON DELETE CASCADE,
    FOREIGN KEY (from_user_id) REFERENCES users(id),
    FOREIGN KEY (to_user_id) REFERENCES users(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_logs (
    id          BIGINT       AUTO_INCREMENT PRIMARY KEY,
    user_id     BIGINT       NOT NULL,
    secret_id   BIGINT       NULL,
    secret_name VARCHAR(100) NULL,
    action      VARCHAR(40)  NOT NULL,
    timestamp   TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;
