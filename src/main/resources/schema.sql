-- Create the database once (CREATE DATABASE team_vault), then run this file against it.
CREATE TABLE IF NOT EXISTS users (
    id                    BIGINT       AUTO_INCREMENT PRIMARY KEY,
    username              VARCHAR(50)  NOT NULL UNIQUE,
    password_hash         VARCHAR(255) NOT NULL,
    key_material          VARCHAR(255) NOT NULL,
    recovery_data         VARCHAR(255) NOT NULL,
    failed_login_attempts INT          NOT NULL DEFAULT 0,
    locked_until          DATETIME(3)  NULL,
    created_at            TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
);
