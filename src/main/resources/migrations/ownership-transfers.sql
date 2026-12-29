-- Run once against an existing vault database before deploying the updated application.
-- Resolve any duplicate pending transfers for a secret before applying the unique key.
ALTER TABLE ownership_transfers
    MODIFY COLUMN encrypted_key TEXT NULL,
    ADD COLUMN sender_key_fingerprint CHAR(64) NULL,
    ADD COLUMN pending_secret_id BIGINT GENERATED ALWAYS AS (
        CASE WHEN status = 'PENDING' THEN secret_id ELSE NULL END
    ),
    ADD UNIQUE KEY uq_pending_transfer (pending_secret_id);

-- Older pending transfers must be rejected and recreated because their key version cannot be verified.
UPDATE ownership_transfers SET encrypted_key = NULL WHERE sender_key_fingerprint IS NULL;
