package com.vault.service.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;

class KeyProtectionFlowTest {
    private final AesGcmEncryptionService encryption = new AesGcmEncryptionService();
    private final Pbkdf2KeyManagementService keys = new Pbkdf2KeyManagementService(FastPbkdf2.ITERATIONS);

    @Test
    void secretCanBeOpenedAgainFromTheMasterPassword() {
        byte[] salt = keys.newSalt();
        SecretKey masterKey = keys.deriveWrappingKey("Master-Pass-1", salt);
        SecretKey secretKey = encryption.newSecretKey();
        String encryptedValue = encryption.encrypt("db-password", secretKey);
        String sealedKey = encryption.wrapKey(secretKey, masterKey);

        SecretKey rebuiltMasterKey = keys.deriveWrappingKey("Master-Pass-1", salt);
        SecretKey openedKey = encryption.unwrapKey(sealedKey, rebuiltMasterKey);

        assertEquals("db-password", encryption.decrypt(encryptedValue, openedKey));
    }

    @Test
    void recoveryKeyCanUnlockTheMasterKey() {
        SecretKey masterKey = keys.deriveWrappingKey("Master-Pass-1", keys.newSalt());
        String recoveryKey = keys.newRecoveryKey();
        byte[] recoverySalt = keys.newSalt();
        String recoveryData = encryption.wrapKey(masterKey, keys.deriveWrappingKey(recoveryKey, recoverySalt));

        SecretKey recoveredKey = encryption.unwrapKey(recoveryData, keys.deriveWrappingKey(recoveryKey, recoverySalt));

        assertArrayEquals(masterKey.getEncoded(), recoveredKey.getEncoded());
    }
}
