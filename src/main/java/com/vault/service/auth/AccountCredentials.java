package com.vault.service.auth;

import com.vault.model.StoredCredentials;
import com.vault.service.EncryptionService;
import com.vault.service.KeyManagementService;
import com.vault.service.PasswordHasher;
import java.util.Base64;
import javax.crypto.SecretKey;

public class AccountCredentials {
    private static final String RECOVERY_DATA_SEPARATOR = "$";

    private final PasswordHasher hasher;
    private final KeyManagementService keys;
    private final EncryptionService encryption;

    public AccountCredentials(PasswordHasher hasher, KeyManagementService keys, EncryptionService encryption) {
        this.hasher = hasher;
        this.keys = keys;
        this.encryption = encryption;
    }

    public NewCredentials create(String masterPassword) {
        byte[] keySalt = keys.newSalt();
        SecretKey masterKey = keys.deriveWrappingKey(masterPassword, keySalt);
        String recoveryKey = keys.newRecoveryKey();
        StoredCredentials stored = new StoredCredentials(
                hasher.hash(masterPassword),
                toBase64(keySalt),
                recoveryDataFor(masterKey, recoveryKey));
        return new NewCredentials(stored, recoveryKey);
    }

    public boolean matches(String masterPassword, StoredCredentials stored) {
        return hasher.matches(masterPassword, stored.passwordHash());
    }

    private String recoveryDataFor(SecretKey masterKey, String recoveryKey) {
        byte[] recoverySalt = keys.newSalt();
        SecretKey recoveryWrappingKey = keys.deriveWrappingKey(recoveryKey, recoverySalt);
        String lockedMasterKey = encryption.wrapKey(masterKey, recoveryWrappingKey);
        return toBase64(recoverySalt) + RECOVERY_DATA_SEPARATOR + lockedMasterKey;
    }

    private String toBase64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }
}
