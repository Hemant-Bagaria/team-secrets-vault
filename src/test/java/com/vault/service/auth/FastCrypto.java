package com.vault.service.auth;

import com.vault.service.crypto.AesGcmEncryptionService;
import com.vault.service.crypto.Pbkdf2KeyManagementService;
import com.vault.service.crypto.Pbkdf2PasswordHasher;

final class FastCrypto {
    private static final int ITERATIONS = 1_000;

    private FastCrypto() { }

    static AccountCredentials accountCredentials() {
        return new AccountCredentials(
                new Pbkdf2PasswordHasher(ITERATIONS), keyManagement(), new AesGcmEncryptionService());
    }

    static Pbkdf2KeyManagementService keyManagement() {
        return new Pbkdf2KeyManagementService(ITERATIONS);
    }
}
