package com.vault.service.crypto;

import java.security.GeneralSecurityException;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

final class Pbkdf2 {
    static final int RECOMMENDED_ITERATIONS = 600_000;

    private static final int OUTPUT_BITS = 256;
    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";

    private Pbkdf2() { }

    static byte[] derive(String password, byte[] salt, int iterations) {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterations, OUTPUT_BITS);
        try {
            return SecretKeyFactory.getInstance(ALGORITHM).generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PBKDF2 is not available.", e);
        } finally {
            spec.clearPassword();
        }
    }
}
