package com.vault.service.crypto;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

final class Pbkdf2 {
    static final int RECOMMENDED_ITERATIONS = 600_000;

    static final int OUTPUT_BYTES = 32;
    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";

    private Pbkdf2() { }

    static byte[] derive(String password, byte[] salt, int iterations) {
        char[] passwordChars = password.toCharArray();
        try {
            PBEKeySpec spec = new PBEKeySpec(passwordChars, salt, iterations, OUTPUT_BYTES * Byte.SIZE);
            try {
                return SecretKeyFactory.getInstance(ALGORITHM).generateSecret(spec).getEncoded();
            } finally {
                spec.clearPassword();
            }
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PBKDF2 is not available.", e);
        } finally {
            Arrays.fill(passwordChars, '\0');
        }
    }
}
