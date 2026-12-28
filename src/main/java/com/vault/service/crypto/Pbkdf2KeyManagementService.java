package com.vault.service.crypto;

import com.vault.exception.VaultException;
import com.vault.service.KeyManagementService;
import java.util.Arrays;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

public class Pbkdf2KeyManagementService implements KeyManagementService {
    private static final int SALT_BYTES = 16;
    private static final String KEY_ALGORITHM = "AES";
    private static final String RECOVERY_KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static final int RECOVERY_KEY_GROUPS = 5;
    private static final int RECOVERY_KEY_GROUP_LENGTH = 5;
    private static final String RECOVERY_KEY_GROUP_SEPARATOR = "-";

    private final int iterations;

    public Pbkdf2KeyManagementService() {
        this(Pbkdf2.RECOMMENDED_ITERATIONS);
    }

    public Pbkdf2KeyManagementService(int iterations) {
        if (iterations < 1) {
            throw new IllegalArgumentException("Key derivation iterations must be positive.");
        }
        this.iterations = iterations;
    }

    @Override
    public byte[] newSalt() {
        return RandomSource.bytes(SALT_BYTES);
    }

    @Override
    public SecretKey deriveWrappingKey(String passphrase, byte[] salt) {
        if (passphrase == null) {
            throw new VaultException("A passphrase is required to derive a wrapping key.");
        }
        if (salt == null || salt.length < SALT_BYTES) {
            throw new VaultException("A wrapping key salt must be at least " + SALT_BYTES + " bytes.");
        }
        byte[] keyBytes = Pbkdf2.derive(passphrase, salt, iterations);
        try {
            return new SecretKeySpec(keyBytes, KEY_ALGORITHM);
        } finally {
            Arrays.fill(keyBytes, (byte) 0);
        }
    }

    @Override
    public String newRecoveryKey() {
        String[] groups = new String[RECOVERY_KEY_GROUPS];
        for (int i = 0; i < groups.length; i++) {
            groups[i] = randomGroup();
        }
        return String.join(RECOVERY_KEY_GROUP_SEPARATOR, groups);
    }

    private String randomGroup() {
        StringBuilder group = new StringBuilder();
        for (int i = 0; i < RECOVERY_KEY_GROUP_LENGTH; i++) {
            group.append(RECOVERY_KEY_ALPHABET.charAt(RandomSource.indexBelow(RECOVERY_KEY_ALPHABET.length())));
        }
        return group.toString();
    }
}
