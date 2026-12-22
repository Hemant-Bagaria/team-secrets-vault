package com.vault.service.crypto;

import com.vault.service.KeyManagementService;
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
        this.iterations = iterations;
    }

    @Override
    public byte[] newSalt() {
        return RandomSource.bytes(SALT_BYTES);
    }

    @Override
    public SecretKey deriveWrappingKey(String passphrase, byte[] salt) {
        return new SecretKeySpec(Pbkdf2.derive(passphrase, salt, iterations), KEY_ALGORITHM);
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
