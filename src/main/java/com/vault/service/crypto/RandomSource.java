package com.vault.service.crypto;

import java.security.SecureRandom;

final class RandomSource {
    private static final SecureRandom RANDOM = new SecureRandom();

    private RandomSource() { }

    static byte[] bytes(int length) {
        byte[] randomBytes = new byte[length];
        RANDOM.nextBytes(randomBytes);
        return randomBytes;
    }

    static int indexBelow(int bound) {
        return RANDOM.nextInt(bound);
    }
}
