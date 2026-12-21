package com.vault.service.crypto;

import com.vault.service.PasswordHasher;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.regex.Pattern;

public class Pbkdf2PasswordHasher implements PasswordHasher {
    private static final int SALT_BYTES = 16;

    private final int iterations;

    public Pbkdf2PasswordHasher() {
        this(Pbkdf2.RECOMMENDED_ITERATIONS);
    }

    public Pbkdf2PasswordHasher(int iterations) {
        this.iterations = iterations;
    }

    @Override
    public String hash(String password) {
        byte[] salt = RandomSource.bytes(SALT_BYTES);
        byte[] hash = Pbkdf2.derive(password, salt, iterations);
        return new StoredHash(iterations, salt, hash).asText();
    }

    @Override
    public boolean matches(String password, String storedHashText) {
        StoredHash stored = StoredHash.parse(storedHashText);
        byte[] candidate = Pbkdf2.derive(password, stored.salt(), stored.iterations());
        return MessageDigest.isEqual(candidate, stored.hash());
    }

    /** Stored as "iterations$salt$hash", so the cost can be raised later without breaking old hashes. */
    private record StoredHash(int iterations, byte[] salt, byte[] hash) {
        private static final String SEPARATOR = "$";
        private static final int PART_COUNT = 3;
        private static final String UNEXPECTED_FORMAT = "The stored password hash has an unexpected format.";

        String asText() {
            Base64.Encoder encoder = Base64.getEncoder();
            return iterations + SEPARATOR + encoder.encodeToString(salt) + SEPARATOR + encoder.encodeToString(hash);
        }

        static StoredHash parse(String text) {
            String[] parts = text.split(Pattern.quote(SEPARATOR));
            if (parts.length != PART_COUNT) {
                throw new IllegalArgumentException(UNEXPECTED_FORMAT);
            }
            try {
                Base64.Decoder decoder = Base64.getDecoder();
                return new StoredHash(Integer.parseInt(parts[0]), decoder.decode(parts[1]), decoder.decode(parts[2]));
            } catch (IllegalArgumentException notParsable) {
                throw new IllegalArgumentException(UNEXPECTED_FORMAT, notParsable);
            }
        }
    }
}
