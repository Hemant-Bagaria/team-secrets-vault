package com.vault.service.crypto;

import com.vault.service.PasswordHasher;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Pattern;

public class Pbkdf2PasswordHasher implements PasswordHasher {
    private static final int SALT_BYTES = 16;
    private static final int MINIMUM_ITERATIONS = Pbkdf2.RECOMMENDED_ITERATIONS;
    private static final int MAXIMUM_ITERATIONS = 2_000_000;

    private final int iterations;

    public Pbkdf2PasswordHasher() {
        this(Pbkdf2.RECOMMENDED_ITERATIONS);
    }

    public Pbkdf2PasswordHasher(int iterations) {
        if (!iterationsAllowed(iterations)) {
            throw new IllegalArgumentException("Password hashing iterations must be between "
                    + MINIMUM_ITERATIONS + " and " + MAXIMUM_ITERATIONS + ".");
        }
        this.iterations = iterations;
    }

    @Override
    public String hash(String password) {
        byte[] salt = RandomSource.bytes(SALT_BYTES);
        byte[] hash = Pbkdf2.derive(password, salt, iterations);
        try {
            return new StoredHash(iterations, salt, hash).asText();
        } finally {
            Arrays.fill(hash, (byte) 0);
        }
    }

    @Override
    public boolean matches(String password, String storedHashText) {
        if (password == null || storedHashText == null) {
            return false;
        }
        StoredHash stored;
        try {
            stored = StoredHash.parse(storedHashText);
        } catch (IllegalArgumentException malformedHash) {
            return false;
        }
        byte[] candidate = Pbkdf2.derive(password, stored.salt(), stored.iterations());
        try {
            return MessageDigest.isEqual(candidate, stored.hash());
        } finally {
            Arrays.fill(candidate, (byte) 0);
        }
    }

    private static boolean iterationsAllowed(int iterations) {
        return iterations >= MINIMUM_ITERATIONS && iterations <= MAXIMUM_ITERATIONS;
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
            String[] parts = text.split(Pattern.quote(SEPARATOR), PART_COUNT + 1);
            if (parts.length != PART_COUNT) {
                throw new IllegalArgumentException(UNEXPECTED_FORMAT);
            }
            int iterations = Integer.parseInt(parts[0]);
            if (!iterationsAllowed(iterations)) {
                throw new IllegalArgumentException(UNEXPECTED_FORMAT);
            }
            Base64.Decoder decoder = Base64.getDecoder();
            byte[] salt = decoder.decode(parts[1]);
            byte[] hash = decoder.decode(parts[2]);
            if (salt.length != SALT_BYTES || hash.length != Pbkdf2.OUTPUT_BYTES) {
                throw new IllegalArgumentException(UNEXPECTED_FORMAT);
            }
            return new StoredHash(iterations, salt, hash);
        }
    }
}
