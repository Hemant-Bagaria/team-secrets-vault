package com.vault.service.crypto;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Base64;
import org.junit.jupiter.api.Test;

class Pbkdf2PasswordHasherTest {
    private final Pbkdf2PasswordHasher hasher = new Pbkdf2PasswordHasher();

    @Test
    void matchesTheOriginalPassword() {
        String storedHash = hasher.hash("Correct-Horse-9");

        assertTrue(hasher.matches("Correct-Horse-9", storedHash));
    }

    @Test
    void doesNotMatchAnotherPassword() {
        String storedHash = hasher.hash("Correct-Horse-9");

        assertFalse(hasher.matches("Wrong-Horse-9", storedHash));
    }

    @Test
    void hashingTheSamePasswordTwiceGivesDifferentHashes() {
        assertNotEquals(hasher.hash("same"), hasher.hash("same"));
    }

    @Test
    void storedHashDoesNotContainThePassword() {
        assertFalse(hasher.hash("Correct-Horse-9").contains("Correct-Horse-9"));
    }

    @Test
    void matchesUsesTheIterationCountKeptInTheStoredHash() {
        String storedHash = new Pbkdf2PasswordHasher(Pbkdf2.RECOMMENDED_ITERATIONS + 1).hash("pw");

        assertTrue(hasher.matches("pw", storedHash));
    }

    @Test
    void matchesRejectsAStoredHashWithTheWrongNumberOfParts() {
        assertFalse(hasher.matches("pw", "600000$onlyTwoParts"));
    }

    @Test
    void matchesRejectsAStoredHashThatIsNotBase64() {
        assertFalse(hasher.matches("pw", "600000$%%%$%%%"));
    }

    @Test
    void matchesRejectsAStoredHashWithoutANumericIterationCount() {
        assertFalse(hasher.matches("pw", "many$AAAA$AAAA"));
    }

    @Test
    void matchesRejectsMissingStoredHash() {
        assertFalse(hasher.matches("pw", null));
    }

    @Test
    void matchesRejectsEvenACorrectHashWithTooFewIterations() {
        assertFalse(hasher.matches("pw", storedHashAt(1)));
    }

    @Test
    void matchesRejectsEvenACorrectHashAboveTheIterationLimit() {
        assertFalse(hasher.matches("pw", storedHashAt(2_000_001)));
    }

    @Test
    void rejectsNonPositiveIterationConfiguration() {
        assertThrows(IllegalArgumentException.class, () -> new Pbkdf2PasswordHasher(0));
        assertThrows(IllegalArgumentException.class, () -> new Pbkdf2PasswordHasher(-1));
    }

    private String storedHashAt(int iterations) {
        byte[] salt = new byte[16];
        Base64.Encoder encoder = Base64.getEncoder();
        return iterations + "$" + encoder.encodeToString(salt) + "$"
                + encoder.encodeToString(Pbkdf2.derive("pw", salt, iterations));
    }
}
