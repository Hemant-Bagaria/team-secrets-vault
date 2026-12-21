package com.vault.service.crypto;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class Pbkdf2PasswordHasherTest {
    private final Pbkdf2PasswordHasher hasher = new Pbkdf2PasswordHasher(FastPbkdf2.ITERATIONS);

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
        String storedHash = new Pbkdf2PasswordHasher(FastPbkdf2.ITERATIONS * 2).hash("pw");

        assertTrue(hasher.matches("pw", storedHash));
    }

    @Test
    void matchesRejectsAStoredHashWithTheWrongNumberOfParts() {
        assertThrows(IllegalArgumentException.class, () -> hasher.matches("pw", "1000$onlyTwoParts"));
    }

    @Test
    void matchesRejectsAStoredHashThatIsNotBase64() {
        assertThrows(IllegalArgumentException.class, () -> hasher.matches("pw", "1000$%%%$%%%"));
    }

    @Test
    void matchesRejectsAStoredHashWithoutANumericIterationCount() {
        assertThrows(IllegalArgumentException.class, () -> hasher.matches("pw", "many$AAAA$AAAA"));
    }
}
