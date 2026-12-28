package com.vault.service.crypto;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.exception.VaultException;
import java.util.Arrays;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;

class Pbkdf2KeyManagementServiceTest {
    private final Pbkdf2KeyManagementService keys = new Pbkdf2KeyManagementService(FastPbkdf2.ITERATIONS);
    private final byte[] salt = keys.newSalt();

    @Test
    void newSaltIsSixteenBytesLong() {
        assertEquals(16, salt.length);
    }

    @Test
    void newSaltIsDifferentEachTime() {
        assertFalse(Arrays.equals(salt, keys.newSalt()));
    }

    @Test
    void wrappingKeyIsA256BitAesKey() {
        SecretKey wrappingKey = keys.deriveWrappingKey("passphrase", salt);

        assertEquals("AES", wrappingKey.getAlgorithm());
        assertEquals(32, wrappingKey.getEncoded().length);
    }

    @Test
    void samePassphraseAndSaltGiveTheSameWrappingKey() {
        SecretKey first = keys.deriveWrappingKey("passphrase", salt);
        SecretKey second = keys.deriveWrappingKey("passphrase", salt);

        assertArrayEquals(first.getEncoded(), second.getEncoded());
    }

    @Test
    void differentPassphraseGivesADifferentWrappingKey() {
        SecretKey first = keys.deriveWrappingKey("passphrase", salt);
        SecretKey second = keys.deriveWrappingKey("another passphrase", salt);

        assertFalse(Arrays.equals(first.getEncoded(), second.getEncoded()));
    }

    @Test
    void differentSaltGivesADifferentWrappingKey() {
        SecretKey first = keys.deriveWrappingKey("passphrase", salt);
        SecretKey second = keys.deriveWrappingKey("passphrase", keys.newSalt());

        assertFalse(Arrays.equals(first.getEncoded(), second.getEncoded()));
    }

    @Test
    void recoveryKeyIsFiveGroupsOfFiveReadableCharacters() {
        String readableGroups = "([A-HJ-NP-Z2-9]{5}-){4}[A-HJ-NP-Z2-9]{5}";

        assertTrue(keys.newRecoveryKey().matches(readableGroups));
    }

    @Test
    void recoveryKeyIsDifferentEachTime() {
        assertNotEquals(keys.newRecoveryKey(), keys.newRecoveryKey());
    }

    @Test
    void defaultCryptoServicesUseTheRecommendedCost() {
        assertEquals(600_000, Pbkdf2.RECOMMENDED_ITERATIONS);
        assertTrue(new Pbkdf2PasswordHasher().hash("pw").startsWith(Pbkdf2.RECOMMENDED_ITERATIONS + "$"));
        assertArrayEquals(Pbkdf2.derive("pw", salt, Pbkdf2.RECOMMENDED_ITERATIONS),
                new Pbkdf2KeyManagementService().deriveWrappingKey("pw", salt).getEncoded());
    }

    @Test
    void rejectsNonPositiveIterationConfiguration() {
        assertThrows(IllegalArgumentException.class, () -> new Pbkdf2KeyManagementService(0));
        assertThrows(IllegalArgumentException.class, () -> new Pbkdf2KeyManagementService(-1));
    }

    @Test
    void requiresPassphraseAndSaltOfAtLeastSixteenBytes() {
        assertThrows(VaultException.class, () -> keys.deriveWrappingKey(null, salt));
        assertThrows(VaultException.class, () -> keys.deriveWrappingKey("pw", null));
        assertThrows(VaultException.class, () -> keys.deriveWrappingKey("pw", new byte[15]));
    }
}
