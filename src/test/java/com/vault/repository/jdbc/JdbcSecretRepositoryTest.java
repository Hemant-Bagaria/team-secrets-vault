package com.vault.repository.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.exception.DatabaseException;
import com.vault.exception.VaultException;
import com.vault.model.EncryptedSecret;
import com.vault.model.Secret;
import com.vault.model.SecretListing;
import com.vault.model.StoredCredentials;
import java.time.LocalDate;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class JdbcSecretRepositoryTest {
    private final Database database = TestDatabase.createWithSchema();
    private final JdbcSecretRepository secrets = new JdbcSecretRepository(database);
    private final long aliceId = newUser("alice");
    private final long bobId = newUser("bob");

    @AfterEach
    void closeDatabase() {
        database.close();
    }

    @Test
    void createStoresTheSecretAndTheOwnersKey() {
        Secret created = secrets.create(aliceId, encrypted("db", false), "wrapped-key");

        assertEquals(Optional.of(created), secrets.findById(created.id()));
        assertEquals(Optional.of("wrapped-key"), secrets.findWrappedKey(created.id(), aliceId));
    }

    @Test
    void createKeepsTheExpiryDate() {
        EncryptedSecret withExpiry = new EncryptedSecret("db", "cipher", false, Optional.of(LocalDate.of(2027, 3, 31)));

        Secret created = secrets.create(aliceId, withExpiry, "wrapped-key");

        assertEquals(Optional.of(LocalDate.of(2027, 3, 31)), secrets.findById(created.id()).orElseThrow().expiresAt());
    }

    @Test
    void createRejectsTheSameNameForTheSameOwner() {
        secrets.create(aliceId, encrypted("db", false), "wrapped-key");

        VaultException duplicate = assertThrows(VaultException.class,
                () -> secrets.create(aliceId, encrypted("DB", false), "wrapped-key"));
        assertEquals("You already have a secret with that name.", duplicate.getMessage());
    }

    @Test
    void createLeavesNothingBehindWhenTheKeyCannotBeStored() {
        String keyTooLongForTheColumn = "k".repeat(300);

        assertThrows(DatabaseException.class,
                () -> secrets.create(aliceId, encrypted("db", false), keyTooLongForTheColumn));

        assertTrue(secrets.findVisibleTo(aliceId).isEmpty());
    }

    @Test
    void existsByOwnerAndNameIgnoresLetterCase() {
        secrets.create(aliceId, encrypted("DB Password", false), "wrapped-key");

        assertTrue(secrets.existsByOwnerAndName(aliceId, "db password"));
    }

    @Test
    void existsByOwnerAndNameIsFalseForAnotherOwner() {
        secrets.create(aliceId, encrypted("db", false), "wrapped-key");

        assertFalse(secrets.existsByOwnerAndName(bobId, "db"));
    }

    @Test
    void findVisibleToHidesPrivateSecretsOfOtherUsers() {
        secrets.create(aliceId, encrypted("alice public", false), "key");
        secrets.create(aliceId, encrypted("alice private", true), "key");
        secrets.create(bobId, encrypted("bob private", true), "key");

        List<String> names = secrets.findVisibleTo(aliceId).stream().map(SecretListing::name).toList();

        assertEquals(List.of("alice private", "alice public"), names);
    }

    @Test
    void findVisibleToShowsTheOwnersName() {
        secrets.create(bobId, encrypted("bob public", false), "key");

        assertEquals("bob", secrets.findVisibleTo(aliceId).get(0).ownerName());
    }

    @Test
    void deleteAlsoRemovesTheKeys() {
        Secret created = secrets.create(aliceId, encrypted("db", false), "wrapped-key");

        secrets.delete(created);

        assertEquals(Optional.empty(), secrets.findWrappedKey(created.id(), aliceId));
    }

    @Test
    void updateValueChangesTheStoredValue() {
        Secret created = secrets.create(aliceId, encrypted("db", false), "wrapped-key");

        secrets.updateValue(created, "new-cipher");

        assertEquals("new-cipher", secrets.findById(created.id()).orElseThrow().encryptedValue());
    }

    @Test
    void updateValueRejectsAnUnknownSecret() {
        Secret created = secrets.create(aliceId, encrypted("db", false), "wrapped-key");
        secrets.delete(created);

        assertThrows(VaultException.class, () -> secrets.updateValue(created, "cipher"));
    }

    private EncryptedSecret encrypted(String name, boolean isPrivate) {
        return new EncryptedSecret(name, "cipher", isPrivate, Optional.empty());
    }

    private long newUser(String username) {
        return new JdbcUserRepository(database)
                .create(username, new StoredCredentials("hash", "salt", "recovery", "public-key", "priv-key")).id();
    }
}
