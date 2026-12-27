package com.vault.repository.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.exception.DatabaseException;
import com.vault.exception.VaultException;
import com.vault.model.LoginState;
import com.vault.model.StoredCredentials;
import com.vault.model.UserAccount;
import java.sql.SQLException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class JdbcUserRepositoryTest {
    private static final StoredCredentials CREDENTIALS =
            new StoredCredentials("hash", "salt", "recovery", "public-key", "encrypted-private-key");

    private final Database database = TestDatabase.createWithSchema();
    private final JdbcUserRepository users = new JdbcUserRepository(database);

    @AfterEach
    void closeDatabase() {
        database.close();
    }

    @Test
    void createGivesEachUserItsOwnId() {
        UserAccount alice = users.create("alice", CREDENTIALS);
        UserAccount bob = users.create("bob", CREDENTIALS);

        assertNotEquals(alice.id(), bob.id());
    }

    @Test
    void createStartsWithACleanLoginState() {
        assertTrue(users.create("alice", CREDENTIALS).loginState().isClear());
    }

    @Test
    void findByUsernameReturnsTheStoredAccount() {
        UserAccount alice = users.create("alice", CREDENTIALS);

        assertEquals(Optional.of(alice), users.findByUsername("alice"));
    }

    @Test
    void findByUsernameIgnoresLetterCase() {
        users.create("Alice", CREDENTIALS);

        assertTrue(users.existsByUsername("aLiCe"));
    }

    @Test
    void createRejectsACaseInsensitiveDuplicateWithTheSignupMessage() {
        UserAccount alice = users.create("Alice", CREDENTIALS);

        VaultException error = assertThrows(VaultException.class, () -> users.create("alice", CREDENTIALS));

        assertEquals("That username is already taken.", error.getMessage());
        assertEquals(Optional.of(alice), users.findByUsername("ALICE"));
    }

    @Test
    void createKeepsOtherSqlErrorsGeneric() {
        DatabaseException error = assertThrows(DatabaseException.class,
                () -> users.create("alice", new StoredCredentials(null, "salt", "recovery", "public", "private")));

        assertEquals("The database operation failed.", error.getMessage());
        assertTrue(error.getCause() instanceof SQLException);
    }

    @Test
    void findByUsernameReturnsEmptyForAnUnknownUser() {
        assertEquals(Optional.empty(), users.findByUsername("nobody"));
    }

    @Test
    void existsByUsernameIsFalseWhenNobodyIsRegistered() {
        assertFalse(users.existsByUsername("alice"));
    }

    @Test
    void saveLoginStateKeepsFailedAttemptsAndUtcLockTime() throws SQLException {
        UserAccount alice = users.create("alice", CREDENTIALS);
        LoginState locked = new LoginState(3, Optional.of(Instant.parse("2027-01-01T09:05:00.123Z")));

        users.saveLoginState(alice.id(), locked);

        assertEquals(locked, users.findByUsername("alice").orElseThrow().loginState());
        try (var connection = database.openConnection();
             var statement = connection.createStatement();
             var row = statement.executeQuery("SELECT locked_until FROM users")) {
            assertTrue(row.next());
            assertEquals(LocalDateTime.parse("2027-01-01T09:05:00.123"), row.getObject(1, LocalDateTime.class));
        }
    }

    @Test
    void saveLoginStateCanClearAnEarlierLock() {
        UserAccount alice = users.create("alice", CREDENTIALS);
        users.saveLoginState(alice.id(), new LoginState(0, Optional.of(Instant.parse("2027-01-01T09:05:00Z"))));

        users.saveLoginState(alice.id(), LoginState.clear());

        assertTrue(users.findByUsername("alice").orElseThrow().loginState().isClear());
    }

    @Test
    void saveLoginStateRejectsAnUnknownUser() {
        assertThrows(IllegalArgumentException.class, () -> users.saveLoginState(99, LoginState.clear()));
    }
}
