package com.vault.repository.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.model.LoginState;
import com.vault.model.StoredCredentials;
import com.vault.model.UserAccount;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class JdbcUserRepositoryTest {
    private static final StoredCredentials CREDENTIALS = new StoredCredentials("hash", "salt", "recovery");

    private final JdbcUserRepository users = new JdbcUserRepository(TestDatabase.createWithSchema());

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
    void findByUsernameReturnsEmptyForAnUnknownUser() {
        assertEquals(Optional.empty(), users.findByUsername("nobody"));
    }

    @Test
    void existsByUsernameIsFalseWhenNobodyIsRegistered() {
        assertFalse(users.existsByUsername("alice"));
    }

    @Test
    void saveLoginStateKeepsFailedAttemptsAndLockTime() {
        UserAccount alice = users.create("alice", CREDENTIALS);
        LoginState locked = new LoginState(3, Optional.of(Instant.parse("2027-01-01T09:05:00.123Z")));

        users.saveLoginState(alice.id(), locked);

        assertEquals(locked, users.findByUsername("alice").orElseThrow().loginState());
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
