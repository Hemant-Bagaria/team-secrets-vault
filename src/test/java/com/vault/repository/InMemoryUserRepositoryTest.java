package com.vault.repository;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.exception.VaultException;
import com.vault.model.LoginState;
import com.vault.model.StoredCredentials;
import com.vault.model.UserAccount;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class InMemoryUserRepositoryTest {
    private static final StoredCredentials CREDENTIALS = new StoredCredentials("hash", "salt", "recovery", "public", "private");

    private final InMemoryUserRepository users = new InMemoryUserRepository();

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
    void findByUsernameReturnsTheCreatedUser() {
        UserAccount alice = users.create("alice", CREDENTIALS);

        assertEquals(Optional.of(alice), users.findByUsername("alice"));
    }

    @Test
    void findByUsernameIgnoresLetterCase() {
        users.create("Alice", CREDENTIALS);

        assertTrue(users.existsByUsername("aLiCe"));
    }

    @Test
    void createRejectsACaseInsensitiveDuplicateWithoutReplacingTheAccount() {
        UserAccount original = users.create("Alice", CREDENTIALS);

        assertThrows(VaultException.class, () -> users.create("alice", CREDENTIALS));
        assertEquals(Optional.of(original), users.findByUsername("ALICE"));
    }

    @Test
    void findByUsernameReturnsEmptyForAnUnknownUser() {
        assertEquals(Optional.empty(), users.findByUsername("nobody"));
    }

    @Test
    void saveLoginStateIsKept() {
        UserAccount alice = users.create("alice", CREDENTIALS);
        LoginState locked = new LoginState(0, Optional.of(Instant.parse("2027-01-01T09:05:00Z")));

        users.saveLoginState(alice.id(), locked);

        assertEquals(locked, users.findByUsername("alice").orElseThrow().loginState());
    }

    @Test
    void saveLoginStateRejectsAnUnknownUser() {
        assertThrows(IllegalArgumentException.class, () -> users.saveLoginState(99, LoginState.clear()));
    }

    @Test
    void existsByUsernameIsFalseWhenNobodyIsRegistered() {
        assertFalse(users.existsByUsername("alice"));
    }
}
