package com.vault.service.placeholder;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.vault.exception.VaultException;
import org.junit.jupiter.api.Test;

class DevelopmentAuthServiceTest {
    private final DevelopmentAuthService auth = new DevelopmentAuthService();

    @Test
    void loginReturnsTheRegisteredUser() {
        auth.register("alice", "pw");

        assertEquals("alice", auth.login("alice", "pw").username());
    }

    @Test
    void loginRejectsAWrongPassword() {
        auth.register("alice", "pw");

        assertThrows(VaultException.class, () -> auth.login("alice", "wrong"));
    }

    @Test
    void loginRejectsAnUnknownUser() {
        assertThrows(VaultException.class, () -> auth.login("nobody", "pw"));
    }

    @Test
    void registerRejectsATakenUsername() {
        auth.register("alice", "pw");

        assertThrows(VaultException.class, () -> auth.register("alice", "other"));
    }

    @Test
    void registerRejectsABlankUsername() {
        assertThrows(VaultException.class, () -> auth.register("  ", "pw"));
    }

    @Test
    void registerRejectsAnEmptyOrBlankMasterPassword() {
        assertThrows(VaultException.class, () -> auth.register("alice", ""));
        assertThrows(VaultException.class, () -> auth.register("alice", "   "));
    }

    @Test
    void usernamesAreCaseInsensitiveButKeepTheirOriginalDisplayCase() {
        auth.register("Alice", "pw");

        assertThrows(VaultException.class, () -> auth.register("ALICE", "other"));
        assertEquals("Alice", auth.login("alice", "pw").username());
    }

    @Test
    void eachAccountReceivesADifferentRecoveryKey() {
        assertNotEquals(auth.register("alice", "pw"), auth.register("bob", "pw"));
    }
}
