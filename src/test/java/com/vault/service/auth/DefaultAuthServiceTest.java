package com.vault.service.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.exception.VaultException;
import com.vault.repository.InMemoryUserRepository;
import java.time.Duration;
import org.junit.jupiter.api.Test;

class DefaultAuthServiceTest {
    private static final String PASSWORD = "Correct-Horse-9";

    private final MutableClock clock = new MutableClock();
    private final InMemoryUserRepository users = new InMemoryUserRepository();
    private final DefaultAuthService auth = new DefaultAuthService(
            users,
            FastCrypto.accountCredentials(),
            new LoginLockService(users, new LoginLockPolicy(clock)));

    @Test
    void registerReturnsTheRecoveryKey() {
        assertEquals(29, auth.register("alice", PASSWORD).length());
    }

    @Test
    void registerRejectsAWeakPassword() {
        assertThrows(VaultException.class, () -> auth.register("alice", "weak"));
    }

    @Test
    void registerRejectsAnEmptyUsername() {
        assertThrows(VaultException.class, () -> auth.register("   ", PASSWORD));
    }

    @Test
    void registerRejectsAUsernameThatIsTooLong() {
        assertThrows(VaultException.class, () -> auth.register("a".repeat(51), PASSWORD));
    }

    @Test
    void registerRejectsATakenUsernameIgnoringLetterCase() {
        auth.register("alice", PASSWORD);

        assertThrows(VaultException.class, () -> auth.register("ALICE", PASSWORD));
    }

    @Test
    void loginReturnsTheRegisteredUser() {
        auth.register("alice", PASSWORD);

        assertEquals("alice", auth.login("alice", PASSWORD).username());
    }

    @Test
    void loginIgnoresSpacesAroundTheUsername() {
        auth.register("alice", PASSWORD);

        assertEquals("alice", auth.login("  alice ", PASSWORD).username());
    }

    @Test
    void loginRejectsAWrongPassword() {
        auth.register("alice", PASSWORD);

        VaultException error = assertThrows(VaultException.class, () -> auth.login("alice", "Wrong-Pass-1"));

        assertEquals("Invalid username or password.", error.getMessage());
    }

    @Test
    void loginRejectsAnUnknownUserWithTheSameMessage() {
        VaultException error = assertThrows(VaultException.class, () -> auth.login("nobody", PASSWORD));

        assertEquals("Invalid username or password.", error.getMessage());
    }

    @Test
    void accountIsLockedAfterFiveFailedLogins() {
        auth.register("alice", PASSWORD);
        failLogins(5);

        VaultException error = assertThrows(VaultException.class, () -> auth.login("alice", PASSWORD));

        assertTrue(error.getMessage().contains("locked"));
    }

    @Test
    void lockedMessageSaysHowLongToWait() {
        auth.register("alice", PASSWORD);
        failLogins(5);

        VaultException error = assertThrows(VaultException.class, () -> auth.login("alice", PASSWORD));

        assertTrue(error.getMessage().contains("5 minute"));
    }

    @Test
    void accountOpensAgainAfterTheLockTime() {
        auth.register("alice", PASSWORD);
        failLogins(5);

        clock.advance(Duration.ofMinutes(5));

        assertEquals("alice", auth.login("alice", PASSWORD).username());
    }

    @Test
    void fourFailedLoginsDoNotLockTheAccount() {
        auth.register("alice", PASSWORD);
        failLogins(4);

        assertEquals("alice", auth.login("alice", PASSWORD).username());
    }

    @Test
    void successfulLoginResetsTheFailedCount() {
        auth.register("alice", PASSWORD);
        failLogins(4);
        auth.login("alice", PASSWORD);
        failLogins(4);

        assertEquals("alice", auth.login("alice", PASSWORD).username());
    }

    private void failLogins(int count) {
        for (int i = 0; i < count; i++) {
            assertThrows(VaultException.class, () -> auth.login("alice", "Wrong-Pass-1"));
        }
    }
}
