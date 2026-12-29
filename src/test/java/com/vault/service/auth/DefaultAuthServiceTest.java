package com.vault.service.auth;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.exception.VaultException;
import com.vault.model.Session;
import com.vault.model.StoredCredentials;
import com.vault.service.crypto.AesGcmEncryptionService;
import com.vault.service.crypto.RsaKeyService;
import com.vault.repository.InMemoryUserRepository;
import com.vault.service.AuthService;
import com.vault.service.PasswordHasher;
import com.vault.service.crypto.AesGcmEncryptionService;
import com.vault.service.crypto.Pbkdf2PasswordHasher;
import java.time.Duration;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class DefaultAuthServiceTest {
    @Test
    void loginUnlocksTheStoredPrivateKeyForSecretKeyUnwrapping() {
        auth.register("alice", PASSWORD);
        StoredCredentials stored = users.findByUsername("alice").orElseThrow().credentials();
        var asymmetric = new RsaKeyService();
        var key = new AesGcmEncryptionService().newSecretKey();
        String wrapped = asymmetric.wrapKey(key, asymmetric.decodePublicKey(stored.publicKey()));

        Session session = auth.login("alice", PASSWORD);

        assertArrayEquals(key.getEncoded(), asymmetric.unwrapKey(wrapped, session.privateKey()).getEncoded());
    }

    private static final String PASSWORD = "Correct-Horse-9";

    private final MutableClock clock = new MutableClock();
    private final InMemoryUserRepository users = new InMemoryUserRepository();
    private final AuthService auth = new DefaultAuthService(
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
    void registerRejectsANullPassword() {
        assertThrows(VaultException.class, () -> auth.register("alice", null));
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
    void registerRejectsEmbeddedSpacesAndUnsupportedSymbols() {
        assertThrows(VaultException.class, () -> auth.register("alice smith", PASSWORD));
        assertThrows(VaultException.class, () -> auth.register("alice@vault", PASSWORD));
    }

    @Test
    void registerRejectsATakenUsernameIgnoringLetterCase() {
        auth.register("alice", PASSWORD);

        assertThrows(VaultException.class, () -> auth.register("ALICE", PASSWORD));
    }

    @Test
    void loginReturnsTheRegisteredUser() {
        auth.register("alice", PASSWORD);

        assertEquals("alice", auth.login("alice", PASSWORD).user().username());
    }

    @Test
    void loginIgnoresSpacesAroundTheUsername() {
        auth.register("alice", PASSWORD);

        assertEquals("alice", auth.login("  alice ", PASSWORD).user().username());
    }

    @Test
    void loginRebuildsTheMasterKeyFromTheStoredSalt() {
        auth.register("alice", PASSWORD);
        byte[] salt = Base64.getDecoder().decode(users.findByUsername("alice").orElseThrow().credentials().keyMaterial());
        var expected = FastCrypto.keyManagement().deriveWrappingKey(PASSWORD, salt);

        assertArrayEquals(expected.getEncoded(), auth.login("alice", PASSWORD).masterKey().getEncoded());
    }

    @Test
    void signupRecoveryKeyRebuildsTheSameMasterKeyAsLogin() {
        String recoveryKey = auth.register("alice", PASSWORD);
        var session = auth.login("alice", PASSWORD);

        assertArrayEquals(session.masterKey().getEncoded(),
                auth.recoverMasterKey("alice", recoveryKey).getEncoded());
    }

    @Test
    void wrongRecoveryKeyFails() {
        auth.register("alice", PASSWORD);
        String otherRecoveryKey = auth.register("bob", PASSWORD);

        VaultException error = assertThrows(VaultException.class, () -> auth.recoverMasterKey("alice", otherRecoveryKey));

        assertEquals("Invalid username or recovery key.", error.getMessage());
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

        assertTrue(users.findByUsername("alice").orElseThrow().loginState().lockedUntil().isPresent());
        assertEquals("Invalid username or password.", error.getMessage());
    }

    @Test
    void lockedAndUnknownAccountsBothPerformPasswordVerification() {
        auth.register("alice", PASSWORD);
        failLogins(5);
        var checks = new AtomicInteger();
        PasswordHasher realHasher = new Pbkdf2PasswordHasher();
        PasswordHasher countingHasher = new PasswordHasher() {
            @Override
            public String hash(String password) {
                return realHasher.hash(password);
            }

            @Override
            public boolean matches(String password, String storedHashText) {
                checks.incrementAndGet();
                return realHasher.matches(password, storedHashText);
            }
        };
        var credentials = new AccountCredentials(countingHasher, FastCrypto.keyManagement(),
                new AesGcmEncryptionService(), new com.vault.service.crypto.RsaKeyService(1024));
        var service = new DefaultAuthService(users, credentials,
                new LoginLockService(users, new LoginLockPolicy(clock)));

        VaultException unknown = assertThrows(VaultException.class, () -> service.login("nobody", PASSWORD));
        assertEquals(1, checks.get());
        VaultException locked = assertThrows(VaultException.class, () -> service.login("alice", PASSWORD));
        assertEquals(2, checks.get());
        assertEquals("Invalid username or password.", unknown.getMessage());
        assertEquals(unknown.getMessage(), locked.getMessage());
    }

    @Test
    void accountOpensAgainAfterTheLockTime() {
        auth.register("alice", PASSWORD);
        failLogins(5);

        clock.advance(Duration.ofMinutes(5));

        assertEquals("alice", auth.login("alice", PASSWORD).user().username());
    }

    @Test
    void fourFailedLoginsDoNotLockTheAccount() {
        auth.register("alice", PASSWORD);
        failLogins(4);

        assertEquals("alice", auth.login("alice", PASSWORD).user().username());
    }

    @Test
    void successfulLoginResetsTheFailedCount() {
        auth.register("alice", PASSWORD);
        failLogins(4);
        auth.login("alice", PASSWORD);
        failLogins(4);

        assertEquals("alice", auth.login("alice", PASSWORD).user().username());
    }

    private void failLogins(int count) {
        for (int i = 0; i < count; i++) {
            assertThrows(VaultException.class, () -> auth.login("alice", "Wrong-Pass-1"));
        }
    }
}
