package com.vault.service.secret;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.exception.DatabaseException;
import com.vault.exception.EncryptionException;
import com.vault.exception.VaultException;
import com.vault.model.AccessLevel;
import com.vault.model.AuditEntry;
import com.vault.model.NewSecret;
import com.vault.model.SecretSummary;
import com.vault.model.Session;
import com.vault.model.StoredCredentials;
import com.vault.model.User;
import com.vault.repository.jdbc.Database;
import com.vault.repository.jdbc.JdbcAuditLogRepository;
import com.vault.repository.jdbc.JdbcSecretRepository;
import com.vault.repository.jdbc.JdbcSecretShareRepository;
import com.vault.repository.jdbc.JdbcUserRepository;
import com.vault.repository.jdbc.TestDatabase;
import com.vault.service.audit.DefaultAuditService;
import com.vault.service.auth.AccountCredentials;
import com.vault.service.auth.DefaultAuthService;
import com.vault.service.auth.LoginLockPolicy;
import com.vault.service.auth.LoginLockService;
import com.vault.service.crypto.AesGcmEncryptionService;
import com.vault.service.crypto.Pbkdf2KeyManagementService;
import com.vault.service.crypto.Pbkdf2PasswordHasher;
import java.sql.SQLException;
import java.time.Clock;
import com.vault.service.crypto.RsaKeyService;
import java.security.KeyPair;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class DefaultSecretServiceTest {
    private final Database database = TestDatabase.createWithSchema();
    private final JdbcSecretRepository secretRepository = new JdbcSecretRepository(database);
    private final JdbcSecretShareRepository shareRepository = new JdbcSecretShareRepository(database);
    private final AesGcmEncryptionService encryption = new AesGcmEncryptionService();
    private final RsaKeyService asymmetricKeys = new RsaKeyService(1024);
    private final DefaultAuditService audit = new DefaultAuditService(new JdbcAuditLogRepository(database));
    private final DefaultSecretService secrets =
            new DefaultSecretService(secretRepository, shareRepository, encryption, asymmetricKeys, audit);
    private final Session alice = newSession("alice");
    private final Session bob = newSession("bob");

    @AfterEach
    void closeDatabase() {
        database.close();
    }

    @Test
    void ownerCanRevealASecretTheyAdded() {
        secrets.createSecret(alice, publicSecret("db", "hunter2"));

        assertEquals("hunter2", secrets.reveal(alice, idOf(alice, "db")));
    }

    @Test
    void theStoredValueIsNotPlainText() {
        secrets.createSecret(alice, publicSecret("db", "hunter2"));

        String stored = secretRepository.findById(idOf(alice, "db")).orElseThrow().encryptedValue();

        assertFalse(stored.contains("hunter2"));
    }

    @Test
    void addRejectsAnEmptyValue() {
        assertThrows(VaultException.class, () -> secrets.createSecret(alice, publicSecret("db", "")));
    }

    @Test
    void addRejectsTheSameNameForTheSameOwnerIgnoringLetterCase() {
        secrets.createSecret(alice, publicSecret("db", "one"));

        assertThrows(VaultException.class, () -> secrets.createSecret(alice, publicSecret("DB", "two")));
    }

    @Test
    void differentOwnersMayUseTheSameName() {
        secrets.createSecret(alice, publicSecret("db", "one"));

        secrets.createSecret(bob, publicSecret("db", "two"));

        assertEquals("two", secrets.reveal(bob, idOf(bob, "db")));
    }

    @Test
    void revealFailsForSomeoneWhoHasNoKeyForTheSecret() {
        secrets.createSecret(alice, publicSecret("db", "hunter2"));
        long secretId = idOf(alice, "db");

        VaultException error = assertThrows(VaultException.class, () -> secrets.reveal(bob, secretId));

        assertEquals("You do not have access to this secret.", error.getMessage());
    }

    @Test
    void revealFailsWithTheWrongMasterKey() {
        secrets.createSecret(alice, publicSecret("db", "hunter2"));
        long secretId = idOf(alice, "db");
        KeyPair otherKeys = asymmetricKeys.newKeyPair();
        Session aliceWithAnotherKey = new Session(alice.user(), encryption.newSecretKey(),
                otherKeys.getPublic(), otherKeys.getPrivate());

        assertThrows(EncryptionException.class, () -> secrets.reveal(aliceWithAnotherKey, secretId));
    }

    @Test
    void revealFailsForASecretThatDoesNotExist() {
        assertThrows(VaultException.class, () -> secrets.reveal(alice, 99));
    }

    @Test
    void changeValueMakesRevealReturnTheNewValue() {
        secrets.createSecret(alice, publicSecret("db", "old"));
        long secretId = idOf(alice, "db");

        secrets.changeValue(alice, secretId, "new");

        assertEquals("new", secrets.reveal(alice, secretId));
    }

    @Test
    void changeValueKeepsTheSameKey() {
        secrets.createSecret(alice, publicSecret("db", "old"));
        long secretId = idOf(alice, "db");
        Optional<String> keyBefore = secretRepository.findWrappedKey(secretId, alice.user().id());

        secrets.changeValue(alice, secretId, "new");

        assertEquals(keyBefore, secretRepository.findWrappedKey(secretId, alice.user().id()));
    }

    @Test
    void onlyTheOwnerCanChangeASecret() {
        secrets.createSecret(alice, publicSecret("db", "old"));
        long secretId = idOf(alice, "db");

        assertThrows(VaultException.class, () -> secrets.changeValue(bob, secretId, "new"));
    }

    @Test
    void deleteRemovesTheSecret() {
        secrets.createSecret(alice, publicSecret("db", "hunter2"));

        secrets.delete(alice.user().id(), idOf(alice, "db"));

        assertTrue(secrets.listOwned(alice.user().id()).isEmpty());
    }

    @Test
    void onlyTheOwnerCanDeleteASecret() {
        secrets.createSecret(alice, publicSecret("db", "hunter2"));
        long secretId = idOf(alice, "db");

        assertThrows(VaultException.class, () -> secrets.delete(bob.user().id(), secretId));
    }

    @Test
    void listVisibleShowsOthersPublicSecretsButNotTheirPrivateOnes() {
        secrets.createSecret(alice, publicSecret("alice public", "x"));
        secrets.createSecret(alice, new NewSecret("alice private", "x", Optional.empty(), true));

        List<String> names = secrets.listVisible(bob.user().id()).stream().map(SecretSummary::name).toList();

        assertEquals(List.of("alice public"), names);
    }

    @Test
    void listVisibleMarksOwnSecretsAsOwnedAndOthersAsNoAccess() {
        secrets.createSecret(alice, publicSecret("alice secret", "x"));
        secrets.createSecret(bob, publicSecret("bob secret", "x"));

        List<AccessLevel> levels = secrets.listVisible(alice.user().id()).stream()
                .map(SecretSummary::accessLevel).toList();

        assertEquals(List.of(AccessLevel.OWNER, AccessLevel.NONE), levels);
    }

    @Test
    void listRequestableLeavesOutOwnSecrets() {
        secrets.createSecret(alice, publicSecret("alice secret", "x"));
        secrets.createSecret(bob, publicSecret("bob secret", "x"));

        List<String> names = secrets.listRequestable(alice.user().id()).stream().map(SecretSummary::name).toList();

        assertEquals(List.of("bob secret"), names);
    }

    @Test
    void everyActionIsWrittenToTheAuditLogWithTheSecretName() {
        secrets.createSecret(alice, publicSecret("db", "old"));
        long secretId = idOf(alice, "db");
        secrets.reveal(alice, secretId);
        secrets.changeValue(alice, secretId, "new");
        secrets.delete(alice.user().id(), secretId);

        List<AuditEntry> history = audit.historyFor(alice.user().id());

        assertEquals(List.of("SECRET_DELETED", "SECRET_CHANGED", "SECRET_REVEALED", "SECRET_ADDED"),
                history.stream().map(AuditEntry::action).toList());
        assertEquals(Optional.of("db"), history.get(0).secretName());
    }

    @Test
    void signupRecoveryKeyCanRevealAnExistingSecret() {
        var accounts = new JdbcUserRepository(database);
        var credentials = new AccountCredentials(new Pbkdf2PasswordHasher(),
                new Pbkdf2KeyManagementService(1_000), encryption, asymmetricKeys);
        var auth = new DefaultAuthService(accounts, credentials,
                new LoginLockService(accounts, new LoginLockPolicy(Clock.systemUTC())));
        String password = "  Recoverable-pass9  ";
        String recoveryKey = auth.register("recovery-test", password);
        Session original = auth.login("recovery-test", password);
        String value = "  exact secret value  ";
        secrets.createSecret(original, publicSecret("token", value));
        long secretId = idOf(original, "token");
        StoredCredentials stored = accounts.findByUsername("recovery-test").orElseThrow().credentials();
        var recoveredKey = auth.recoverMasterKey("recovery-test", recoveryKey);
        Session recovered = new Session(original.user(), recoveredKey, credentials.publicKey(stored),
                credentials.privateKey(recoveredKey, stored));

        assertEquals(value, secrets.reveal(recovered, secretId));
    }

    @Test
    void failedCreateAuditRollsBackTheSecretAndItsOwnerKey() throws SQLException {
        preventAuditAction("SECRET_ADDED");

        assertThrows(DatabaseException.class, () -> secrets.createSecret(alice, publicSecret("db", "initial")));

        assertTrue(secrets.listOwned(alice.user().id()).isEmpty());
        assertTrue(audit.historyFor(alice.user().id()).isEmpty());
    }

    @Test
    void failedChangeAuditRollsBackTheNewValue() throws SQLException {
        secrets.createSecret(alice, publicSecret("db", "initial"));
        long id = idOf(alice, "db");
        preventAuditAction("SECRET_CHANGED");

        assertThrows(DatabaseException.class, () -> secrets.changeValue(alice, id, "new"));

        assertEquals(List.of("SECRET_ADDED"), audit.historyFor(alice.user().id()).stream()
                .map(AuditEntry::action).toList());
        assertEquals("initial", secrets.reveal(alice, id));
    }

    @Test
    void failedDeleteAuditRestoresTheSecretAndItsOwnerKey() throws SQLException {
        secrets.createSecret(alice, publicSecret("db", "initial"));
        long id = idOf(alice, "db");
        preventAuditAction("SECRET_DELETED");

        assertThrows(DatabaseException.class, () -> secrets.delete(alice.user().id(), id));

        assertEquals(List.of("SECRET_ADDED"), audit.historyFor(alice.user().id()).stream()
                .map(AuditEntry::action).toList());
        assertEquals("initial", secrets.reveal(alice, id));
    }

    private void preventAuditAction(String action) throws SQLException {
        try (var connection = database.openConnection(); var statement = connection.createStatement()) {
            statement.execute("ALTER TABLE audit_logs ADD CHECK (action <> '" + action + "')");
        }
    }

    private Session newSession(String username) {
        KeyPair keyPair = asymmetricKeys.newKeyPair();
        long id = new JdbcUserRepository(database)
                .create(username, new StoredCredentials("hash", "salt", "recovery",
                        asymmetricKeys.encodePublicKey(keyPair.getPublic()), "enc-priv")).id();
        return new Session(new User(id, username), encryption.newSecretKey(),
                keyPair.getPublic(), keyPair.getPrivate());
    }

    private NewSecret publicSecret(String name, String value) {
        return new NewSecret(name, value, Optional.empty(), false);
    }

    private long idOf(Session session, String name) {
        return secrets.listOwned(session.user().id()).stream()
                .filter(summary -> summary.name().equals(name))
                .findFirst().orElseThrow().id();
    }
}
