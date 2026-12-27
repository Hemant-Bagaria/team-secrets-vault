package com.vault.service.sharing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
import com.vault.service.crypto.AesGcmEncryptionService;
import com.vault.service.crypto.RsaKeyService;
import com.vault.service.secret.DefaultSecretService;
import java.security.KeyPair;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class DefaultSharingServiceTest {
    private final Database database = TestDatabase.createWithSchema();
    private final JdbcUserRepository users = new JdbcUserRepository(database);
    private final JdbcSecretRepository secretRepository = new JdbcSecretRepository(database);
    private final JdbcSecretShareRepository shareRepository = new JdbcSecretShareRepository(database);
    private final AesGcmEncryptionService encryption = new AesGcmEncryptionService();
    private final RsaKeyService asymmetricKeys = new RsaKeyService(1024);
    private final DefaultAuditService audit = new DefaultAuditService(new JdbcAuditLogRepository(database));
    private final DefaultSecretService secrets =
            new DefaultSecretService(secretRepository, shareRepository, encryption, asymmetricKeys, audit);
    private final DefaultSharingService sharing =
            new DefaultSharingService(secretRepository, shareRepository, users, asymmetricKeys, audit);
    private final Session alice = newSession("alice");
    private final Session bob = newSession("bob");

    @Test
    void sharedUserCanSeeAndRevealTheSecret() {
        long secretId = createSecret(alice, "api-key", "s3cr3t", false);

        sharing.share(alice, secretId, "bob");

        assertEquals("s3cr3t", secrets.reveal(bob, secretId));
        SecretSummary bobView = secrets.listSharedWith(bob.user().id()).get(0);
        assertEquals("api-key", bobView.name());
        assertEquals(AccessLevel.SHARED, bobView.accessLevel());
    }

    @Test
    void sharingAPrivateSecretMakesItVisibleOnlyToTheSharedUser() {
        Session carol = newSession("carol");
        long secretId = createSecret(alice, "private-key", "top-secret", true);

        sharing.share(alice, secretId, "bob");

        assertEquals("top-secret", secrets.reveal(bob, secretId));
        assertTrue(secrets.listVisible(carol.user().id()).isEmpty());
    }

    @Test
    void sharedUserCannotChangeOrDeleteOrReshareTheSecret() {
        long secretId = createSecret(alice, "api-key", "s3cr3t", false);
        sharing.share(alice, secretId, "bob");

        assertThrows(VaultException.class, () -> secrets.changeValue(bob, secretId, "hacked"));
        assertThrows(VaultException.class, () -> secrets.delete(bob.user().id(), secretId));
        assertThrows(VaultException.class, () -> sharing.share(bob, secretId, "alice"));
    }

    @Test
    void sharedSecretNoLongerAppearsInRequestableList() {
        long secretId = createSecret(alice, "api-key", "s3cr3t", false);

        sharing.share(alice, secretId, "bob");

        assertTrue(secrets.listRequestable(bob.user().id()).isEmpty());
    }

    @Test
    void shareRejectsSelfUnknownUserAndDuplicateShare() {
        long secretId = createSecret(alice, "api-key", "s3cr3t", false);

        assertThrows(VaultException.class, () -> sharing.share(alice, secretId, "alice"));
        assertThrows(VaultException.class, () -> sharing.share(alice, secretId, "nobody"));

        sharing.share(alice, secretId, "bob");
        assertThrows(VaultException.class, () -> sharing.share(alice, secretId, "BOB"));
    }

    @Test
    void unshareRemovesShareAndWrappedKeySoUserCannotRevealAnymore() {
        long secretId = createSecret(alice, "api-key", "s3cr3t", false);
        sharing.share(alice, secretId, "bob");

        sharing.unshare(alice.user().id(), secretId, "bob");

        assertFalse(shareRepository.isSharedWith(secretId, bob.user().id()));
        assertEquals(Optional.empty(), secretRepository.findWrappedKey(secretId, bob.user().id()));
        assertThrows(VaultException.class, () -> secrets.reveal(bob, secretId));
    }

    @Test
    void unshareRejectsNonSharedUserAndNonOwner() {
        long secretId = createSecret(alice, "api-key", "s3cr3t", false);

        assertThrows(VaultException.class, () -> sharing.unshare(alice.user().id(), secretId, "bob"));
        sharing.share(alice, secretId, "bob");
        assertThrows(VaultException.class, () -> sharing.unshare(bob.user().id(), secretId, "bob"));
    }

    @Test
    void shareAndUnshareAreWrittenToAuditLog() {
        long secretId = createSecret(alice, "api-key", "s3cr3t", false);
        sharing.share(alice, secretId, "bob");
        sharing.unshare(alice.user().id(), secretId, "bob");

        List<String> actions = audit.historyFor(alice.user().id()).stream().map(AuditEntry::action).toList();

        assertEquals(List.of("SECRET_UNSHARED", "SECRET_SHARED", "SECRET_ADDED"), actions);
    }

    private long createSecret(Session owner, String name, String value, boolean isPrivate) {
        secrets.createSecret(owner, new NewSecret(name, value, Optional.empty(), isPrivate));
        return secrets.listOwned(owner.user().id()).stream()
                .filter(s -> s.name().equals(name))
                .findFirst().orElseThrow().id();
    }

    private Session newSession(String username) {
        KeyPair keyPair = asymmetricKeys.newKeyPair();
        long id = users.create(username, new StoredCredentials("hash", "salt", "recovery",
                asymmetricKeys.encodePublicKey(keyPair.getPublic()), "enc-priv")).id();
        return new Session(new User(id, username), encryption.newSecretKey(),
                keyPair.getPublic(), keyPair.getPrivate());
    }
}
