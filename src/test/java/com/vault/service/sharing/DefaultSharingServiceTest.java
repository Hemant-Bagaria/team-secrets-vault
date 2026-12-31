package com.vault.service.sharing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
            new DefaultSharingService(secretRepository, shareRepository, users, asymmetricKeys, encryption, audit);
    private final Session alice = newSession("alice");
    private final Session bob = newSession("bob");

    @Test
    void bulkLimitCountsOnlyNewRecipientsAndNeverGrantsPartialAccess() {
        var limited = new DefaultSharingService(secretRepository, new JdbcSecretShareRepository(database, 1),
                users, asymmetricKeys, encryption, audit);
        Session carol = newSession("carol");
        long id = createSecret(alice, "token", "value", false);

        VaultException error = assertThrows(VaultException.class, () -> limited.shareWithEveryone(alice, id));
        assertTrue(error.getMessage().contains("limit of 1"));
        assertTrue(shareRepository.findRecipientIds(id).isEmpty());

        limited.share(alice, id, "bob");
        assertEquals(1, limited.shareWithEveryone(alice, id));
        assertEquals("value", secrets.reveal(carol, id));
    }

    @Test
    void everyoneIncludesOnlyCurrentAccountsAndAccessCanBeRevokedIndividually() {
        Session carol = newSession("carol");
        long secretId = createSecret(alice, "token", "value", false);

        assertEquals(2, sharing.shareWithEveryone(alice, secretId));
        Session dave = newSession("dave");
        assertFalse(shareRepository.isSharedWith(secretId, alice.user().id()));
        assertEquals("value", secrets.reveal(bob, secretId));
        assertEquals("value", secrets.reveal(carol, secretId));
        assertThrows(VaultException.class, () -> secrets.reveal(dave, secretId));

        sharing.unshare(alice, secretId, "bob");
        assertThrows(VaultException.class, () -> secrets.reveal(bob, secretId));
        assertEquals("value", secrets.reveal(carol, secretId));
        assertEquals("value", secrets.reveal(alice, secretId));
    }

    @Test
    void sharingWithEveryonePreservesExistingKeysAndAuditsOnlyNewGrants() {
        long secretId = createSecret(alice, "token", "value", false);
        sharing.share(alice, secretId, "bob");
        var originalKey = secretRepository.findWrappedKey(secretId, bob.user().id());
        Session carol = newSession("carol");

        assertEquals(1, sharing.shareWithEveryone(alice, secretId));
        assertEquals(0, sharing.shareWithEveryone(alice, secretId));
        assertEquals(originalKey, secretRepository.findWrappedKey(secretId, bob.user().id()));
        assertEquals(List.of("SECRET_SHARED_WITH_EVERYONE", "SECRET_SHARED", "SECRET_ADDED"),
                audit.historyFor(alice.user().id()).stream().map(AuditEntry::action).toList());
        assertEquals("value", secrets.reveal(carol, secretId));
    }

    @Test
    void onlyOwnersCanShareNonPrivateSecretsWithEveryone() {
        long privateId = createSecret(alice, "private", "value", true);
        long secretId = createSecret(alice, "token", "value", false);
        sharing.share(alice, secretId, "bob");
        Session carol = newSession("carol");

        assertThrows(VaultException.class, () -> sharing.shareWithEveryone(alice, privateId));
        assertThrows(VaultException.class, () -> sharing.shareWithEveryone(bob, secretId));
        assertTrue(shareRepository.findRecipientIds(privateId).isEmpty());
        assertFalse(shareRepository.isSharedWith(secretId, carol.user().id()));
    }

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
    void privateSecretsCannotBeShared() {
        long secretId = createSecret(alice, "private-key", "top-secret", true);

        VaultException error = assertThrows(VaultException.class, () -> sharing.share(alice, secretId, "bob"));

        assertEquals("Private secrets cannot be shared.", error.getMessage());
        assertTrue(secrets.listVisible(bob.user().id()).isEmpty());
        assertEquals("top-secret", secrets.reveal(alice, secretId));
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
    void unshareRotatesTheKeyAndKeepsAccessForTheOwnerAndRemainingRecipients() {
        Session carol = newSession("carol");
        long secretId = createSecret(alice, "api-key", "s3cr3t", false);
        sharing.share(alice, secretId, "bob");

        sharing.share(alice, secretId, "carol");
        String bobWrappedKey = secretRepository.findWrappedKey(secretId, bob.user().id()).orElseThrow();
        var cachedKey = asymmetricKeys.unwrapKey(bobWrappedKey, bob.privateKey());

        sharing.unshare(alice, secretId, "bob");

        assertFalse(shareRepository.isSharedWith(secretId, bob.user().id()));
        assertEquals(Optional.empty(), secretRepository.findWrappedKey(secretId, bob.user().id()));
        assertThrows(VaultException.class, () -> secrets.reveal(bob, secretId));
        assertEquals("s3cr3t", secrets.reveal(alice, secretId));
        assertEquals("s3cr3t", secrets.reveal(carol, secretId));
        String rotatedCiphertext = secretRepository.findById(secretId).orElseThrow().encryptedValue();
        assertThrows(EncryptionException.class, () -> encryption.decrypt(rotatedCiphertext, cachedKey));

        secrets.changeValue(alice, secretId, "new secret value");

        assertEquals("new secret value", secrets.reveal(carol, secretId));
        String laterCiphertext = secretRepository.findById(secretId).orElseThrow().encryptedValue();
        assertThrows(EncryptionException.class, () -> encryption.decrypt(laterCiphertext, cachedKey));
    }

    @Test
    void unshareRejectsNonSharedUserAndNonOwner() {
        long secretId = createSecret(alice, "api-key", "s3cr3t", false);

        assertThrows(VaultException.class, () -> sharing.unshare(alice, secretId, "bob"));
        sharing.share(alice, secretId, "bob");
        assertThrows(VaultException.class, () -> sharing.unshare(bob, secretId, "bob"));
    }

    @Test
    void shareAndUnshareAreWrittenToAuditLog() {
        long secretId = createSecret(alice, "api-key", "s3cr3t", false);
        sharing.share(alice, secretId, "bob");
        sharing.unshare(alice, secretId, "bob");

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
