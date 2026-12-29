package com.vault.service.transfer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.exception.VaultException;
import com.vault.model.AuditEntry;
import com.vault.model.NewSecret;
import com.vault.model.PendingTransferView;
import com.vault.model.Session;
import com.vault.model.StoredCredentials;
import com.vault.model.User;
import com.vault.repository.jdbc.Database;
import com.vault.repository.jdbc.JdbcAuditLogRepository;
import com.vault.repository.jdbc.JdbcOwnershipTransferRepository;
import com.vault.repository.jdbc.JdbcSecretRepository;
import com.vault.repository.jdbc.JdbcSecretShareRepository;
import com.vault.repository.jdbc.JdbcUserRepository;
import com.vault.repository.jdbc.TestDatabase;
import com.vault.service.audit.DefaultAuditService;
import com.vault.service.crypto.AesGcmEncryptionService;
import com.vault.service.crypto.RsaKeyService;
import com.vault.service.secret.DefaultSecretService;
import com.vault.service.sharing.DefaultSharingService;
import java.security.KeyPair;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class DefaultTransferServiceTest {
    private final Database database = TestDatabase.createWithSchema();
    private final JdbcUserRepository users = new JdbcUserRepository(database);
    private final JdbcSecretRepository secretRepository = new JdbcSecretRepository(database);
    private final JdbcSecretShareRepository shareRepository = new JdbcSecretShareRepository(database);
    private final JdbcOwnershipTransferRepository transferRepository = new JdbcOwnershipTransferRepository(database);
    private final AesGcmEncryptionService encryption = new AesGcmEncryptionService();
    private final RsaKeyService asymmetricKeys = new RsaKeyService(1024);
    private final DefaultAuditService audit = new DefaultAuditService(new JdbcAuditLogRepository(database));
    private final DefaultSecretService secrets =
            new DefaultSecretService(secretRepository, shareRepository, encryption, asymmetricKeys, audit);
    private final DefaultSharingService sharing =
            new DefaultSharingService(secretRepository, shareRepository, users, asymmetricKeys, encryption, audit);
    private final DefaultTransferService transfers =
            new DefaultTransferService(transferRepository, secretRepository, users, asymmetricKeys, audit);
    private final Session alice = newSession("alice");
    private final Session bob = newSession("bob");

    @Test
    void pendingTransferDoesNotChangeOwnershipUntilAccepted() {
        long secretId = createSecret(alice, "prod-db", "pw123", false);

        transfers.transferSecret(alice, secretId, "bob");

        assertEquals(alice.user().id(), secretRepository.findById(secretId).orElseThrow().ownerId());
        assertEquals("pw123", secrets.reveal(alice, secretId));
        assertThrows(VaultException.class, () -> secrets.reveal(bob, secretId));
    }

    @Test
    void acceptMovesOwnershipAndKeyToReceiverAndRemovesSenderAccess() {
        long secretId = createSecret(alice, "prod-db", "pw123", false);
        transfers.transferSecret(alice, secretId, "bob");
        long transferId = transfers.pendingForReceiver(bob.user().id()).get(0).id();

        transfers.accept(bob.user().id(), transferId);

        assertEquals(bob.user().id(), secretRepository.findById(secretId).orElseThrow().ownerId());
        assertEquals("pw123", secrets.reveal(bob, secretId));
        assertThrows(VaultException.class, () -> secrets.reveal(alice, secretId));
        assertTrue(transfers.pendingForReceiver(bob.user().id()).isEmpty());
    }

    @Test
    void acceptingAPrivateSecretKeepsItPrivate() {
        Session carol = newSession("carol");
        long secretId = createSecret(alice, "private-key", "secret", true);
        transfers.transferSecret(alice, secretId, "bob");
        long transferId = transfers.pendingForReceiver(bob.user().id()).get(0).id();

        transfers.accept(bob.user().id(), transferId);

        assertTrue(secretRepository.findById(secretId).orElseThrow().isPrivate());
        assertTrue(secrets.listVisible(carol.user().id()).isEmpty());
        assertEquals("secret", secrets.reveal(bob, secretId));
    }

    @Test
    void acceptWorksWhenReceiverPreviouslyHadSharedAccess() {
        long secretId = createSecret(alice, "shared-db", "pw123", false);
        sharing.share(alice, secretId, "bob");
        transfers.transferSecret(alice, secretId, "bob");
        long transferId = transfers.pendingForReceiver(bob.user().id()).get(0).id();

        transfers.accept(bob.user().id(), transferId);

        assertEquals(bob.user().id(), secretRepository.findById(secretId).orElseThrow().ownerId());
        assertTrue(shareRepository.findSharedSecretIds(bob.user().id()).isEmpty());
        assertEquals("pw123", secrets.reveal(bob, secretId));
    }

    @Test
    void acceptingATransferPreservesThirdPartyShares() {
        Session carol = newSession("carol");
        long secretId = createSecret(alice, "shared-db", "original", false);
        sharing.share(alice, secretId, "carol");
        transfers.transferSecret(alice, secretId, "bob");
        secrets.changeValue(alice, secretId, "updated while pending");

        transfers.accept(bob.user().id(), transfers.pendingForReceiver(bob.user().id()).get(0).id());

        assertEquals("updated while pending", secrets.reveal(bob, secretId));
        assertEquals("updated while pending", secrets.reveal(carol, secretId));
        assertTrue(shareRepository.isSharedWith(secretId, carol.user().id()));
    }

    @Test
    void transferAllMovesAllSecretsInOneAcceptAndRejectsDuplicateBatch() {
        long first = createSecret(alice, "one", "v1", false);
        long second = createSecret(alice, "two", "v2", true);

        transfers.transferAllSecrets(alice, "bob");

        assertThrows(VaultException.class, () -> transfers.transferAllSecrets(alice, "bob"));
        List<PendingTransferView> pending = transfers.pendingForReceiver(bob.user().id());
        assertEquals(1, pending.size());
        assertEquals("All secrets (2 secrets)", pending.get(0).description());

        transfers.accept(bob.user().id(), pending.get(0).id());

        assertEquals("v1", secrets.reveal(bob, first));
        assertEquals("v2", secrets.reveal(bob, second));
        assertTrue(secrets.listOwned(alice.user().id()).isEmpty());
    }

    @Test
    void transferAllRollsBackCompletelyIfReceiverHasNameConflict() {
        createSecret(alice, "alpha", "a", false);
        createSecret(alice, "beta", "b", false);
        createSecret(bob, "beta", "b-bob", false);

        transfers.transferAllSecrets(alice, "bob");
        long transferId = transfers.pendingForReceiver(bob.user().id()).get(0).id();

        assertThrows(VaultException.class, () -> transfers.accept(bob.user().id(), transferId));
        assertEquals(2, secrets.listOwned(alice.user().id()).size());
    }

    @Test
    void rejectLeavesOwnershipWithSender() {
        long secretId = createSecret(alice, "prod-db", "pw123", false);
        transfers.transferSecret(alice, secretId, "bob");
        long transferId = transfers.pendingForReceiver(bob.user().id()).get(0).id();

        transfers.reject(bob.user().id(), transferId);

        assertEquals(alice.user().id(), secretRepository.findById(secretId).orElseThrow().ownerId());
        assertEquals("pw123", secrets.reveal(alice, secretId));
        assertTrue(transfers.pendingForReceiver(bob.user().id()).isEmpty());
    }

    @Test
    void transferRulesRejectSelfUnknownUserAndAlreadyPendingSecret() {
        long secretId = createSecret(alice, "prod-db", "pw123", false);

        assertThrows(VaultException.class, () -> transfers.transferSecret(alice, secretId, "alice"));
        assertThrows(VaultException.class, () -> transfers.transferSecret(alice, secretId, "nobody"));

        transfers.transferSecret(alice, secretId, "bob");
        assertThrows(VaultException.class, () -> transfers.transferSecret(alice, secretId, "bob"));
        assertThrows(VaultException.class, () -> transfers.transferAllSecrets(alice, "bob"));
    }

    @Test
    void transferActionsAreWrittenToAuditLog() {
        long secretId = createSecret(alice, "prod-db", "pw123", false);
        transfers.transferSecret(alice, secretId, "bob");
        long transferId = transfers.pendingForReceiver(bob.user().id()).get(0).id();
        transfers.accept(bob.user().id(), transferId);

        List<String> actions = audit.historyFor(bob.user().id()).stream().map(AuditEntry::action).toList();
        assertTrue(actions.contains("TRANSFER_ACCEPTED"));
    }

    @Test
    void revokingAShareInvalidatesAPendingTransferUntilItIsRecreated() {
        Session carol = newSession("carol");
        long secretId = createSecret(alice, "shared-token", "value", false);
        sharing.share(alice, secretId, "carol");
        transfers.transferSecret(alice, secretId, "bob");
        long receiverId = bob.user().id();
        long originalTransferId = transfers.pendingForReceiver(receiverId).get(0).id();

        sharing.unshare(alice, secretId, "carol");

        VaultException failure = assertThrows(VaultException.class,
                () -> transfers.accept(receiverId, originalTransferId));
        assertTrue(failure.getMessage().contains("key is out of date"));
        assertEquals(alice.user().id(), secretRepository.findById(secretId).orElseThrow().ownerId());

        transfers.reject(receiverId, originalTransferId);
        transfers.transferSecret(alice, secretId, "bob");
        transfers.accept(receiverId, transfers.pendingForReceiver(receiverId).get(0).id());

        assertEquals("value", secrets.reveal(bob, secretId));
        assertThrows(VaultException.class, () -> secrets.reveal(carol, secretId));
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
