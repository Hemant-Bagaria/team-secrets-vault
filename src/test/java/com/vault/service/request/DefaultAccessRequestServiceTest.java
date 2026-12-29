package com.vault.service.request;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.exception.VaultException;
import com.vault.model.AuditEntry;
import com.vault.model.NewSecret;
import com.vault.model.PendingRequestView;
import com.vault.model.Session;
import com.vault.model.StoredCredentials;
import com.vault.model.User;
import com.vault.repository.jdbc.Database;
import com.vault.repository.jdbc.JdbcAccessRequestRepository;
import com.vault.repository.jdbc.JdbcAuditLogRepository;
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

class DefaultAccessRequestServiceTest {
    private final Database database = TestDatabase.createWithSchema();
    private final JdbcUserRepository users = new JdbcUserRepository(database);
    private final JdbcSecretRepository secretRepository = new JdbcSecretRepository(database);
    private final JdbcSecretShareRepository shareRepository = new JdbcSecretShareRepository(database);
    private final JdbcAccessRequestRepository requestRepository = new JdbcAccessRequestRepository(database);
    private final AesGcmEncryptionService encryption = new AesGcmEncryptionService();
    private final RsaKeyService asymmetricKeys = new RsaKeyService(1024);
    private final DefaultAuditService audit = new DefaultAuditService(new JdbcAuditLogRepository(database));
    private final DefaultSecretService secrets =
            new DefaultSecretService(secretRepository, shareRepository, encryption, asymmetricKeys, audit);
    private final DefaultSharingService sharing =
            new DefaultSharingService(secretRepository, shareRepository, users, asymmetricKeys, encryption, audit);
    private final DefaultAccessRequestService requests = new DefaultAccessRequestService(
            requestRepository, secretRepository, shareRepository, users, asymmetricKeys, audit);
    private final Session alice = newSession("alice");
    private final Session bob = newSession("bob");

    @Test
    void requestShowsUpInOwnersPendingListWithReason() {
        long secretId = createSecret(alice, "prod-db", "pw123", false);

        requests.requestAccess(bob.user().id(), secretId, "Need to debug ticket #42");

        List<PendingRequestView> pending = requests.pendingForOwner(alice.user().id());
        assertEquals(1, pending.size());
        assertEquals("prod-db", pending.get(0).secretName());
        assertEquals("bob", pending.get(0).requesterName());
        assertEquals("Need to debug ticket #42", pending.get(0).reason());
    }

    @Test
    void requestRejectsEmptyReasonPrivateSecretOwnedSecretAlreadySharedAndDuplicatePending() {
        long publicId = createSecret(alice, "prod-db", "pw123", false);
        long privateId = createSecret(alice, "private-key", "secret", true);

        assertThrows(VaultException.class, () -> requests.requestAccess(bob.user().id(), publicId, "   "));
        assertThrows(VaultException.class, () -> requests.requestAccess(bob.user().id(), privateId, "need it"));
        assertThrows(VaultException.class, () -> requests.requestAccess(alice.user().id(), publicId, "own"));

        requests.requestAccess(bob.user().id(), publicId, "first request");
        assertThrows(VaultException.class, () -> requests.requestAccess(bob.user().id(), publicId, "duplicate"));

        long sharedId = createSecret(alice, "shared-db", "pw456", false);
        sharing.share(alice, sharedId, "bob");
        assertThrows(VaultException.class, () -> requests.requestAccess(bob.user().id(), sharedId, "already have"));
    }

    @Test
    void approveGrantsSharedAccessAndLetsRequesterReveal() {
        long secretId = createSecret(alice, "prod-db", "pw123", false);
        requests.requestAccess(bob.user().id(), secretId, "On-call rotation");
        long requestId = requests.pendingForOwner(alice.user().id()).get(0).id();

        requests.approve(alice, requestId);

        assertTrue(requests.pendingForOwner(alice.user().id()).isEmpty());
        assertTrue(shareRepository.isSharedWith(secretId, bob.user().id()));
        assertEquals("pw123", secrets.reveal(bob, secretId));
    }

    @Test
    void rejectClosesRequestWithoutGrantingAccess() {
        long secretId = createSecret(alice, "prod-db", "pw123", false);
        requests.requestAccess(bob.user().id(), secretId, "Just curious");
        long requestId = requests.pendingForOwner(alice.user().id()).get(0).id();

        requests.reject(alice.user().id(), requestId);

        assertTrue(requests.pendingForOwner(alice.user().id()).isEmpty());
        assertFalse(shareRepository.isSharedWith(secretId, bob.user().id()));
        assertThrows(VaultException.class, () -> secrets.reveal(bob, secretId));
    }

    @Test
    void requesterCanRequestAgainAfterRejection() {
        long secretId = createSecret(alice, "prod-db", "pw123", false);
        requests.requestAccess(bob.user().id(), secretId, "First try");
        long requestId = requests.pendingForOwner(alice.user().id()).get(0).id();
        requests.reject(alice.user().id(), requestId);

        requests.requestAccess(bob.user().id(), secretId, "Approved by manager now");

        assertEquals(1, requests.pendingForOwner(alice.user().id()).size());
    }

    @Test
    void onlyOwnerCanApproveOrRejectAndDecidedRequestCannotBeDecidedTwice() {
        long secretId = createSecret(alice, "prod-db", "pw123", false);
        requests.requestAccess(bob.user().id(), secretId, "Need access");
        long requestId = requests.pendingForOwner(alice.user().id()).get(0).id();

        assertThrows(VaultException.class, () -> requests.approve(bob, requestId));
        assertThrows(VaultException.class, () -> requests.reject(bob.user().id(), requestId));

        requests.approve(alice, requestId);
        assertThrows(VaultException.class, () -> requests.approve(alice, requestId));
        assertThrows(VaultException.class, () -> requests.reject(alice.user().id(), requestId));
    }

    @Test
    void requestApproveAndRejectAreWrittenToAuditLog() {
        long secretId = createSecret(alice, "prod-db", "pw123", false);
        requests.requestAccess(bob.user().id(), secretId, "Try 1");
        long firstId = requests.pendingForOwner(alice.user().id()).get(0).id();
        requests.reject(alice.user().id(), firstId);

        requests.requestAccess(bob.user().id(), secretId, "Try 2");
        long secondId = requests.pendingForOwner(alice.user().id()).get(0).id();
        requests.approve(alice, secondId);

        List<String> actions = audit.historyFor(alice.user().id()).stream().map(AuditEntry::action).toList();
        assertEquals(List.of("ACCESS_APPROVED", "ACCESS_REQUESTED", "ACCESS_REJECTED",
                "ACCESS_REQUESTED", "SECRET_ADDED"), actions);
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
