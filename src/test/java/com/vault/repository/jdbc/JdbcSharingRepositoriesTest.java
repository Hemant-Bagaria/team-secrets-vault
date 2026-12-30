package com.vault.repository.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.exception.DatabaseException;
import com.vault.exception.VaultException;
import com.vault.model.AccessRequest;
import com.vault.model.EncryptedSecret;
import com.vault.model.RequestStatus;
import com.vault.model.Secret;
import com.vault.model.StoredCredentials;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;

class JdbcSharingRepositoriesTest {
    private static final LocalDateTime DECIDED_AT = LocalDateTime.of(2027, 1, 1, 9, 0);
    private final Database database = TestDatabase.createWithSchema();
    private final JdbcUserRepository users = new JdbcUserRepository(database);
    private final JdbcSecretRepository secrets = new JdbcSecretRepository(database);
    private final JdbcSecretShareRepository shares = new JdbcSecretShareRepository(database);
    private final JdbcAccessRequestRepository requests = new JdbcAccessRequestRepository(database);
    private final long owner = createUser("owner");
    private final long requester = createUser("requester");
    private final Secret secret = secrets.create(owner, new EncryptedSecret("token", "old-value", false, Optional.empty()),
            "old-owner-key");

    @Test
    void failedBulkShareRollsBackEarlierRecipientsAndKeys() {
        long other = createUser("other");
        Map<Long, String> keys = new LinkedHashMap<>();
        keys.put(requester, "valid-key");
        keys.put(other, null);

        assertThrows(DatabaseException.class, () -> shares.addShares(secret, keys));

        assertTrue(shares.findRecipientIds(secret.id()).isEmpty());
        assertTrue(secrets.findWrappedKey(secret.id(), requester).isEmpty());
        assertTrue(secrets.findWrappedKey(secret.id(), other).isEmpty());
    }

    @Test
    void shareInsertAndRevocationUpdateBothTables() {
        shares.addShare(secret, requester, "requester-key");
        assertEquals(Set.of(secret.id()), shares.findSharedSecretIds(requester));
        assertEquals(Optional.of("requester-key"), secrets.findWrappedKey(secret.id(), requester));

        shares.revokeAndRotate(secret, requester, "new-value", Map.of(owner, "new-owner-key"));

        assertTrue(shares.findSharedSecretIds(requester).isEmpty());
        assertTrue(secrets.findWrappedKey(secret.id(), requester).isEmpty());
        assertEquals(Optional.of("new-owner-key"), secrets.findWrappedKey(secret.id(), owner));
        assertEquals("new-value", secrets.findById(secret.id()).orElseThrow().encryptedValue());
        assertThrows(VaultException.class, () -> shares.addShare(secret, requester, "stale-key"));
        assertThrows(VaultException.class, () -> secrets.updateValue(secret, "stale-ciphertext"));
    }

    @Test
    void failedKeyRotationLeavesTheOriginalShareAndCiphertextIntact() {
        shares.addShare(secret, requester, "requester-key");
        Map<Long, String> badKeys = new HashMap<>();
        badKeys.put(owner, null);

        assertThrows(DatabaseException.class, () -> shares.revokeAndRotate(secret, requester, "new-value", badKeys));

        assertTrue(shares.isSharedWith(secret.id(), requester));
        assertEquals(Optional.of("requester-key"), secrets.findWrappedKey(secret.id(), requester));
        assertEquals(Optional.of("old-owner-key"), secrets.findWrappedKey(secret.id(), owner));
        assertEquals(Optional.of(secret), secrets.findById(secret.id()));
    }

    @Test
    void approvalRollsBackTheDecisionAndShareWhenKeyInsertFails() {
        AccessRequest request = requests.create(secret.id(), requester, "Need access");

        assertThrows(DatabaseException.class,
                () -> requests.approveAndShare(request.id(), secret, requester, null, DECIDED_AT));

        AccessRequest unchanged = requests.findById(request.id()).orElseThrow();
        assertEquals(RequestStatus.PENDING, unchanged.status());
        assertTrue(unchanged.decidedAt().isEmpty());
        assertFalse(shares.isSharedWith(secret.id(), requester));
        assertTrue(secrets.findWrappedKey(secret.id(), requester).isEmpty());
    }

    @Test
    void storageRejectsDuplicatePendingRequestsAndKeepsDecidedHistory() {
        AccessRequest first = requests.create(secret.id(), requester, "First request");

        VaultException duplicate = assertThrows(VaultException.class,
                () -> requests.create(secret.id(), requester, "Second request"));
        assertEquals("You already have a pending request for this secret.", duplicate.getMessage());

        requests.decide(first.id(), RequestStatus.REJECTED, DECIDED_AT);
        AccessRequest second = requests.create(secret.id(), requester, "Try again");
        requests.decide(second.id(), RequestStatus.REJECTED, DECIDED_AT);
        AccessRequest third = requests.create(secret.id(), requester, "New reason");

        assertEquals(RequestStatus.REJECTED, requests.findById(first.id()).orElseThrow().status());
        assertEquals(RequestStatus.REJECTED, requests.findById(second.id()).orElseThrow().status());
        assertEquals(RequestStatus.PENDING, third.status());
    }

    private long createUser(String username) {
        return users.create(username, new StoredCredentials("hash", "salt", "recovery", "public", "encrypted")).id();
    }
}
