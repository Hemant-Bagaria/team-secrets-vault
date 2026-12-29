package com.vault.repository.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.exception.VaultException;
import com.vault.model.EncryptedSecret;
import com.vault.model.NewTransferItem;
import com.vault.model.OwnershipTransfer;
import com.vault.model.Secret;
import com.vault.model.StoredCredentials;
import com.vault.model.TransferStatus;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class JdbcOwnershipTransferRepositoryTest {
    private static final LocalDateTime RESPONDED_AT = LocalDateTime.of(2027, 1, 1, 9, 0);
    private final Database database = TestDatabase.createWithSchema();
    private final JdbcUserRepository users = new JdbcUserRepository(database);
    private final JdbcSecretRepository secrets = new JdbcSecretRepository(database);
    private final JdbcOwnershipTransferRepository transfers = new JdbcOwnershipTransferRepository(database);
    private final long sender = createUser("sender");
    private final long receiver = createUser("receiver");
    private final long otherUser = createUser("other");

    @Test
    void rejectedTransferClearsTheStoredKeyAndLetsTheSenderCreateAnotherRequest() throws SQLException {
        Secret secret = createSecret(sender, "token");
        OwnershipTransfer pending = createTransfer(secret);
        assertEquals("receiver-key", storedReceiverKey(pending.id()));

        transfers.rejectTransfers(List.of(pending), RESPONDED_AT);

        assertEquals(TransferStatus.REJECTED, statusOf(pending));
        assertEquals(Optional.of(RESPONDED_AT), transfers.findById(pending.id()).orElseThrow().respondedAt());
        assertNull(storedReceiverKey(pending.id()));
        assertTrue(secrets.findWrappedKey(secret.id(), receiver).isEmpty());
        assertEquals(TransferStatus.PENDING, createTransfer(secret).status());
    }

    @Test
    void databaseRejectsASecondPendingTransferForTheSameSecret() {
        Secret secret = createSecret(sender, "token");
        createTransfer(secret);

        VaultException duplicate = assertThrows(VaultException.class,
                () -> transfers.createSingle(sender, otherUser, item(secret)));

        assertEquals("This secret already has a pending transfer.", duplicate.getMessage());
    }

    @Test
    void changedOwnerRollsBackTheWholeBatch() throws SQLException {
        Secret first = createSecret(sender, "first");
        Secret second = createSecret(sender, "second");
        List<OwnershipTransfer> batch = createBatch(first, second);
        try (var connection = database.openConnection();
             var statement = connection.prepareStatement("UPDATE secrets SET owner_id = ? WHERE id = ?")) {
            statement.setLong(1, otherUser);
            statement.setLong(2, second.id());
            statement.executeUpdate();
        }

        VaultException error = assertThrows(VaultException.class,
                () -> transfers.acceptTransfers(batch, receiver, RESPONDED_AT));

        assertEquals("The sender no longer owns a secret in this transfer.", error.getMessage());
        assertPendingAndUnchanged(batch.get(0), first, sender);
        assertPendingAndUnchanged(batch.get(1), second, otherUser);
    }

    @Test
    void caseInsensitiveNameCollisionRollsBackTheWholeBatchInsideJdbc() {
        Secret first = createSecret(sender, "first");
        Secret second = createSecret(sender, "second");
        List<OwnershipTransfer> batch = createBatch(first, second);
        createSecret(receiver, "SECOND");

        VaultException error = assertThrows(VaultException.class,
                () -> transfers.acceptTransfers(batch, receiver, RESPONDED_AT));

        assertEquals("You already own a secret named 'second'.", error.getMessage());
        assertPendingAndUnchanged(batch.get(0), first, sender);
        assertPendingAndUnchanged(batch.get(1), second, sender);
    }

    @Test
    void acceptingARequestWithAStaleWrappedKeyLeavesOwnershipAndStatusUnchanged() throws SQLException {
        Secret secret = createSecret(sender, "token");
        OwnershipTransfer pending = createTransfer(secret);
        try (var connection = database.openConnection();
             var statement = connection.prepareStatement(
                     "UPDATE secret_keys SET encrypted_key = ? WHERE secret_id = ? AND user_id = ?")) {
            statement.setString(1, "rotated-owner-key");
            statement.setLong(2, secret.id());
            statement.setLong(3, sender);
            statement.executeUpdate();
        }

        VaultException error = assertThrows(VaultException.class,
                () -> transfers.acceptTransfers(List.of(pending), receiver, RESPONDED_AT));

        assertTrue(error.getMessage().contains("key is out of date"));
        assertPendingAndUnchanged(pending, secret, sender);
        assertEquals(Optional.of("rotated-owner-key"), secrets.findWrappedKey(secret.id(), sender));
    }

    @Test
    void acceptedTransferKeepsTheOwnersKeyOnlyInTheSecretKeysTable() throws SQLException {
        Secret secret = createSecret(sender, "token");
        OwnershipTransfer pending = createTransfer(secret);

        transfers.acceptTransfers(List.of(pending), receiver, RESPONDED_AT);

        assertEquals(TransferStatus.ACCEPTED, statusOf(pending));
        assertNull(storedReceiverKey(pending.id()));
        assertEquals(Optional.of("receiver-key"), secrets.findWrappedKey(secret.id(), receiver));
        assertTrue(secrets.findWrappedKey(secret.id(), sender).isEmpty());
    }

    private void assertPendingAndUnchanged(OwnershipTransfer transfer, Secret secret, long owner) {
        assertEquals(TransferStatus.PENDING, statusOf(transfer));
        assertEquals(owner, secrets.findById(secret.id()).orElseThrow().ownerId());
        assertTrue(secrets.findWrappedKey(secret.id(), receiver).isEmpty());
    }

    private long createUser(String name) {
        return users.create(name, new StoredCredentials("hash", "salt", "recovery", "public", "private")).id();
    }

    private Secret createSecret(long owner, String name) {
        return secrets.create(owner, new EncryptedSecret(name, "ciphertext", false, Optional.empty()), "owner-key");
    }

    private NewTransferItem item(Secret secret) {
        return new NewTransferItem(secret.id(), "owner-key", "receiver-key");
    }

    private OwnershipTransfer createTransfer(Secret secret) {
        transfers.createSingle(sender, receiver, item(secret));
        long id = transfers.findPendingForReceiver(receiver).get(0).id();
        return transfers.findById(id).orElseThrow();
    }

    private List<OwnershipTransfer> createBatch(Secret first, Secret second) {
        transfers.createBatch("batch", sender, receiver, List.of(item(first), item(second)));
        return transfers.findPendingByBatchId("batch");
    }

    private TransferStatus statusOf(OwnershipTransfer transfer) {
        return transfers.findById(transfer.id()).orElseThrow().status();
    }

    private String storedReceiverKey(long transferId) throws SQLException {
        try (var connection = database.openConnection();
             var statement = connection.prepareStatement("SELECT encrypted_key FROM ownership_transfers WHERE id = ?")) {
            statement.setLong(1, transferId);
            try (var row = statement.executeQuery()) {
                assertTrue(row.next());
                return row.getString(1);
            }
        }
    }
}
