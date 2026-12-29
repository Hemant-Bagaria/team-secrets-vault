package com.vault.repository.jdbc;

import static java.nio.charset.StandardCharsets.UTF_8;

import com.vault.exception.DatabaseException;
import com.vault.exception.VaultException;
import com.vault.model.NewTransferItem;
import com.vault.model.OwnershipTransfer;
import com.vault.model.PendingTransferView;
import com.vault.model.TransferStatus;
import com.vault.repository.OwnershipTransferRepository;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

public class JdbcOwnershipTransferRepository implements OwnershipTransferRepository {
    private static final String INSERT = "INSERT INTO ownership_transfers "
            + "(secret_id, from_user_id, to_user_id, encrypted_key, sender_key_fingerprint, status, batch_id) "
            + "VALUES (?, ?, ?, ?, ?, 'PENDING', ?)";
    private static final String SELECT_COLUMNS = "SELECT id, secret_id, from_user_id, to_user_id, "
            + "status, batch_id, created_at, responded_at FROM ownership_transfers ";
    private static final String SELECT_BY_ID = SELECT_COLUMNS + "WHERE id = ?";
    private static final String SELECT_PENDING_BY_BATCH = SELECT_COLUMNS
            + "WHERE batch_id = ? AND status = 'PENDING' ORDER BY id";
    private static final String EXISTS_PENDING_SECRET = "SELECT 1 FROM ownership_transfers "
            + "WHERE secret_id = ? AND status = 'PENDING'";
    private static final String EXISTS_PENDING_BATCH = "SELECT 1 FROM ownership_transfers "
            + "WHERE from_user_id = ? AND batch_id IS NOT NULL AND status = 'PENDING'";
    private static final String SELECT_PENDING_FOR_RECEIVER = "SELECT t.id, u.username AS sender_name, "
            + "s.name AS secret_name, t.batch_id "
            + "FROM ownership_transfers t "
            + "JOIN users u ON u.id = t.from_user_id "
            + "JOIN secrets s ON s.id = t.secret_id "
            + "WHERE t.to_user_id = ? AND t.status = 'PENDING' "
            + "ORDER BY t.created_at, t.id";
    private static final String SELECT_PENDING_KEY = "SELECT encrypted_key, sender_key_fingerprint "
            + "FROM ownership_transfers WHERE id = ? AND secret_id = ? AND from_user_id = ? AND to_user_id = ? "
            + "AND status = 'PENDING' FOR UPDATE";
    private static final String LOCK_SECRET = "SELECT name FROM secrets WHERE id = ? AND owner_id = ? FOR UPDATE";
    private static final String SELECT_WRAPPED_KEY = "SELECT encrypted_key FROM secret_keys "
            + "WHERE secret_id = ? AND user_id = ? FOR UPDATE";
    private static final String UPDATE_STATUS = "UPDATE ownership_transfers SET status = ?, responded_at = ?, "
            + "encrypted_key = NULL, sender_key_fingerprint = NULL "
            + "WHERE id = ? AND status = 'PENDING'";
    private static final String UPDATE_OWNER = "UPDATE secrets SET owner_id = ? WHERE id = ? AND owner_id = ?";
    private static final String DELETE_KEY = "DELETE FROM secret_keys WHERE secret_id = ? AND user_id = ?";
    private static final String INSERT_KEY = "INSERT INTO secret_keys (secret_id, user_id, encrypted_key) "
            + "VALUES (?, ?, ?)";
    private static final String DELETE_SHARE = "DELETE FROM secret_shares WHERE secret_id = ? AND user_id = ?";

    private final Database database;

    public JdbcOwnershipTransferRepository(Database database) {
        this.database = database;
    }

    @Override
    public void createSingle(long fromUserId, long toUserId, NewTransferItem item) {
        database.inTransaction(connection -> {
            insertRow(connection, fromUserId, toUserId, item, null);
            return null;
        });
    }

    @Override
    public void createBatch(String batchId, long fromUserId, long toUserId, List<NewTransferItem> items) {
        database.inTransaction(connection -> {
            for (NewTransferItem item : items.stream().sorted(Comparator.comparingLong(NewTransferItem::secretId)).toList()) {
                insertRow(connection, fromUserId, toUserId, item, batchId);
            }
            return null;
        });
    }

    @Override
    public Optional<OwnershipTransfer> findById(long transferId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(SELECT_BY_ID)) {
            statement.setLong(1, transferId);
            try (ResultSet row = statement.executeQuery()) {
                return row.next() ? Optional.of(toTransfer(row)) : Optional.empty();
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public List<OwnershipTransfer> findPendingByBatchId(String batchId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(SELECT_PENDING_BY_BATCH)) {
            statement.setString(1, batchId);
            try (ResultSet rows = statement.executeQuery()) {
                return readTransfers(rows);
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public boolean hasPendingTransferForSecret(long secretId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(EXISTS_PENDING_SECRET)) {
            statement.setLong(1, secretId);
            try (ResultSet row = statement.executeQuery()) {
                return row.next();
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public boolean hasPendingBatchFromSender(long senderId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(EXISTS_PENDING_BATCH)) {
            statement.setLong(1, senderId);
            try (ResultSet row = statement.executeQuery()) {
                return row.next();
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public List<PendingTransferView> findPendingForReceiver(long receiverId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(SELECT_PENDING_FOR_RECEIVER)) {
            statement.setLong(1, receiverId);
            try (ResultSet rows = statement.executeQuery()) {
                return groupPendingViews(rows);
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public void acceptTransfers(List<OwnershipTransfer> transfers, long receiverId, LocalDateTime respondedAt) {
        database.inTransaction(connection -> {
            for (OwnershipTransfer transfer : transfers.stream()
                    .sorted(Comparator.comparingLong(OwnershipTransfer::secretId)).toList()) {
                String name = lockOwnedSecret(connection, transfer.secretId(), transfer.fromUserId());
                String receiverWrappedKey = pendingKey(connection, transfer, receiverId);
                updateOwner(connection, transfer, receiverId, name);
                deletePair(connection, DELETE_SHARE, transfer.secretId(), receiverId);
                deletePair(connection, DELETE_SHARE, transfer.secretId(), transfer.fromUserId());
                deletePair(connection, DELETE_KEY, transfer.secretId(), receiverId);
                deletePair(connection, DELETE_KEY, transfer.secretId(), transfer.fromUserId());
                insertKey(connection, transfer.secretId(), receiverId, receiverWrappedKey);
                updateStatus(connection, transfer.id(), TransferStatus.ACCEPTED, respondedAt);
            }
            return null;
        });
    }

    @Override
    public void rejectTransfers(List<OwnershipTransfer> transfers, LocalDateTime respondedAt) {
        database.inTransaction(connection -> {
            for (OwnershipTransfer transfer : transfers) {
                updateStatus(connection, transfer.id(), TransferStatus.REJECTED, respondedAt);
            }
            return null;
        });
    }

    private List<PendingTransferView> groupPendingViews(ResultSet rows) throws SQLException {
        List<PendingTransferView> singles = new ArrayList<>();
        Map<String, List<PendingTransferView>> batches = new LinkedHashMap<>();
        while (rows.next()) {
            long id = rows.getLong("id");
            String senderName = rows.getString("sender_name");
            String secretName = rows.getString("secret_name");
            String batchId = rows.getString("batch_id");
            if (batchId == null) {
                singles.add(new PendingTransferView(id, senderName, "'" + secretName + "'"));
            } else {
                batches.computeIfAbsent(batchId, ignored -> new ArrayList<>())
                        .add(new PendingTransferView(id, senderName, secretName));
            }
        }
        List<PendingTransferView> result = new ArrayList<>(singles);
        for (List<PendingTransferView> batch : batches.values()) {
            PendingTransferView first = batch.get(0);
            String label = batch.size() == 1 ? "All secrets (1 secret)" : "All secrets (" + batch.size() + " secrets)";
            result.add(new PendingTransferView(first.id(), first.senderName(), label));
        }
        return result;
    }

    private void insertRow(Connection connection, long fromUserId, long toUserId, NewTransferItem item,
                           String batchId) throws SQLException {
        lockOwnedSecret(connection, item.secretId(), fromUserId);
        String senderKey = senderWrappedKey(connection, item.secretId(), fromUserId);
        if (senderKey == null || !senderKey.equals(item.senderWrappedKey())) {
            throw new VaultException("The secret key changed. Please retry the transfer.");
        }
        try (PreparedStatement statement = connection.prepareStatement(INSERT)) {
            statement.setLong(1, item.secretId());
            statement.setLong(2, fromUserId);
            statement.setLong(3, toUserId);
            statement.setString(4, item.wrappedKeyForReceiver());
            statement.setString(5, fingerprint(senderKey));
            statement.setString(6, batchId);
            try {
                statement.executeUpdate();
            } catch (SQLException failure) {
                if (JdbcSupport.isDuplicateKey(failure)) {
                    throw new VaultException("This secret already has a pending transfer.");
                }
                throw failure;
            }
        }
    }

    private String lockOwnedSecret(Connection connection, long secretId, long senderId) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(LOCK_SECRET)) {
            statement.setLong(1, secretId);
            statement.setLong(2, senderId);
            try (ResultSet row = statement.executeQuery()) {
                if (!row.next()) {
                    throw new VaultException("The sender no longer owns a secret in this transfer.");
                }
                return row.getString("name");
            }
        }
    }

    private String senderWrappedKey(Connection connection, long secretId, long senderId) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(SELECT_WRAPPED_KEY)) {
            statement.setLong(1, secretId);
            statement.setLong(2, senderId);
            try (ResultSet row = statement.executeQuery()) {
                return row.next() ? row.getString("encrypted_key") : null;
            }
        }
    }

    private String pendingKey(Connection connection, OwnershipTransfer transfer, long receiverId) throws SQLException {
        String senderKey = senderWrappedKey(connection, transfer.secretId(), transfer.fromUserId());
        try (PreparedStatement statement = connection.prepareStatement(SELECT_PENDING_KEY)) {
            statement.setLong(1, transfer.id());
            statement.setLong(2, transfer.secretId());
            statement.setLong(3, transfer.fromUserId());
            statement.setLong(4, receiverId);
            try (ResultSet row = statement.executeQuery()) {
                if (!row.next()) {
                    throw new VaultException("That transfer is no longer pending for this receiver.");
                }
                String encryptedKey = row.getString("encrypted_key");
                if (senderKey == null || encryptedKey == null
                        || !fingerprint(senderKey).equals(row.getString("sender_key_fingerprint"))) {
                    throw new VaultException("This transfer's key is out of date. Please reject it and ask the sender to resend it.");
                }
                return encryptedKey;
            }
        }
    }

    private String fingerprint(String wrappedKey) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(wrappedKey.getBytes(UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available.", e);
        }
    }

    private void updateStatus(Connection connection, long transferId, TransferStatus status,
                              LocalDateTime respondedAt) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(UPDATE_STATUS)) {
            statement.setString(1, status.name());
            statement.setObject(2, respondedAt);
            statement.setLong(3, transferId);
            if (statement.executeUpdate() == 0) {
                throw new VaultException("That transfer is no longer pending.");
            }
        }
    }

    private void updateOwner(Connection connection, OwnershipTransfer transfer, long newOwnerId, String name)
            throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(UPDATE_OWNER)) {
            statement.setLong(1, newOwnerId);
            statement.setLong(2, transfer.secretId());
            statement.setLong(3, transfer.fromUserId());
            try {
                if (statement.executeUpdate() == 0) {
                    throw new VaultException("The sender no longer owns a secret in this transfer.");
                }
            } catch (SQLException failure) {
                if (JdbcSupport.isDuplicateKey(failure)) {
                    throw new VaultException("You already own a secret named '" + name + "'.");
                }
                throw failure;
            }
        }
    }

    private void deletePair(Connection connection, String sql, long secretId, long userId) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setLong(1, secretId);
            statement.setLong(2, userId);
            statement.executeUpdate();
        }
    }

    private void insertKey(Connection connection, long secretId, long userId, String wrappedKey) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(INSERT_KEY)) {
            statement.setLong(1, secretId);
            statement.setLong(2, userId);
            statement.setString(3, wrappedKey);
            statement.executeUpdate();
        }
    }

    private List<OwnershipTransfer> readTransfers(ResultSet rows) throws SQLException {
        List<OwnershipTransfer> transfers = new ArrayList<>();
        while (rows.next()) {
            transfers.add(toTransfer(rows));
        }
        return transfers;
    }

    private OwnershipTransfer toTransfer(ResultSet row) throws SQLException {
        return new OwnershipTransfer(
                row.getLong("id"),
                row.getLong("secret_id"),
                row.getLong("from_user_id"),
                row.getLong("to_user_id"),
                TransferStatus.valueOf(row.getString("status")),
                Optional.ofNullable(row.getString("batch_id")),
                row.getObject("created_at", LocalDateTime.class),
                Optional.ofNullable(row.getObject("responded_at", LocalDateTime.class)));
    }
}
