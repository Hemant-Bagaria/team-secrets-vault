package com.vault.repository.jdbc;

import com.vault.exception.DatabaseException;
import com.vault.model.NewTransferItem;
import com.vault.model.OwnershipTransfer;
import com.vault.model.PendingTransferView;
import com.vault.model.TransferStatus;
import com.vault.repository.OwnershipTransferRepository;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

public class JdbcOwnershipTransferRepository implements OwnershipTransferRepository {
    private static final String INSERT = "INSERT INTO ownership_transfers "
            + "(secret_id, from_user_id, to_user_id, encrypted_key, status, batch_id) "
            + "VALUES (?, ?, ?, ?, 'PENDING', ?)";
    private static final String SELECT_COLUMNS = "SELECT id, secret_id, from_user_id, to_user_id, encrypted_key, "
            + "status, batch_id, created_at, responded_at FROM ownership_transfers ";
    private static final String SELECT_BY_ID = SELECT_COLUMNS + "WHERE id = ?";
    private static final String SELECT_PENDING_BY_BATCH = SELECT_COLUMNS
            + "WHERE batch_id = ? AND status = 'PENDING' ORDER BY id";
    private static final String SELECT_BY_STATUS = SELECT_COLUMNS
            + "WHERE status = ? AND to_user_id = ? ORDER BY id";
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
    private static final String UPDATE_STATUS = "UPDATE ownership_transfers SET status = ?, responded_at = ? "
            + "WHERE id = ? AND status = 'PENDING'";
    private static final String UPDATE_OWNER = "UPDATE secrets SET owner_id = ? WHERE id = ?";
    private static final String DELETE_KEY = "DELETE FROM secret_keys WHERE secret_id = ? AND user_id = ?";
    private static final String INSERT_KEY = "INSERT INTO secret_keys (secret_id, user_id, encrypted_key) "
            + "VALUES (?, ?, ?)";
    private static final String DELETE_SHARE = "DELETE FROM secret_shares WHERE secret_id = ? AND user_id = ?";

    private final Database database;

    public JdbcOwnershipTransferRepository(Database database) {
        this.database = database;
    }

    @Override
    public void createSingle(long secretId, long fromUserId, long toUserId, String wrappedKeyForReceiver) {
        database.inTransaction(connection -> {
            insertRow(connection, secretId, fromUserId, toUserId, wrappedKeyForReceiver, null);
            return null;
        });
    }

    @Override
    public void createBatch(String batchId, long fromUserId, long toUserId, List<NewTransferItem> items) {
        database.inTransaction(connection -> {
            for (NewTransferItem item : items) {
                insertRow(connection, item.secretId(), fromUserId, toUserId, item.wrappedKeyForReceiver(), batchId);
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
    public List<OwnershipTransfer> findByStatus(TransferStatus status, long receiverId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(SELECT_BY_STATUS)) {
            statement.setString(1, status.name());
            statement.setLong(2, receiverId);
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
            for (OwnershipTransfer transfer : transfers) {
                updateStatus(connection, transfer.id(), TransferStatus.ACCEPTED, respondedAt);
                updateOwner(connection, transfer.secretId(), receiverId);
                deletePair(connection, DELETE_SHARE, transfer.secretId(), receiverId);
                deletePair(connection, DELETE_KEY, transfer.secretId(), receiverId);
                deletePair(connection, DELETE_KEY, transfer.secretId(), transfer.fromUserId());
                insertKey(connection, transfer.secretId(), receiverId, transfer.encryptedKey());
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

    private void insertRow(Connection connection, long secretId, long fromUserId, long toUserId,
                           String wrappedKey, String batchId) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(INSERT)) {
            statement.setLong(1, secretId);
            statement.setLong(2, fromUserId);
            statement.setLong(3, toUserId);
            statement.setString(4, wrappedKey);
            statement.setString(5, batchId);
            statement.executeUpdate();
        }
    }

    private void updateStatus(Connection connection, long transferId, TransferStatus status,
                              LocalDateTime respondedAt) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(UPDATE_STATUS)) {
            statement.setString(1, status.name());
            statement.setObject(2, respondedAt);
            statement.setLong(3, transferId);
            if (statement.executeUpdate() == 0) {
                throw new IllegalArgumentException("There is no pending transfer with id " + transferId + ".");
            }
        }
    }

    private void updateOwner(Connection connection, long secretId, long newOwnerId) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(UPDATE_OWNER)) {
            statement.setLong(1, newOwnerId);
            statement.setLong(2, secretId);
            statement.executeUpdate();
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
                row.getString("encrypted_key"),
                TransferStatus.valueOf(row.getString("status")),
                Optional.ofNullable(row.getString("batch_id")),
                row.getObject("created_at", LocalDateTime.class),
                Optional.ofNullable(row.getObject("responded_at", LocalDateTime.class)));
    }
}
