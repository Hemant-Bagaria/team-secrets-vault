package com.vault.repository.jdbc;

import com.vault.exception.DatabaseException;
import com.vault.exception.VaultException;
import com.vault.model.AccessRequest;
import com.vault.model.PendingRequestView;
import com.vault.model.RequestStatus;
import com.vault.model.Secret;
import com.vault.repository.AccessRequestRepository;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

public class JdbcAccessRequestRepository implements AccessRequestRepository {
    private static final String INSERT = "INSERT INTO access_requests (secret_id, requester_id, reason, status) "
            + "VALUES (?, ?, ?, 'PENDING')";
    private static final String SELECT_BY_ID = "SELECT id, secret_id, requester_id, reason, status, created_at, "
            + "decided_at FROM access_requests WHERE id = ?";
    private static final String EXISTS_PENDING = "SELECT 1 FROM access_requests "
            + "WHERE secret_id = ? AND requester_id = ? AND status = 'PENDING'";
    private static final String SELECT_PENDING_FOR_OWNER = "SELECT r.id, s.name AS secret_name, "
            + "u.username AS requester_name, r.reason, r.created_at "
            + "FROM access_requests r "
            + "JOIN secrets s ON s.id = r.secret_id "
            + "JOIN users u ON u.id = r.requester_id "
            + "WHERE s.owner_id = ? AND r.status = 'PENDING' "
            + "ORDER BY r.created_at, r.id";
    private static final String SELECT_UNNOTIFIED_DECISIONS = "SELECT r.id, s.name AS secret_name, r.status "
            + "FROM access_requests r JOIN secrets s ON s.id = r.secret_id "
            + "WHERE r.requester_id = ? AND r.status <> 'PENDING' AND r.requester_notified = FALSE "
            + "ORDER BY r.decided_at, r.id";
    private static final String MARK_DECISIONS_NOTIFIED = "UPDATE access_requests SET requester_notified = TRUE "
            + "WHERE requester_id = ? AND status <> 'PENDING' AND requester_notified = FALSE";
    private static final String UPDATE_DECISION = "UPDATE access_requests SET status = ?, decided_at = ? "
            + "WHERE id = ? AND status = 'PENDING'";

    private final Database database;

    public JdbcAccessRequestRepository(Database database) {
        this.database = database;
    }

    @Override
    public AccessRequest create(long secretId, long requesterId, String reason) {
        long id = database.inTransaction(connection -> {
            // Serialize with grants so a request cannot become pending after access was granted.
            requireNoAccess(connection, secretId, requesterId);
            try (PreparedStatement statement = connection.prepareStatement(INSERT, Statement.RETURN_GENERATED_KEYS)) {
                statement.setLong(1, secretId);
                statement.setLong(2, requesterId);
                statement.setString(3, reason);
                try {
                    statement.executeUpdate();
                } catch (SQLException failure) {
                    if (JdbcSupport.isDuplicateKey(failure)) {
                        throw new VaultException("You already have a pending request for this secret.");
                    }
                    throw failure;
                }
                return JdbcSupport.generatedId(statement);
            }
        });
        return findById(id).orElseThrow(() -> new IllegalStateException("Created access request could not be read."));
    }

    private static void requireNoAccess(Connection connection, long secretId, long requesterId) throws SQLException {
        String sql = "SELECT owner_id FROM secrets WHERE id = ? FOR UPDATE";
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setLong(1, secretId);
            try (ResultSet row = statement.executeQuery()) {
                if (!row.next()) {
                    throw new VaultException("The secret no longer exists.");
                }
                if (row.getLong("owner_id") == requesterId) {
                    throw new VaultException("You already own this secret.");
                }
            }
        }
        if (JdbcSecretShareRepository.isSharedWith(connection, secretId, requesterId)) {
            throw new VaultException("You already have access to this secret.");
        }
    }

    @Override
    public Optional<AccessRequest> findById(long requestId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(SELECT_BY_ID)) {
            statement.setLong(1, requestId);
            try (ResultSet row = statement.executeQuery()) {
                return row.next() ? Optional.of(toRequest(row)) : Optional.empty();
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public boolean hasPendingRequest(long secretId, long requesterId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(EXISTS_PENDING)) {
            statement.setLong(1, secretId);
            statement.setLong(2, requesterId);
            try (ResultSet row = statement.executeQuery()) {
                return row.next();
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public List<PendingRequestView> findPendingForOwner(long ownerId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(SELECT_PENDING_FOR_OWNER)) {
            statement.setLong(1, ownerId);
            try (ResultSet rows = statement.executeQuery()) {
                List<PendingRequestView> pending = new ArrayList<>();
                while (rows.next()) {
                    pending.add(new PendingRequestView(
                            rows.getLong("id"),
                            rows.getString("secret_name"),
                            rows.getString("requester_name"),
                            rows.getString("reason"),
                            rows.getObject("created_at", LocalDateTime.class)));
                }
                return pending;
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public List<String> consumeUnnotifiedDecisions(long requesterId) {
        return database.inTransaction(connection -> {
            List<String> messages = new ArrayList<>();
            try (PreparedStatement select = connection.prepareStatement(SELECT_UNNOTIFIED_DECISIONS)) {
                select.setLong(1, requesterId);
                try (ResultSet rows = select.executeQuery()) {
                    while (rows.next()) {
                        String status = rows.getString("status").toLowerCase();
                        messages.add("Your access request for '" + rows.getString("secret_name")
                                + "' was " + status + ".");
                    }
                }
            }
            if (!messages.isEmpty()) {
                try (PreparedStatement update = connection.prepareStatement(MARK_DECISIONS_NOTIFIED)) {
                    update.setLong(1, requesterId);
                    update.executeUpdate();
                }
            }
            return messages;
        });
    }

    @Override
    public void decide(long requestId, RequestStatus status, LocalDateTime decidedAt) {
        database.inTransaction(connection -> {
            updateDecision(connection, requestId, status, decidedAt);
            return null;
        });
    }

    @Override
    public void approveAndShare(long requestId, Secret secret, long requesterId, String wrappedKey,
                                LocalDateTime decidedAt) {
        database.inTransaction(connection -> {
            JdbcSupport.lockCurrentSecret(connection, secret);
            updateDecision(connection, requestId, RequestStatus.APPROVED, decidedAt);
            JdbcSecretShareRepository.insertShareAndKey(connection, secret.id(), requesterId, wrappedKey);
            return null;
        });
    }

    static void approvePendingForShare(Connection connection, long secretId, long requesterId) throws SQLException {
        String sql = "UPDATE access_requests SET status = 'APPROVED', decided_at = CURRENT_TIMESTAMP, "
                + "requester_notified = FALSE WHERE secret_id = ? AND requester_id = ? AND status = 'PENDING'";
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setLong(1, secretId);
            statement.setLong(2, requesterId);
            statement.executeUpdate();
        }
    }

    private void updateDecision(Connection connection, long requestId, RequestStatus status, LocalDateTime decidedAt)
            throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(UPDATE_DECISION)) {
            statement.setString(1, status.name());
            statement.setObject(2, decidedAt);
            statement.setLong(3, requestId);
            if (statement.executeUpdate() == 0) {
                throw new IllegalArgumentException("There is no pending access request with id " + requestId + ".");
            }
        }
    }

    private AccessRequest toRequest(ResultSet row) throws SQLException {
        return new AccessRequest(
                row.getLong("id"),
                row.getLong("secret_id"),
                row.getLong("requester_id"),
                row.getString("reason"),
                RequestStatus.valueOf(row.getString("status")),
                row.getObject("created_at", LocalDateTime.class),
                Optional.ofNullable(row.getObject("decided_at", LocalDateTime.class)));
    }
}
