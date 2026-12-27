package com.vault.repository.jdbc;

import com.vault.exception.DatabaseException;
import com.vault.model.AccessRequest;
import com.vault.model.PendingRequestView;
import com.vault.model.RequestStatus;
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
    private static final String UPDATE_DECISION = "UPDATE access_requests SET status = ?, decided_at = ? "
            + "WHERE id = ? AND status = 'PENDING'";
    private static final String INSERT_SHARE = "INSERT INTO secret_shares (secret_id, user_id) VALUES (?, ?)";
    private static final String INSERT_KEY = "INSERT INTO secret_keys (secret_id, user_id, encrypted_key) "
            + "VALUES (?, ?, ?)";

    private final Database database;

    public JdbcAccessRequestRepository(Database database) {
        this.database = database;
    }

    @Override
    public AccessRequest create(long secretId, long requesterId, String reason) {
        long id = database.inTransaction(connection -> {
            try (PreparedStatement statement = connection.prepareStatement(INSERT, Statement.RETURN_GENERATED_KEYS)) {
                statement.setLong(1, secretId);
                statement.setLong(2, requesterId);
                statement.setString(3, reason);
                statement.executeUpdate();
                return JdbcSupport.generatedId(statement);
            }
        });
        return findById(id).orElseThrow(() -> new IllegalStateException("Created access request could not be read."));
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
    public void decide(long requestId, RequestStatus status, LocalDateTime decidedAt) {
        database.inTransaction(connection -> {
            updateDecision(connection, requestId, status, decidedAt);
            return null;
        });
    }

    @Override
    public void approveAndShare(long requestId, long secretId, long requesterId, String wrappedKey,
                                LocalDateTime decidedAt) {
        database.inTransaction(connection -> {
            updateDecision(connection, requestId, RequestStatus.APPROVED, decidedAt);
            insertPair(connection, INSERT_SHARE, secretId, requesterId);
            insertKey(connection, secretId, requesterId, wrappedKey);
            return null;
        });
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

    private void insertPair(Connection connection, String sql, long secretId, long userId) throws SQLException {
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
