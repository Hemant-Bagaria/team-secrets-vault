package com.vault.repository.jdbc;

import com.vault.exception.DatabaseException;
import com.vault.exception.VaultException;
import com.vault.model.AuditAction;
import com.vault.model.Secret;
import com.vault.repository.SecretShareRepository;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

public class JdbcSecretShareRepository implements SecretShareRepository {
    private static final String INSERT_SHARE = "INSERT INTO secret_shares (secret_id, user_id) VALUES (?, ?)";
    private static final String INSERT_KEY = "INSERT INTO secret_keys (secret_id, user_id, encrypted_key) "
            + "VALUES (?, ?, ?)";
    private static final String DELETE_SHARE = "DELETE FROM secret_shares WHERE secret_id = ? AND user_id = ?";
    private static final String DELETE_SHARES = "DELETE FROM secret_shares WHERE secret_id = ?";
    private static final String DELETE_KEYS = "DELETE FROM secret_keys WHERE secret_id = ?";
    private static final String UPDATE_VALUE = "UPDATE secrets SET encrypted_value = ? WHERE id = ?";
    private static final String EXISTS_SHARE = "SELECT 1 FROM secret_shares WHERE secret_id = ? AND user_id = ?";
    private static final String SELECT_SHARED_IDS = "SELECT secret_id FROM secret_shares WHERE user_id = ?";
    private static final String SELECT_RECIPIENTS = "SELECT user_id FROM secret_shares WHERE secret_id = ?";
    private static final String SELECT_UNSHARED_KEYS = """
            SELECT u.id, u.public_key FROM users u
            WHERE u.id <> ? AND NOT EXISTS (
                SELECT 1 FROM secret_shares s WHERE s.secret_id = ? AND s.user_id = u.id
            ) LIMIT ?
            """;

    private final Database database;
    private final int maxBulkRecipients;

    public JdbcSecretShareRepository(Database database) {
        this(database, 500);
    }

    public JdbcSecretShareRepository(Database database, int maxBulkRecipients) {
        if (maxBulkRecipients < 1) {
            throw new IllegalArgumentException("Bulk recipient limit must be positive.");
        }
        this.database = database;
        this.maxBulkRecipients = maxBulkRecipients;
    }

    @Override
    public void addShare(Secret secret, long userId, String wrappedKey) {
        database.inTransaction(connection -> {
            JdbcSupport.lockCurrentSecret(connection, secret);
            grantAccess(connection, secret.id(), userId, wrappedKey);
            return null;
        });
    }

    @Override
    public Map<Long, String> findUnsharedPublicKeys(Secret secret) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(SELECT_UNSHARED_KEYS)) {
            statement.setLong(1, secret.ownerId());
            statement.setLong(2, secret.id());
            statement.setLong(3, (long) maxBulkRecipients + 1);
            try (ResultSet rows = statement.executeQuery()) {
                Map<Long, String> keys = new HashMap<>();
                while (rows.next()) {
                    if (keys.size() == maxBulkRecipients) {
                        throw new VaultException("Share with everyone exceeds the limit of " + maxBulkRecipients
                                + " new recipients. No access was granted.");
                    }
                    keys.put(rows.getLong("id"), rows.getString("public_key"));
                }
                return keys;
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public int addShares(Secret secret, Map<Long, String> wrappedKeys) {
        return database.inTransaction(connection -> {
            JdbcSupport.lockCurrentSecret(connection, secret);
            // Another share may have completed while the keys were being wrapped.
            Set<Long> existing = existingRecipients(connection, secret.id(), wrappedKeys.keySet());
            int added = 0;
            for (var entry : wrappedKeys.entrySet()) {
                if (!existing.contains(entry.getKey())) {
                    grantAccess(connection, secret.id(), entry.getKey(), entry.getValue());
                    added++;
                }
            }
            if (added > 0) {
                JdbcAuditLogRepository.append(connection, secret.ownerId(), AuditAction.SECRET_SHARED_WITH_EVERYONE, secret);
            }
            return added;
        });
    }

    @Override
    public void revokeAndRotate(Secret secret, long revokedUserId, String encryptedValue, Map<Long, String> wrappedKeys) {
        database.inTransaction(connection -> {
            JdbcSupport.lockCurrentSecret(connection, secret);
            long secretId = secret.id();
            Set<Long> recipients = selectIds(connection, SELECT_RECIPIENTS, secretId);
            if (!recipients.remove(revokedUserId)) {
                throw new VaultException("This secret is no longer shared with that user.");
            }
            Set<Long> expectedKeys = secret.isPrivate() ? new HashSet<>() : recipients;
            expectedKeys.add(secret.ownerId());
            if (!expectedKeys.equals(wrappedKeys.keySet())) {
                throw new VaultException("Sharing changed. Please reopen the secret and try again.");
            }
            if (secret.isPrivate()) {
                deleteForSecret(connection, DELETE_SHARES, secretId);
            } else {
                deleteRow(connection, DELETE_SHARE, secretId, revokedUserId);
            }
            deleteForSecret(connection, DELETE_KEYS, secretId);
            for (var entry : wrappedKeys.entrySet()) {
                insertKey(connection, secretId, entry.getKey(), entry.getValue());
            }
            try (PreparedStatement statement = connection.prepareStatement(UPDATE_VALUE)) {
                statement.setString(1, encryptedValue);
                statement.setLong(2, secretId);
                statement.executeUpdate();
            }
            JdbcAuditLogRepository.append(connection, secret.ownerId(), AuditAction.SECRET_UNSHARED, secret);
            return null;
        });
    }

    @Override
    public Set<Long> findRecipientIds(long secretId) {
        try (Connection connection = database.openConnection()) {
            return selectIds(connection, SELECT_RECIPIENTS, secretId);
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public boolean isSharedWith(long secretId, long userId) {
        try (Connection connection = database.openConnection()) {
            return isSharedWith(connection, secretId, userId);
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    static boolean isSharedWith(Connection connection, long secretId, long userId) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(EXISTS_SHARE)) {
            statement.setLong(1, secretId);
            statement.setLong(2, userId);
            try (ResultSet row = statement.executeQuery()) {
                return row.next();
            }
        }
    }

    @Override
    public Set<Long> findSharedSecretIds(long userId) {
        try (Connection connection = database.openConnection()) {
            return selectIds(connection, SELECT_SHARED_IDS, userId);
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    private static Set<Long> existingRecipients(Connection connection, long secretId, Set<Long> candidates)
            throws SQLException {
        if (candidates.isEmpty()) {
            return Set.of();
        }
        String params = String.join(",", Collections.nCopies(candidates.size(), "?"));
        String query = SELECT_RECIPIENTS + " AND user_id IN (" + params + ")";
        try (PreparedStatement statement = connection.prepareStatement(query)) {
            statement.setLong(1, secretId);
            int index = 2;
            for (long userId : candidates) {
                statement.setLong(index++, userId);
            }
            return readIds(statement);
        }
    }

    private static Set<Long> selectIds(Connection connection, String query, long id) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(query)) {
            statement.setLong(1, id);
            return readIds(statement);
        }
    }

    private static Set<Long> readIds(PreparedStatement statement) throws SQLException {
        try (ResultSet rows = statement.executeQuery()) {
            Set<Long> ids = new HashSet<>();
            while (rows.next()) {
                ids.add(rows.getLong(1));
            }
            return ids;
        }
    }

    private static void grantAccess(Connection connection, long secretId, long userId, String wrappedKey)
            throws SQLException {
        insertShareAndKey(connection, secretId, userId, wrappedKey);
        JdbcAccessRequestRepository.approvePendingForShare(connection, secretId, userId);
    }

    static void insertShareAndKey(Connection connection, long secretId, long userId, String wrappedKey)
            throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(INSERT_SHARE)) {
            statement.setLong(1, secretId);
            statement.setLong(2, userId);
            statement.executeUpdate();
        }
        insertKey(connection, secretId, userId, wrappedKey);
    }

    private static void insertKey(Connection connection, long secretId, long userId, String wrappedKey) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(INSERT_KEY)) {
            statement.setLong(1, secretId);
            statement.setLong(2, userId);
            statement.setString(3, wrappedKey);
            statement.executeUpdate();
        }
    }

    private void deleteForSecret(Connection connection, String sql, long secretId) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setLong(1, secretId);
            statement.executeUpdate();
        }
    }

    private void deleteRow(Connection connection, String sql, long secretId, long userId) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setLong(1, secretId);
            statement.setLong(2, userId);
            statement.executeUpdate();
        }
    }
}
