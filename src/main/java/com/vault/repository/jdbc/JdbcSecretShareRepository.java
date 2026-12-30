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
            )
            """;

    private final Database database;

    public JdbcSecretShareRepository(Database database) {
        this.database = database;
    }

    @Override
    public void addShare(Secret secret, long userId, String wrappedKey) {
        database.inTransaction(connection -> {
            JdbcSupport.lockCurrentSecret(connection, secret);
            insertShareAndKey(connection, secret.id(), userId, wrappedKey);
            return null;
        });
    }

    @Override
    public Map<Long, String> findUnsharedPublicKeys(Secret secret) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(SELECT_UNSHARED_KEYS)) {
            statement.setLong(1, secret.ownerId());
            statement.setLong(2, secret.id());
            try (ResultSet rows = statement.executeQuery()) {
                Map<Long, String> keys = new HashMap<>();
                while (rows.next()) {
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
            Set<Long> existing = selectIds(connection, SELECT_RECIPIENTS, secret.id());
            int added = 0;
            for (var entry : wrappedKeys.entrySet()) {
                if (!existing.contains(entry.getKey())) {
                    insertShareAndKey(connection, secret.id(), entry.getKey(), entry.getValue());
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
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(EXISTS_SHARE)) {
            statement.setLong(1, secretId);
            statement.setLong(2, userId);
            try (ResultSet row = statement.executeQuery()) {
                return row.next();
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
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

    private static Set<Long> selectIds(Connection connection, String query, long id) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(query)) {
            statement.setLong(1, id);
            try (ResultSet rows = statement.executeQuery()) {
                Set<Long> secretIds = new HashSet<>();
                while (rows.next()) {
                    secretIds.add(rows.getLong(1));
                }
                return secretIds;
            }
        }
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
