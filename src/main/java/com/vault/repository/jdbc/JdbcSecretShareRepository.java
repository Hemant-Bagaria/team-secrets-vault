package com.vault.repository.jdbc;

import com.vault.exception.DatabaseException;
import com.vault.repository.SecretShareRepository;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.HashSet;
import java.util.Set;

public class JdbcSecretShareRepository implements SecretShareRepository {
    private static final String INSERT_SHARE = "INSERT INTO secret_shares (secret_id, user_id) VALUES (?, ?)";
    private static final String INSERT_KEY = "INSERT INTO secret_keys (secret_id, user_id, encrypted_key) "
            + "VALUES (?, ?, ?)";
    private static final String DELETE_SHARE = "DELETE FROM secret_shares WHERE secret_id = ? AND user_id = ?";
    private static final String DELETE_KEY = "DELETE FROM secret_keys WHERE secret_id = ? AND user_id = ?";
    private static final String EXISTS_SHARE = "SELECT 1 FROM secret_shares WHERE secret_id = ? AND user_id = ?";
    private static final String SELECT_SHARED_IDS = "SELECT secret_id FROM secret_shares WHERE user_id = ?";

    private final Database database;

    public JdbcSecretShareRepository(Database database) {
        this.database = database;
    }

    @Override
    public void addShare(long secretId, long userId, String wrappedKey) {
        database.inTransaction(connection -> {
            insertShare(connection, secretId, userId);
            insertKey(connection, secretId, userId, wrappedKey);
            return null;
        });
    }

    @Override
    public void removeShare(long secretId, long userId) {
        database.inTransaction(connection -> {
            deleteRow(connection, DELETE_SHARE, secretId, userId);
            deleteRow(connection, DELETE_KEY, secretId, userId);
            return null;
        });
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
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(SELECT_SHARED_IDS)) {
            statement.setLong(1, userId);
            try (ResultSet rows = statement.executeQuery()) {
                Set<Long> secretIds = new HashSet<>();
                while (rows.next()) {
                    secretIds.add(rows.getLong("secret_id"));
                }
                return secretIds;
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    private void insertShare(Connection connection, long secretId, long userId) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(INSERT_SHARE)) {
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

    private void deleteRow(Connection connection, String sql, long secretId, long userId) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setLong(1, secretId);
            statement.setLong(2, userId);
            statement.executeUpdate();
        }
    }
}
