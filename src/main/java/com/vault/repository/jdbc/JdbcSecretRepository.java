package com.vault.repository.jdbc;

import com.vault.exception.DatabaseException;
import com.vault.exception.VaultException;
import com.vault.model.AuditAction;
import com.vault.model.EncryptedSecret;
import com.vault.model.Secret;
import com.vault.model.SecretListing;
import com.vault.repository.SecretRepository;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

public class JdbcSecretRepository implements SecretRepository {
    private static final String INSERT_SECRET = "INSERT INTO secrets (name, encrypted_value, owner_id, is_private, "
            + "expires_at) VALUES (?, ?, ?, ?, ?)";
    private static final String INSERT_KEY = "INSERT INTO secret_keys (secret_id, user_id, encrypted_key) "
            + "VALUES (?, ?, ?)";
    private static final String SELECT_BY_ID = "SELECT id, name, encrypted_value, owner_id, is_private, expires_at "
            + "FROM secrets WHERE id = ?";
    private static final String SELECT_VISIBLE = "SELECT s.id, s.name, s.owner_id, u.username AS owner_name, "
            + "s.is_private, s.expires_at FROM secrets s JOIN users u ON u.id = s.owner_id "
            + "WHERE s.is_private = FALSE OR s.owner_id = ? ORDER BY s.name";
    private static final String SELECT_OWNED = "SELECT id, name, encrypted_value, owner_id, is_private, expires_at "
            + "FROM secrets WHERE owner_id = ? ORDER BY name";
    private static final String NAME_EXISTS = "SELECT 1 FROM secrets WHERE owner_id = ? AND LOWER(name) = LOWER(?)";
    private static final String SELECT_KEY = "SELECT encrypted_key FROM secret_keys WHERE secret_id = ? "
            + "AND user_id = ?";
    private static final String UPDATE_VALUE = "UPDATE secrets SET encrypted_value = ? WHERE id = ? AND owner_id = ?";
    private static final String DELETE = "DELETE FROM secrets WHERE id = ? AND owner_id = ?";

    private final Database database;

    public JdbcSecretRepository(Database database) {
        this.database = database;
    }

    @Override
    public Secret create(long ownerId, EncryptedSecret secret, String ownerWrappedKey) {
        return database.inTransaction(connection -> {
            long secretId = insertSecret(connection, ownerId, secret);
            insertKey(connection, secretId, ownerId, ownerWrappedKey);
            Secret created = new Secret(secretId, secret.name(), secret.encryptedValue(), ownerId, secret.isPrivate(),
                    secret.expiresAt());
            JdbcAuditLogRepository.append(connection, ownerId, AuditAction.SECRET_ADDED, created);
            return created;
        });
    }

    @Override
    public Optional<Secret> findById(long secretId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(SELECT_BY_ID)) {
            statement.setLong(1, secretId);
            try (ResultSet row = statement.executeQuery()) {
                return row.next() ? Optional.of(toSecret(row)) : Optional.empty();
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public List<SecretListing> findVisibleTo(long userId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(SELECT_VISIBLE)) {
            statement.setLong(1, userId);
            try (ResultSet rows = statement.executeQuery()) {
                List<SecretListing> listings = new ArrayList<>();
                while (rows.next()) {
                    listings.add(toListing(rows));
                }
                return listings;
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public List<Secret> findOwnedBy(long ownerId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(SELECT_OWNED)) {
            statement.setLong(1, ownerId);
            try (ResultSet rows = statement.executeQuery()) {
                List<Secret> owned = new ArrayList<>();
                while (rows.next()) {
                    owned.add(toSecret(rows));
                }
                return owned;
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public boolean existsByOwnerAndName(long ownerId, String name) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(NAME_EXISTS)) {
            statement.setLong(1, ownerId);
            statement.setString(2, name);
            try (ResultSet row = statement.executeQuery()) {
                return row.next();
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public Optional<String> findWrappedKey(long secretId, long userId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(SELECT_KEY)) {
            statement.setLong(1, secretId);
            statement.setLong(2, userId);
            try (ResultSet row = statement.executeQuery()) {
                return row.next() ? Optional.of(row.getString("encrypted_key")) : Optional.empty();
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public void updateValue(Secret secret, String encryptedValue) {
        database.inTransaction(connection -> {
            JdbcSupport.lockCurrentSecret(connection, secret);
            try (PreparedStatement statement = connection.prepareStatement(UPDATE_VALUE)) {
                statement.setString(1, encryptedValue);
                statement.setLong(2, secret.id());
                statement.setLong(3, secret.ownerId());
                requireOneRow(statement.executeUpdate());
            }
            JdbcAuditLogRepository.append(connection, secret.ownerId(), AuditAction.SECRET_CHANGED, secret);
            return null;
        });
    }

    @Override
    public void delete(Secret secret) {
        database.inTransaction(connection -> {
            try (PreparedStatement statement = connection.prepareStatement(DELETE)) {
                statement.setLong(1, secret.id());
                statement.setLong(2, secret.ownerId());
                requireOneRow(statement.executeUpdate());
            }
            JdbcAuditLogRepository.append(connection, secret.ownerId(), AuditAction.SECRET_DELETED, secret);
            return null;
        });
    }

    private long insertSecret(Connection connection, long ownerId, EncryptedSecret secret) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(INSERT_SECRET, Statement.RETURN_GENERATED_KEYS)) {
            statement.setString(1, secret.name());
            statement.setString(2, secret.encryptedValue());
            statement.setLong(3, ownerId);
            statement.setBoolean(4, secret.isPrivate());
            JdbcSupport.bindOptionalDate(statement, 5, secret.expiresAt());
            try {
                statement.executeUpdate();
            } catch (SQLException failure) {
                if (JdbcSupport.isDuplicateKey(failure)) {
                    throw new VaultException("You already have a secret with that name.");
                }
                throw failure;
            }
            return JdbcSupport.generatedId(statement);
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

    private void requireOneRow(int changedRows) {
        if (changedRows == 0) {
            throw new VaultException("The secret no longer exists or you no longer own it.");
        }
    }

    private Secret toSecret(ResultSet row) throws SQLException {
        return new Secret(row.getLong("id"), row.getString("name"), row.getString("encrypted_value"),
                row.getLong("owner_id"), row.getBoolean("is_private"), JdbcSupport.readOptionalDate(row, "expires_at"));
    }

    private SecretListing toListing(ResultSet row) throws SQLException {
        return new SecretListing(row.getLong("id"), row.getString("name"), row.getLong("owner_id"),
                row.getString("owner_name"), row.getBoolean("is_private"), JdbcSupport.readOptionalDate(row, "expires_at"));
    }
}
