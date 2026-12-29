package com.vault.repository.jdbc;

import com.vault.exception.DatabaseException;
import com.vault.exception.VaultException;
import com.vault.model.LoginState;
import com.vault.model.StoredCredentials;
import com.vault.model.UserAccount;
import com.vault.repository.UserRepository;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Optional;

public class JdbcUserRepository implements UserRepository {
    private static final String TABLE_NOT_FOUND_STATE = "42S02";
    private static final String H2_EMPTY_SCHEMA_STATE = "42S04";
    private static final String SELECT_COLUMNS = "SELECT id, username, password_hash, key_material, "
            + "recovery_data, public_key, encrypted_private_key, failed_login_attempts, locked_until FROM users ";
    private static final String SELECT_BY_ID = SELECT_COLUMNS + "WHERE id = ?";
    private static final String SELECT_BY_USERNAME = SELECT_COLUMNS + "WHERE LOWER(username) = LOWER(?)";
    private static final String INSERT = "INSERT INTO users (username, password_hash, key_material, recovery_data, "
            + "public_key, encrypted_private_key) VALUES (?, ?, ?, ?, ?, ?)";
    private static final String UPDATE_LOGIN_STATE =
            "UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?";

    private final Database database;

    public JdbcUserRepository(Database database) {
        this.database = database;
    }

    public void checkTable() {
        try (Connection connection = database.openConnection();
             Statement statement = connection.createStatement()) {
            statement.executeQuery("SELECT 1 FROM users WHERE 1 = 0").close();
        } catch (SQLException e) {
            if (TABLE_NOT_FOUND_STATE.equals(e.getSQLState()) || H2_EMPTY_SCHEMA_STATE.equals(e.getSQLState())) {
                throw new DatabaseException("The users table is missing. Run src/main/resources/schema.sql "
                        + "and verify the database name in db.properties.", e);
            }
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public Optional<UserAccount> findById(long userId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(SELECT_BY_ID)) {
            statement.setLong(1, userId);
            try (ResultSet row = statement.executeQuery()) {
                return row.next() ? Optional.of(toAccount(row)) : Optional.empty();
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public Optional<UserAccount> findByUsername(String username) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(SELECT_BY_USERNAME)) {
            statement.setString(1, username);
            try (ResultSet row = statement.executeQuery()) {
                return row.next() ? Optional.of(toAccount(row)) : Optional.empty();
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public boolean existsByUsername(String username) {
        return findByUsername(username).isPresent();
    }

    @Override
    public UserAccount create(String username, StoredCredentials credentials) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(INSERT, Statement.RETURN_GENERATED_KEYS)) {
            statement.setString(1, username);
            statement.setString(2, credentials.passwordHash());
            statement.setString(3, credentials.keyMaterial());
            statement.setString(4, credentials.recoveryData());
            statement.setString(5, credentials.publicKey());
            statement.setString(6, credentials.encryptedPrivateKey());
            try {
                statement.executeUpdate();
            } catch (SQLException failure) {
                if (JdbcSupport.isDuplicateKey(failure)) {
                    throw new VaultException("That username is already taken.");
                }
                throw failure;
            }
            return new UserAccount(JdbcSupport.generatedId(statement), username, credentials, LoginState.clear());
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    @Override
    public void saveLoginState(long userId, LoginState loginState) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(UPDATE_LOGIN_STATE)) {
            statement.setInt(1, loginState.failedAttempts());
            bindLockedUntil(statement, 2, loginState.lockedUntil());
            statement.setLong(3, userId);
            if (statement.executeUpdate() == 0) {
                throw new IllegalArgumentException("There is no user with id " + userId + ".");
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    private long generatedId(Statement statement) throws SQLException {
        try (ResultSet keys = statement.getGeneratedKeys()) {
            keys.next();
            return keys.getLong(1);
        }
    }

    private UserAccount toAccount(ResultSet row) throws SQLException {
        StoredCredentials credentials = new StoredCredentials(
                row.getString("password_hash"),
                row.getString("key_material"),
                row.getString("recovery_data"),
                row.getString("public_key"),
                row.getString("encrypted_private_key"));
        LoginState loginState = new LoginState(row.getInt("failed_login_attempts"), readLockedUntil(row));
        return new UserAccount(row.getLong("id"), row.getString("username"), credentials, loginState);
    }

    private void bindLockedUntil(PreparedStatement statement, int index, Optional<Instant> lockedUntil)
            throws SQLException {
        // DATETIME stores a wall-clock value. This repository treats that value as UTC on both writes and reads.
        if (lockedUntil.isPresent()) {
            statement.setObject(index, LocalDateTime.ofInstant(lockedUntil.get(), ZoneOffset.UTC));
        } else {
            statement.setNull(index, Types.TIMESTAMP);
        }
    }

    private Optional<Instant> readLockedUntil(ResultSet row) throws SQLException {
        LocalDateTime lockedUntil = row.getObject("locked_until", LocalDateTime.class);
        return Optional.ofNullable(lockedUntil).map(time -> time.toInstant(ZoneOffset.UTC));
    }
}
