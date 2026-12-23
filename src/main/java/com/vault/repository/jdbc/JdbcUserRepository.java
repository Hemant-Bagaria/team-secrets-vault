package com.vault.repository.jdbc;

import com.vault.exception.DatabaseException;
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
    private static final String SELECT_BY_USERNAME = "SELECT id, username, password_hash, key_material, "
            + "recovery_data, failed_login_attempts, locked_until FROM users WHERE LOWER(username) = LOWER(?)";
    private static final String INSERT = "INSERT INTO users (username, password_hash, key_material, recovery_data) "
            + "VALUES (?, ?, ?, ?)";
    private static final String UPDATE_LOGIN_STATE =
            "UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?";

    private final Database database;

    public JdbcUserRepository(Database database) {
        this.database = database;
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
            statement.executeUpdate();
            return new UserAccount(generatedId(statement), username, credentials, LoginState.clear());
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
                row.getString("password_hash"), row.getString("key_material"), row.getString("recovery_data"));
        LoginState loginState = new LoginState(row.getInt("failed_login_attempts"), readLockedUntil(row));
        return new UserAccount(row.getLong("id"), row.getString("username"), credentials, loginState);
    }

    private void bindLockedUntil(PreparedStatement statement, int index, Optional<Instant> lockedUntil)
            throws SQLException {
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
