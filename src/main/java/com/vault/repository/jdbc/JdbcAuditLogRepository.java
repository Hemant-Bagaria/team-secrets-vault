package com.vault.repository.jdbc;

import com.vault.exception.DatabaseException;
import com.vault.model.AuditAction;
import com.vault.model.AuditEntry;
import com.vault.model.Secret;
import com.vault.repository.AuditLogRepository;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

public class JdbcAuditLogRepository implements AuditLogRepository {
    private static final String INSERT = "INSERT INTO audit_logs (user_id, secret_id, secret_name, action) "
            + "VALUES (?, ?, ?, ?)";
    private static final String SELECT_VISIBLE = "SELECT a.timestamp AS logged_at, u.username, a.action, "
            + "a.secret_name FROM audit_logs a JOIN users u ON u.id = a.user_id "
            + "LEFT JOIN secrets s ON s.id = a.secret_id WHERE a.user_id = ? OR s.owner_id = ? "
            + "ORDER BY a.timestamp DESC, a.id DESC";

    private final Database database;

    public JdbcAuditLogRepository(Database database) {
        this.database = database;
    }

    @Override
    public void append(long userId, AuditAction action, Secret secret) {
        try (Connection connection = database.openConnection()) {
            append(connection, userId, action, secret);
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    static void append(Connection connection, long userId, AuditAction action, Secret secret) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(INSERT)) {
            statement.setLong(1, userId);
            statement.setLong(2, secret.id());
            statement.setString(3, secret.name());
            statement.setString(4, action.name());
            statement.executeUpdate();
        }
    }

    @Override
    public List<AuditEntry> findVisibleTo(long userId) {
        try (Connection connection = database.openConnection();
             PreparedStatement statement = connection.prepareStatement(SELECT_VISIBLE)) {
            statement.setLong(1, userId);
            statement.setLong(2, userId);
            try (ResultSet rows = statement.executeQuery()) {
                List<AuditEntry> entries = new ArrayList<>();
                while (rows.next()) {
                    entries.add(toEntry(rows));
                }
                return entries;
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    private AuditEntry toEntry(ResultSet row) throws SQLException {
        return new AuditEntry(row.getObject("logged_at", LocalDateTime.class), row.getString("username"),
                row.getString("action"), Optional.ofNullable(row.getString("secret_name")));
    }
}
