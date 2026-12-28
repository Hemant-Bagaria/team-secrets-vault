package com.vault.repository.jdbc;

import com.vault.exception.VaultException;
import com.vault.model.Secret;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.LocalDate;
import java.util.Optional;

final class JdbcSupport {
    private static final int MYSQL_DUPLICATE_KEY = 1062;
    private static final String H2_DUPLICATE_KEY_STATE = "23505";

    private JdbcSupport() { }

    static boolean isDuplicateKey(SQLException failure) {
        return failure.getErrorCode() == MYSQL_DUPLICATE_KEY
                || H2_DUPLICATE_KEY_STATE.equals(failure.getSQLState());
    }

    static void lockCurrentSecret(Connection connection, Secret expected) throws SQLException {
        String query = "SELECT owner_id, encrypted_value FROM secrets WHERE id = ? FOR UPDATE";
        try (PreparedStatement statement = connection.prepareStatement(query)) {
            statement.setLong(1, expected.id());
            try (ResultSet row = statement.executeQuery()) {
                if (!row.next() || row.getLong("owner_id") != expected.ownerId()
                        || !expected.encryptedValue().equals(row.getString("encrypted_value"))) {
                    throw new VaultException("The secret changed. Please reopen it and try again.");
                }
            }
        }
    }

    static long generatedId(Statement statement) throws SQLException {
        try (ResultSet keys = statement.getGeneratedKeys()) {
            keys.next();
            return keys.getLong(1);
        }
    }

    static void bindOptionalDate(PreparedStatement statement, int index, Optional<LocalDate> date)
            throws SQLException {
        if (date.isPresent()) {
            statement.setObject(index, date.get());
        } else {
            statement.setNull(index, Types.DATE);
        }
    }

    static Optional<LocalDate> readOptionalDate(ResultSet row, String column) throws SQLException {
        return Optional.ofNullable(row.getObject(column, LocalDate.class));
    }
}
