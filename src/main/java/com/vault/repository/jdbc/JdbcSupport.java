package com.vault.repository.jdbc;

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
