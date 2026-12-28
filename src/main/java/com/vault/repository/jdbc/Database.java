package com.vault.repository.jdbc;

import com.vault.exception.DatabaseException;
import com.zaxxer.hikari.HikariDataSource;
import java.sql.Connection;
import java.sql.SQLException;

public class Database implements AutoCloseable {
    private static final int CONNECTION_CHECK_SECONDS = 5;
    private static final int MAXIMUM_POOL_SIZE = 4;

    private final HikariDataSource pool;

    public Database(DatabaseSettings settings) {
        pool = new HikariDataSource();
        pool.setJdbcUrl(settings.url());
        pool.setUsername(settings.user());
        pool.setPassword(settings.password());
        pool.setMaximumPoolSize(MAXIMUM_POOL_SIZE);
        pool.setMinimumIdle(0);
        pool.setConnectionTimeout(CONNECTION_CHECK_SECONDS * 1_000L);
        pool.setInitializationFailTimeout(-1);
    }

    public Connection openConnection() throws SQLException {
        try {
            return pool.getConnection();
        } catch (RuntimeException invalidPoolConfiguration) {
            throw new SQLException("Could not open a pooled connection.", invalidPoolConfiguration);
        }
    }

    public <T> T inTransaction(TransactionWork<T> work) {
        try (Connection connection = openConnection()) {
            connection.setAutoCommit(false);
            try {
                T result = work.run(connection);
                connection.commit();
                return result;
            } catch (SQLException | RuntimeException failure) {
                try {
                    connection.rollback();
                } catch (SQLException rollbackFailure) {
                    failure.addSuppressed(rollbackFailure);
                }
                throw failure;
            }
        } catch (SQLException e) {
            throw DatabaseException.failed(e);
        }
    }

    public void checkConnection() {
        try (Connection connection = openConnection()) {
            if (!connection.isValid(CONNECTION_CHECK_SECONDS)) {
                throw new DatabaseException("The database did not answer. Check that MySQL is running.");
            }
        } catch (SQLException e) {
            throw new DatabaseException("Could not connect to the database. Check db.properties and that MySQL is running.", e);
        }
    }

    @Override
    public void close() {
        pool.close();
    }

    @FunctionalInterface
    public interface TransactionWork<T> {
        T run(Connection connection) throws SQLException;
    }
}
