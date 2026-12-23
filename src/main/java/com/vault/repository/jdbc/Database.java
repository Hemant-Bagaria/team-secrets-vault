package com.vault.repository.jdbc;

import com.vault.exception.DatabaseException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class Database {
    private static final int CONNECTION_CHECK_SECONDS = 5;

    private final DatabaseSettings settings;

    public Database(DatabaseSettings settings) {
        this.settings = settings;
    }

    public Connection openConnection() throws SQLException {
        return DriverManager.getConnection(settings.url(), settings.user(), settings.password());
    }

    public void checkConnection() {
        try (Connection connection = openConnection()) {
            if (!connection.isValid(CONNECTION_CHECK_SECONDS)) {
                throw new DatabaseException("The database did not answer. Check that MySQL is running.");
            }
        } catch (SQLException e) {
            throw new DatabaseException("Could not connect to the database. Check db.properties and that MySQL is "
                    + "running. (" + e.getMessage() + ")", e);
        }
    }
}
