package com.vault.repository.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.config.AppConfig;
import com.vault.exception.DatabaseException;
import java.sql.SQLException;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class DatabaseStartupTest {
    @Test
    void startsWhenTheUsersTableExists() {
        try (Database database = TestDatabase.createWithSchema()) {
            assertNotNull(AppConfig.createServices(database).auth());
        }
    }

    @Test
    void missingUsersTableStopsStartupWithSetupInstructions() {
        try (Database database = TestDatabase.createWithoutTables()) {
            DatabaseException error = assertThrows(DatabaseException.class, () -> AppConfig.createServices(database));

            assertTrue(error.getMessage().contains("The users table is missing."));
            assertTrue(error.getMessage().contains("schema.sql"));
            assertTrue(error.getCause() instanceof SQLException);
        }
    }

    @Test
    void badConnectionStopsStartupWithoutExposingDriverDetails() {
        String url = "jdbc:h2:mem:" + UUID.randomUUID() + ";IFEXISTS=TRUE";
        try (Database database = new Database(new DatabaseSettings(url, "sa", ""))) {
            DatabaseException error = assertThrows(DatabaseException.class, () -> AppConfig.createServices(database));

            assertEquals("Could not connect to the database. Check db.properties and that MySQL is running.",
                    error.getMessage());
            assertTrue(error.getCause() instanceof SQLException);
        }
    }

    @Test
    void closingABorrowedConnectionReturnsItToThePool() throws SQLException {
        try (Database database = TestDatabase.createWithoutTables()) {
            int session = sessionId(database);

            assertEquals(session, sessionId(database));
        }
    }

    private int sessionId(Database database) throws SQLException {
        try (var connection = database.openConnection();
             var statement = connection.createStatement();
             var row = statement.executeQuery("SELECT SESSION_ID()")) {
            assertTrue(row.next());
            return row.getInt(1);
        }
    }
}
