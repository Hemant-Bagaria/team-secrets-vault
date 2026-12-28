package com.vault.repository.jdbc;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.UUID;

public final class TestDatabase {
    private TestDatabase() { }

    public static Database createWithSchema() {
        Database database = createWithoutTables();
        try {
            applySchema(database);
            return database;
        } catch (RuntimeException e) {
            database.close();
            throw e;
        }
    }

    static Database createWithoutTables() {
        String url = "jdbc:h2:mem:" + UUID.randomUUID()
                + ";MODE=MySQL;INIT=CREATE SCHEMA IF NOT EXISTS team_vault\\;SET SCHEMA team_vault";
        return new Database(new DatabaseSettings(url, "sa", ""));
    }

    private static void applySchema(Database database) {
        try (Connection connection = database.openConnection(); Statement statement = connection.createStatement()) {
            for (String sql : schemaStatements()) {
                statement.execute(sql);
            }
        } catch (SQLException e) {
            throw new IllegalStateException("The test schema could not be applied.", e);
        }
    }

    private static String[] schemaStatements() {
        try (InputStream schema = TestDatabase.class.getResourceAsStream("/schema.sql")) {
            return new String(schema.readAllBytes(), StandardCharsets.UTF_8)
                    .replace(" DEFAULT CHARACTER SET utf8mb4", "")
                    .replace("VARCHAR(50) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_ci", "VARCHAR_IGNORECASE(50)")
                    .replace("VARCHAR(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_ci", "VARCHAR_IGNORECASE(100)")
                    .split(";");
        } catch (IOException e) {
            throw new IllegalStateException("schema.sql could not be read.", e);
        }
    }
}
