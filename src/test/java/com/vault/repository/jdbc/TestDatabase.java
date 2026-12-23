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
        String url = "jdbc:h2:mem:" + UUID.randomUUID() + ";MODE=MySQL;DB_CLOSE_DELAY=-1";
        Database database = new Database(new DatabaseSettings(url, "sa", ""));
        applySchema(database);
        return database;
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
            return new String(schema.readAllBytes(), StandardCharsets.UTF_8).split(";");
        } catch (IOException e) {
            throw new IllegalStateException("schema.sql could not be read.", e);
        }
    }
}
