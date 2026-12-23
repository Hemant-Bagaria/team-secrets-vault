package com.vault.repository.jdbc;

import com.vault.exception.DatabaseException;
import java.io.IOException;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

public record DatabaseSettings(String url, String user, String password) {
    private static final String MISSING_FILE_HELP =
            "Database settings not found. Copy db.properties.example to db.properties and fill it in.";

    public static DatabaseSettings fromFile(Path file) {
        Properties properties = readProperties(file);
        return new DatabaseSettings(
                required(properties, "db.url"),
                required(properties, "db.user"),
                required(properties, "db.password"));
    }

    private static Properties readProperties(Path file) {
        if (!Files.exists(file)) {
            throw new DatabaseException(MISSING_FILE_HELP);
        }
        try (Reader reader = Files.newBufferedReader(file)) {
            Properties properties = new Properties();
            properties.load(reader);
            return properties;
        } catch (IOException e) {
            throw new DatabaseException("The database settings file could not be read: " + e.getMessage());
        }
    }

    private static String required(Properties properties, String key) {
        String value = properties.getProperty(key);
        if (value == null || value.isBlank()) {
            throw new DatabaseException("The database settings file has no value for " + key + ".");
        }
        return value.trim();
    }
}
