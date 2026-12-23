package com.vault.repository.jdbc;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.vault.exception.DatabaseException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DatabaseSettingsTest {
    @TempDir
    Path folder;

    @Test
    void fromFileReadsUrlUserAndPassword() throws IOException {
        Path file = writeSettings("db.url=jdbc:mysql://localhost/vault\ndb.user=vault\ndb.password=secret\n");

        DatabaseSettings settings = DatabaseSettings.fromFile(file);

        assertEquals(new DatabaseSettings("jdbc:mysql://localhost/vault", "vault", "secret"), settings);
    }

    @Test
    void fromFileExplainsWhatToDoWhenTheFileIsMissing() {
        DatabaseException error = assertThrows(DatabaseException.class,
                () -> DatabaseSettings.fromFile(folder.resolve("db.properties")));

        assertEquals("Database settings not found. Copy db.properties.example to db.properties and fill it in.",
                error.getMessage());
    }

    @Test
    void fromFileNamesTheMissingSetting() throws IOException {
        Path file = writeSettings("db.url=jdbc:mysql://localhost/vault\ndb.user=vault\n");

        DatabaseException error = assertThrows(DatabaseException.class, () -> DatabaseSettings.fromFile(file));

        assertEquals("The database settings file has no value for db.password.", error.getMessage());
    }

    private Path writeSettings(String content) throws IOException {
        Path file = folder.resolve("db.properties");
        Files.writeString(file, content, UTF_8);
        return file;
    }
}
