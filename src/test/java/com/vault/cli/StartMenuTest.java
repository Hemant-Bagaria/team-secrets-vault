package com.vault.cli;

import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.config.AppConfig;
import com.vault.model.Session;
import com.vault.model.User;
import com.vault.repository.jdbc.TestDatabase;
import org.junit.jupiter.api.Test;

class StartMenuTest {
    @Test
    void signsUpLogsInAndLogsOutThroughTheMenus() {
        TestConsole console = new TestConsole("2", "Alice", "VaultPassword1", "VaultPassword1", "",
                "1", "alice", "VaultPassword1", "1", "0", "0");

        try (var database = TestDatabase.createWithSchema()) {
            new StartMenu(console.io(), AppConfig.createServices(database)).run();
        }

        String output = console.shownText();
        assertTrue(output.contains("Account created. Your RECOVERY KEY is:"));
        assertTrue(output.contains("Welcome, Alice."));
        assertTrue(output.contains("=== Main menu (Alice) ==="));
        assertTrue(output.contains("Secrets are not implemented yet."));
    }

    @Test
    void rejectsBlankSecretFieldsBeforeContinuing() {
        TestConsole console = new TestConsole("5", " ", "5", "Token", " ", "0");
        try (var database = TestDatabase.createWithSchema()) {
            var services = AppConfig.createServices(database);
            Session session = new Session(new User(1L, "Alice"), services.encryption().newSecretKey());
            new MainMenu(console.io(), services, session).run();
        }

        String output = console.shownText();
        assertTrue(output.contains("The secret name cannot be empty."));
        assertTrue(output.contains("The secret value cannot be empty."));
    }
}
