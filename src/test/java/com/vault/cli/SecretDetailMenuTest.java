package com.vault.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.vault.config.AppConfig;
import com.vault.model.NewSecret;
import com.vault.repository.jdbc.TestDatabase;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class SecretDetailMenuTest {
    @Test
    void onlyNonPrivateSecretsShowSharingOptions() {
        try (var database = TestDatabase.createWithSchema()) {
            var services = AppConfig.createServices(database);
            services.auth().register("Alice", "VaultPassword1");
            var alice = services.auth().login("Alice", "VaultPassword1");
            services.secrets().createSecret(alice, new NewSecret("personal", "value", Optional.empty(), true));
            services.secrets().createSecret(alice, new NewSecret("team", "value", Optional.empty(), false));
            var owned = services.secrets().listOwned(alice.user().id());
            assertEquals(2, owned.size());
            for (var secret : owned) {
                TestConsole console = new TestConsole("0");
                new SecretDetailMenu(console.io(), services, alice, secret).run();
                String menu = console.shownText();
                if (secret.name().equals("personal")) {
                    assertFalse(menu.contains("Share"));
                    assertFalse(menu.contains("Unshare"));
                } else {
                    assertTrue(menu.contains("Share with everyone"));
                    assertTrue(menu.contains("Unshare"));
                }
            }
        }
    }
}
