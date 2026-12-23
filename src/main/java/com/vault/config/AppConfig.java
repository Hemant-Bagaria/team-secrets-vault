package com.vault.config;

import com.vault.repository.UserRepository;
import com.vault.repository.jdbc.Database;
import com.vault.repository.jdbc.DatabaseSettings;
import com.vault.repository.jdbc.JdbcUserRepository;
import com.vault.service.AuthService;
import com.vault.service.EncryptionService;
import com.vault.service.auth.AccountCredentials;
import com.vault.service.auth.DefaultAuthService;
import com.vault.service.auth.LoginLockPolicy;
import com.vault.service.auth.LoginLockService;
import com.vault.service.crypto.AesGcmEncryptionService;
import com.vault.service.crypto.Pbkdf2KeyManagementService;
import com.vault.service.crypto.Pbkdf2PasswordHasher;
import com.vault.service.placeholder.UnimplementedAccessRequestService;
import com.vault.service.placeholder.UnimplementedAuditService;
import com.vault.service.placeholder.UnimplementedNotificationService;
import com.vault.service.placeholder.UnimplementedSecretService;
import com.vault.service.placeholder.UnimplementedSharingService;
import com.vault.service.placeholder.UnimplementedTransferService;
import java.nio.file.Path;
import java.time.Clock;

/** The only place where interfaces are connected to implementations. */
public final class AppConfig {
    private static final Path DATABASE_SETTINGS_FILE = Path.of("db.properties");

    private AppConfig() { }

    public static Services createServices() {
        Database database = new Database(DatabaseSettings.fromFile(DATABASE_SETTINGS_FILE));
        database.checkConnection();
        return new Services(
                createAuthService(database),
                new UnimplementedSecretService(),
                new UnimplementedSharingService(),
                new UnimplementedAccessRequestService(),
                new UnimplementedTransferService(),
                new UnimplementedNotificationService(),
                new UnimplementedAuditService());
    }

    private static AuthService createAuthService(Database database) {
        UserRepository users = new JdbcUserRepository(database);
        EncryptionService encryption = new AesGcmEncryptionService();
        AccountCredentials credentials = new AccountCredentials(
                new Pbkdf2PasswordHasher(), new Pbkdf2KeyManagementService(), encryption);
        LoginLockService lockService = new LoginLockService(users, new LoginLockPolicy(Clock.systemUTC()));
        return new DefaultAuthService(users, credentials, lockService);
    }
}
