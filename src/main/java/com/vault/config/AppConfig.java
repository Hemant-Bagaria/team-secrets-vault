package com.vault.config;

import com.vault.repository.AccessRequestRepository;
import com.vault.repository.OwnershipTransferRepository;
import com.vault.repository.SecretRepository;
import com.vault.repository.SecretShareRepository;
import com.vault.repository.UserRepository;
import com.vault.repository.jdbc.Database;
import com.vault.repository.jdbc.DatabaseSettings;
import com.vault.repository.jdbc.JdbcAccessRequestRepository;
import com.vault.repository.jdbc.JdbcAuditLogRepository;
import com.vault.repository.jdbc.JdbcOwnershipTransferRepository;
import com.vault.repository.jdbc.JdbcSecretRepository;
import com.vault.repository.jdbc.JdbcSecretShareRepository;
import com.vault.repository.jdbc.JdbcUserRepository;
import com.vault.service.AsymmetricKeyService;
import com.vault.service.AuditService;
import com.vault.service.audit.DefaultAuditService;
import com.vault.service.AuthService;
import com.vault.service.EncryptionService;
import com.vault.service.KeyManagementService;
import com.vault.service.PasswordHasher;
import com.vault.service.SecretService;
import com.vault.service.auth.AccountCredentials;
import com.vault.service.auth.DefaultAuthService;
import com.vault.service.auth.LoginLockPolicy;
import com.vault.service.auth.LoginLockService;
import com.vault.service.crypto.AesGcmEncryptionService;
import com.vault.service.crypto.Pbkdf2KeyManagementService;
import com.vault.service.crypto.Pbkdf2PasswordHasher;
import com.vault.service.crypto.RsaKeyService;
import com.vault.service.notification.DefaultNotificationService;
import com.vault.service.notification.ExpiryPolicy;
import com.vault.service.report.DefaultReportService;
import com.vault.service.request.DefaultAccessRequestService;
import com.vault.service.secret.DefaultSecretService;
import com.vault.service.sharing.DefaultSharingService;
import com.vault.service.transfer.DefaultTransferService;
import java.nio.file.Path;
import java.time.Clock;

/** The only place where interfaces are connected to implementations. */
public final class AppConfig {
    private static final Path DATABASE_SETTINGS_FILE = Path.of("db.properties");

    private AppConfig() { }

    public static Database openDatabase() {
        return new Database(DatabaseSettings.fromFile(DATABASE_SETTINGS_FILE));
    }

    public static Services createServices(Database database) {
        database.checkConnection();
        JdbcUserRepository users = new JdbcUserRepository(database);
        users.checkTable();
        EncryptionService encryption = new AesGcmEncryptionService();
        KeyManagementService keys = new Pbkdf2KeyManagementService();
        PasswordHasher passwordHasher = new Pbkdf2PasswordHasher();
        AsymmetricKeyService asymmetricKeys = new RsaKeyService();
        SecretRepository secrets = new JdbcSecretRepository(database);
        String limit = System.getProperty("vault.maxBulkRecipients");
        SecretShareRepository shares = limit == null ? new JdbcSecretShareRepository(database)
                : new JdbcSecretShareRepository(database, Integer.parseInt(limit));
        AccessRequestRepository requests = new JdbcAccessRequestRepository(database);
        OwnershipTransferRepository transfers = new JdbcOwnershipTransferRepository(database);
        AuditService audit = new DefaultAuditService(new JdbcAuditLogRepository(database));
        SecretService secretService = new DefaultSecretService(secrets, shares, encryption, asymmetricKeys, audit);
        ExpiryPolicy expiryPolicy = new ExpiryPolicy();
        return new Services(
                createAuthService(users, encryption, keys, passwordHasher, asymmetricKeys),
                secretService,
                new DefaultSharingService(secrets, shares, users, asymmetricKeys, encryption, audit),
                new DefaultAccessRequestService(requests, secrets, shares, users, asymmetricKeys, audit),
                new DefaultTransferService(transfers, secrets, users, asymmetricKeys, audit),
                new DefaultNotificationService(requests, transfers, secretService, expiryPolicy),
                new DefaultReportService(secretService, audit, expiryPolicy),
                audit,
                encryption,
                keys,
                passwordHasher);
    }

    private static AuthService createAuthService(UserRepository users, EncryptionService encryption,
                                                 KeyManagementService keys,
                                                 PasswordHasher passwordHasher, AsymmetricKeyService asymmetricKeys) {
        AccountCredentials credentials = new AccountCredentials(passwordHasher, keys, encryption, asymmetricKeys);
        LoginLockService lockService = new LoginLockService(users, new LoginLockPolicy(Clock.systemUTC()));
        return new DefaultAuthService(users, credentials, lockService);
    }
}
