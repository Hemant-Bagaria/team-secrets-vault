package com.vault.config;

import com.vault.repository.InMemoryUserRepository;
import com.vault.repository.UserRepository;
import com.vault.service.AuthService;
import com.vault.service.EncryptionService;
import com.vault.service.KeyManagementService;
import com.vault.service.PasswordHasher;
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
import java.time.Clock;

/** The only place where interfaces are connected to implementations. */
public final class AppConfig {
    private AppConfig() { }

    public static Services createServices() {
        EncryptionService encryption = new AesGcmEncryptionService();
        KeyManagementService keys = new Pbkdf2KeyManagementService();
        PasswordHasher passwordHasher = new Pbkdf2PasswordHasher();
        return new Services(
                createAuthService(encryption, keys, passwordHasher),
                new UnimplementedSecretService(),
                new UnimplementedSharingService(),
                new UnimplementedAccessRequestService(),
                new UnimplementedTransferService(),
                new UnimplementedNotificationService(),
                new UnimplementedAuditService(),
                encryption,
                keys,
                passwordHasher);
    }

    private static AuthService createAuthService(EncryptionService encryption, KeyManagementService keys,
                                                 PasswordHasher passwordHasher) {
        UserRepository users = new InMemoryUserRepository();
        AccountCredentials credentials = new AccountCredentials(passwordHasher, keys, encryption);
        LoginLockService lockService = new LoginLockService(users, new LoginLockPolicy(Clock.systemUTC()));
        return new DefaultAuthService(users, credentials, lockService);
    }
}
