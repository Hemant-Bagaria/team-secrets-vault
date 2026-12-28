package com.vault.config;

import com.vault.service.crypto.AesGcmEncryptionService;
import com.vault.service.crypto.Pbkdf2KeyManagementService;
import com.vault.service.crypto.Pbkdf2PasswordHasher;
import com.vault.service.placeholder.DevelopmentAuthService;
import com.vault.service.placeholder.UnimplementedAccessRequestService;
import com.vault.service.placeholder.UnimplementedAuditService;
import com.vault.service.placeholder.UnimplementedNotificationService;
import com.vault.service.placeholder.UnimplementedSecretService;
import com.vault.service.placeholder.UnimplementedSharingService;
import com.vault.service.placeholder.UnimplementedTransferService;

/** The only place where interfaces are connected to implementations. */
public final class AppConfig {
    private AppConfig() { }

    public static Services createServices() {
        return new Services(
                new DevelopmentAuthService(),
                new UnimplementedSecretService(),
                new UnimplementedSharingService(),
                new UnimplementedAccessRequestService(),
                new UnimplementedTransferService(),
                new UnimplementedNotificationService(),
                new UnimplementedAuditService(),
                new AesGcmEncryptionService(),
                new Pbkdf2KeyManagementService(),
                new Pbkdf2PasswordHasher());
    }
}
