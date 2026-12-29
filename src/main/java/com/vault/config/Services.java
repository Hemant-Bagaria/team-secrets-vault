package com.vault.config;

import com.vault.service.AccessRequestService;
import com.vault.service.AuditService;
import com.vault.service.AuthService;
import com.vault.service.EncryptionService;
import com.vault.service.KeyManagementService;
import com.vault.service.NotificationService;
import com.vault.service.PasswordHasher;
import com.vault.service.ReportService;
import com.vault.service.SecretService;
import com.vault.service.SharingService;
import com.vault.service.TransferService;

public record Services(AuthService auth, SecretService secrets, SharingService sharing,
                       AccessRequestService requests, TransferService transfers,
                       NotificationService notifications, ReportService reports, AuditService audit, EncryptionService encryption,
                       KeyManagementService keys, PasswordHasher passwordHasher) { }
