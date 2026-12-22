package com.vault.config;

import com.vault.service.AccessRequestService;
import com.vault.service.AuditService;
import com.vault.service.AuthService;
import com.vault.service.NotificationService;
import com.vault.service.SecretService;
import com.vault.service.SharingService;
import com.vault.service.TransferService;

public record Services(AuthService auth, SecretService secrets, SharingService sharing,
                       AccessRequestService requests, TransferService transfers,
                       NotificationService notifications, AuditService audit) { }
