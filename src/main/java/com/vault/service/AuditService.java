package com.vault.service;

import com.vault.model.AuditAction;
import com.vault.model.AuditEntry;
import com.vault.model.Secret;
import java.util.List;

public interface AuditService {
    void record(long userId, AuditAction action, Secret secret);

    List<AuditEntry> historyFor(long userId);
}
