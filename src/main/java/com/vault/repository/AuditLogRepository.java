package com.vault.repository;

import com.vault.model.AuditAction;
import com.vault.model.AuditEntry;
import com.vault.model.Secret;
import java.util.List;

/** Add-only: there is deliberately no update or delete. */
public interface AuditLogRepository {
    void append(long userId, AuditAction action, Secret secret);

    List<AuditEntry> findVisibleTo(long userId);
}
