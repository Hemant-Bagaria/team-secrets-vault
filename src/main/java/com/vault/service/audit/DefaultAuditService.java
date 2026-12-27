package com.vault.service.audit;

import com.vault.model.AuditAction;
import com.vault.model.AuditEntry;
import com.vault.model.Secret;
import com.vault.repository.AuditLogRepository;
import com.vault.service.AuditService;
import java.util.List;

public class DefaultAuditService implements AuditService {
    private final AuditLogRepository auditLog;

    public DefaultAuditService(AuditLogRepository auditLog) {
        this.auditLog = auditLog;
    }

    @Override
    public void record(long userId, AuditAction action, Secret secret) {
        auditLog.append(userId, action, secret);
    }

    @Override
    public List<AuditEntry> historyFor(long userId) {
        return auditLog.findVisibleTo(userId);
    }
}
