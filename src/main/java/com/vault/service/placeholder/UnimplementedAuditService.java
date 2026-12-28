package com.vault.service.placeholder;

import com.vault.model.AuditEntry;
import com.vault.service.AuditService;
import java.util.List;

public class UnimplementedAuditService implements AuditService {
    @Override
    public List<AuditEntry> historyFor(long userId) {
        return List.of();
    }
}
