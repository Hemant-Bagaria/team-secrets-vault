package com.vault.service;

import com.vault.model.AuditEntry;
import java.util.List;

public interface AuditService {
    List<AuditEntry> historyFor(long userId);
}
