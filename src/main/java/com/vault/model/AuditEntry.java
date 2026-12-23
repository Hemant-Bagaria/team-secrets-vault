package com.vault.model;

import java.time.LocalDateTime;
import java.util.Optional;

public record AuditEntry(LocalDateTime timestamp, String username, String action,
                         Optional<String> secretName) { }
