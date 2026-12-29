package com.vault.model;

import java.time.LocalDateTime;
import java.util.Optional;

public record AccessRequest(long id, long secretId, long requesterId, String reason,
                            RequestStatus status, LocalDateTime createdAt, Optional<LocalDateTime> decidedAt) { }
