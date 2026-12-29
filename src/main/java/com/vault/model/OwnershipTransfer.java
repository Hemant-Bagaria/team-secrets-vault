package com.vault.model;

import java.time.LocalDateTime;
import java.util.Optional;

public record OwnershipTransfer(long id, long secretId, long fromUserId, long toUserId,
                                TransferStatus status, Optional<String> batchId,
                                LocalDateTime createdAt, Optional<LocalDateTime> respondedAt) { }
