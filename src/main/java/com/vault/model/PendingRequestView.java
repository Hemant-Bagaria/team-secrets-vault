package com.vault.model;

import java.time.LocalDateTime;

public record PendingRequestView(long id, String secretName, String requesterName,
                                 String reason, LocalDateTime createdAt) { }
