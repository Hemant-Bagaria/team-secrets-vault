package com.vault.model;

import java.time.LocalDate;

public record ExpiringSecretReportRow(String secretName, String ownerName, AccessLevel accessLevel,
                                      LocalDate expiresAt, long daysUntilExpiry, String alertLevel) { }
