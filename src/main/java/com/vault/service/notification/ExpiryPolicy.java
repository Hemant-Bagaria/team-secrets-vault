package com.vault.service.notification;

import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

/** Configurable expiry alert thresholds (defaults: 14 days, 7 days, and expired). */
public class ExpiryPolicy {
    public static final int DEFAULT_FIRST_WARNING_DAYS = 14;
    public static final int DEFAULT_URGENT_WARNING_DAYS = 7;

    private final int firstWarningDays;
    private final int urgentWarningDays;

    public ExpiryPolicy() {
        this(DEFAULT_FIRST_WARNING_DAYS, DEFAULT_URGENT_WARNING_DAYS);
    }

    public ExpiryPolicy(int firstWarningDays, int urgentWarningDays) {
        if (urgentWarningDays < 0 || firstWarningDays < urgentWarningDays) {
            throw new IllegalArgumentException("Warning days must satisfy 0 <= urgentWarningDays <= firstWarningDays.");
        }
        this.firstWarningDays = firstWarningDays;
        this.urgentWarningDays = urgentWarningDays;
    }

    public int firstWarningDays() {
        return firstWarningDays;
    }

    public int urgentWarningDays() {
        return urgentWarningDays;
    }

    public Optional<String> alertLevelFor(LocalDate expiresAt, LocalDate today) {
        long days = ChronoUnit.DAYS.between(today, expiresAt);
        if (days < 0) {
            return Optional.of("EXPIRED");
        }
        if (days <= urgentWarningDays) {
            return Optional.of(urgentWarningDays + " days");
        }
        if (days <= firstWarningDays) {
            return Optional.of(firstWarningDays + " days");
        }
        return Optional.empty();
    }
}
