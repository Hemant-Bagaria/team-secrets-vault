package com.vault.service.notification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.time.LocalDate;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class ExpiryPolicyTest {
    private static final LocalDate TODAY = LocalDate.of(2026, 12, 27);
    private final ExpiryPolicy policy = new ExpiryPolicy();

    @Test
    void classifiesExpiredSevenDayFourteenDayAndSafeDates() {
        assertEquals(Optional.of("EXPIRED"), policy.alertLevelFor(TODAY.minusDays(1), TODAY));
        assertEquals(Optional.of("7 days"), policy.alertLevelFor(TODAY, TODAY));
        assertEquals(Optional.of("7 days"), policy.alertLevelFor(TODAY.plusDays(7), TODAY));
        assertEquals(Optional.of("14 days"), policy.alertLevelFor(TODAY.plusDays(8), TODAY));
        assertEquals(Optional.of("14 days"), policy.alertLevelFor(TODAY.plusDays(14), TODAY));
        assertEquals(Optional.empty(), policy.alertLevelFor(TODAY.plusDays(15), TODAY));
    }

    @Test
    void supportsCustomThresholds() {
        ExpiryPolicy custom = new ExpiryPolicy(30, 3);
        assertEquals(Optional.of("30 days"), custom.alertLevelFor(TODAY.plusDays(20), TODAY));
        assertEquals(Optional.of("3 days"), custom.alertLevelFor(TODAY.plusDays(2), TODAY));
    }

    @Test
    void rejectsInvalidThresholds() {
        assertThrows(IllegalArgumentException.class, () -> new ExpiryPolicy(5, 10));
        assertThrows(IllegalArgumentException.class, () -> new ExpiryPolicy(10, -1));
    }
}
