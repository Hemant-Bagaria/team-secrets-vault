package com.vault.service.report;

import com.vault.model.AccessLevel;
import com.vault.model.ActivitySummary;
import com.vault.model.AuditEntry;
import com.vault.model.ExpiringSecretReportRow;
import com.vault.model.SecretSummary;
import com.vault.service.AuditService;
import com.vault.service.ReportService;
import com.vault.service.SecretService;
import com.vault.service.notification.ExpiryPolicy;
import java.time.Clock;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

public class DefaultReportService implements ReportService {
    private final SecretService secrets;
    private final AuditService audit;
    private final ExpiryPolicy expiryPolicy;
    private final Clock clock;

    public DefaultReportService(SecretService secrets, AuditService audit, ExpiryPolicy expiryPolicy) {
        this(secrets, audit, expiryPolicy, Clock.systemDefaultZone());
    }

    public DefaultReportService(SecretService secrets, AuditService audit, ExpiryPolicy expiryPolicy, Clock clock) {
        this.secrets = secrets;
        this.audit = audit;
        this.expiryPolicy = expiryPolicy;
        this.clock = clock;
    }

    @Override
    public List<ExpiringSecretReportRow> expiringSoon(long userId) {
        LocalDate today = LocalDate.now(clock);
        return myAccess(userId).stream()
                .filter(s -> s.expiresAt().isPresent())
                .map(s -> toExpiringRow(s, today))
                .flatMap(Optional::stream)
                .sorted(Comparator.comparingLong(ExpiringSecretReportRow::daysUntilExpiry))
                .toList();
    }

    @Override
    public List<SecretSummary> myAccess(long userId) {
        return secrets.listVisible(userId).stream()
                .filter(summary -> summary.accessLevel() != AccessLevel.NONE)
                .toList();
    }

    @Override
    public ActivitySummary activitySummary(long userId) {
        List<AuditEntry> entries = audit.historyFor(userId);
        Map<String, Long> counts = new TreeMap<>();
        for (AuditEntry entry : entries) {
            counts.merge(entry.action(), 1L, Long::sum);
        }
        return new ActivitySummary(entries.size(), counts);
    }

    private Optional<ExpiringSecretReportRow> toExpiringRow(SecretSummary summary, LocalDate today) {
        LocalDate expiresAt = summary.expiresAt().orElseThrow();
        return expiryPolicy.alertLevelFor(expiresAt, today).map(level -> new ExpiringSecretReportRow(
                summary.name(),
                summary.ownerName(),
                summary.accessLevel(),
                expiresAt,
                ChronoUnit.DAYS.between(today, expiresAt),
                level));
    }
}
