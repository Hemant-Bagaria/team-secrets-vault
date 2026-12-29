package com.vault.service.notification;

import com.vault.model.AccessLevel;
import com.vault.model.SecretSummary;
import com.vault.repository.AccessRequestRepository;
import com.vault.repository.OwnershipTransferRepository;
import com.vault.service.NotificationService;
import com.vault.service.SecretService;
import java.time.Clock;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

public class DefaultNotificationService implements NotificationService {
    private final AccessRequestRepository requests;
    private final OwnershipTransferRepository transfers;
    private final SecretService secrets;
    private final ExpiryPolicy expiryPolicy;
    private final Clock clock;

    public DefaultNotificationService(AccessRequestRepository requests, OwnershipTransferRepository transfers,
                                      SecretService secrets, ExpiryPolicy expiryPolicy) {
        this(requests, transfers, secrets, expiryPolicy, Clock.systemDefaultZone());
    }

    public DefaultNotificationService(AccessRequestRepository requests, OwnershipTransferRepository transfers,
                                      SecretService secrets, ExpiryPolicy expiryPolicy, Clock clock) {
        this.requests = requests;
        this.transfers = transfers;
        this.secrets = secrets;
        this.expiryPolicy = expiryPolicy;
        this.clock = clock;
    }

    @Override
    public List<String> loginSummary(long userId) {
        List<String> lines = new ArrayList<>();
        int pendingRequests = requests.findPendingForOwner(userId).size();
        if (pendingRequests > 0) {
            lines.add("Pending access requests for you: " + pendingRequests);
        }
        int pendingTransfers = transfers.findPendingForReceiver(userId).size();
        if (pendingTransfers > 0) {
            lines.add("Pending ownership transfers for you: " + pendingTransfers);
        }
        lines.addAll(requests.consumeUnnotifiedDecisions(userId));
        lines.addAll(expiryAlertsFor(userId));
        return lines;
    }

    private List<String> expiryAlertsFor(long userId) {
        LocalDate today = LocalDate.now(clock);
        List<String> alerts = new ArrayList<>();
        for (SecretSummary summary : secrets.listVisible(userId)) {
            if (summary.accessLevel() == AccessLevel.NONE || summary.expiresAt().isEmpty()) {
                continue;
            }
            LocalDate expiresAt = summary.expiresAt().get();
            Optional<String> level = expiryPolicy.alertLevelFor(expiresAt, today);
            if (level.isPresent()) {
                long days = ChronoUnit.DAYS.between(today, expiresAt);
                if (days < 0) {
                    alerts.add("EXPIRED: '" + summary.name() + "' expired " + Math.abs(days) + " day(s) ago.");
                } else {
                    alerts.add("Expiring soon (" + level.get() + "): '" + summary.name()
                            + "' expires on " + expiresAt + ".");
                }
            }
        }
        return alerts;
    }
}
