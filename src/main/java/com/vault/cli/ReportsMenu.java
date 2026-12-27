package com.vault.cli;

import com.vault.config.Services;
import com.vault.model.ActivitySummary;
import com.vault.model.ExpiringSecretReportRow;
import com.vault.model.SecretSummary;
import java.time.LocalDate;
import java.util.List;

public class ReportsMenu {
    private static final String EXPIRING_FORMAT = "%-24s %-14s %-8s %-12s %s";
    private static final String ACCESS_FORMAT = "%-28s %-16s %-8s %s";

    private final ConsoleIO io;
    private final Services services;
    private final long userId;

    public ReportsMenu(ConsoleIO io, Services services, long userId) {
        this.io = io;
        this.services = services;
        this.userId = userId;
    }

    public void run() {
        new Menu("Reports", "Back")
                .addOption("Expiring soon", this::showExpiringSoon)
                .addOption("My access", this::showMyAccess)
                .addOption("Activity summary", this::showActivitySummary)
                .run(io);
    }

    private void showExpiringSoon() {
        List<ExpiringSecretReportRow> rows = services.reports().expiringSoon(userId);
        io.header("Expiring soon");
        if (rows.isEmpty()) {
            io.info("No secrets are expired or nearing expiry.");
            return;
        }
        io.info(String.format(EXPIRING_FORMAT, "Name", "Owner", "Access", "Expires", "Alert"));
        for (ExpiringSecretReportRow row : rows) {
            io.info(String.format(EXPIRING_FORMAT, row.secretName(), row.ownerName(),
                    row.accessLevel(), row.expiresAt(), row.alertLevel()));
        }
    }

    private void showMyAccess() {
        List<SecretSummary> rows = services.reports().myAccess(userId);
        io.header("My access");
        if (rows.isEmpty()) {
            io.info("You do not own or have shared access to any secrets.");
            return;
        }
        io.info(String.format(ACCESS_FORMAT, "Name", "Owner", "Access", "Expires"));
        for (SecretSummary row : rows) {
            String expiry = row.expiresAt().map(LocalDate::toString).orElse("-");
            io.info(String.format(ACCESS_FORMAT, row.name(), row.ownerName(), row.accessLevel(), expiry));
        }
    }

    private void showActivitySummary() {
        ActivitySummary summary = services.reports().activitySummary(userId);
        io.header("Activity summary");
        io.info("Total recorded actions visible to you: " + summary.totalEntries());
        if (summary.countByAction().isEmpty()) {
            io.info("No activity recorded yet.");
            return;
        }
        summary.countByAction().forEach((action, count) ->
                io.info(String.format("%-24s %d", action, count)));
    }
}
