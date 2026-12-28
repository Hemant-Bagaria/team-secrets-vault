package com.vault.cli;

import com.vault.config.Services;
import com.vault.model.SecretSummary;
import com.vault.model.Session;
import java.time.LocalDate;
import java.util.List;

public class SecretBrowser {
    private static final String ROW_FORMAT = "%-4s %-28s %-16s %-8s %s";
    private static final int GO_BACK = 0;

    private final ConsoleIO io;
    private final Services services;
    private final Session session;

    public SecretBrowser(ConsoleIO io, Services services, Session session) {
        this.io = io;
        this.services = services;
        this.session = session;
    }

    public void show(String title, List<SecretSummary> secrets) {
        io.header(title);
        if (secrets.isEmpty()) {
            io.info("Nothing to show.");
            return;
        }
        printTable(secrets);
        openChosenSecret(secrets);
    }

    private void printTable(List<SecretSummary> secrets) {
        io.info(String.format(ROW_FORMAT, "No.", "Name", "Owner", "Access", "Expires"));
        for (int i = 0; i < secrets.size(); i++) {
            io.info(formatRow(i + 1, secrets.get(i)));
        }
    }

    private String formatRow(int number, SecretSummary secret) {
        String expiry = secret.expiresAt().map(LocalDate::toString).orElse("-");
        return String.format(ROW_FORMAT, number, secret.name(), secret.ownerName(),
                secret.accessLevel(), expiry);
    }

    private void openChosenSecret(List<SecretSummary> secrets) {
        int choice = io.readChoice("Open a secret (0 to go back)", GO_BACK, secrets.size());
        if (choice != GO_BACK) {
            new SecretDetailMenu(io, services, session, secrets.get(choice - 1)).run();
        }
    }
}
