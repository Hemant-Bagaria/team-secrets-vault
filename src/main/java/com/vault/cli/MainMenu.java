package com.vault.cli;

import com.vault.config.Services;
import com.vault.exception.VaultException;
import com.vault.model.AuditEntry;
import com.vault.model.NewSecret;
import com.vault.model.Session;
import com.vault.service.SecretService;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Optional;

public class MainMenu {
    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");
    private static final int AUDIT_PAGE_SIZE = 20;

    private final ConsoleIO io;
    private final Services services;
    private final Session session;
    private final SecretBrowser browser;

    public MainMenu(ConsoleIO io, Services services, Session session) {
        this.io = io;
        this.services = services;
        this.session = session;
        this.browser = new SecretBrowser(io, services, session);
    }

    public void run() {
        showLoginSummary();
        buildMenu().run(io);
    }

    private Menu buildMenu() {
        SecretService secrets = services.secrets();
        long userId = session.user().id();
        Menu menu = new Menu("Main menu (" + session.user().username() + ")", "Logout")
                .addOption("View all secrets",
                        () -> browser.show("All secrets", secrets.listVisible(userId)))
                .addOption("View my secrets",
                        () -> browser.show("My secrets", secrets.listOwned(userId)));
        if (services.sharing().isAvailable()) {
            menu.addOption("View shared with me",
                    () -> browser.show("Shared with me", secrets.listSharedWith(userId)));
        }
        if (services.requests().isAvailable()) {
            menu.addOption("Request access",
                    () -> browser.show("Secrets you can request access to", secrets.listRequestable(userId)));
        }
        menu.addOption("Add new secret", this::addSecret);
        if (services.requests().isAvailable() || services.transfers().isAvailable()) {
            menu.addOption("Pending requests for me", () -> new PendingMenu(io, services, session).run());
        }
        if (services.transfers().isAvailable()) {
            menu.addOption("Transfer all my secrets", this::transferAllSecrets);
        }
        return menu.addOption("Reports", () -> new ReportsMenu(io, services, userId).run())
                .addOption("Audit log", this::showAuditLog);
    }

    private void showLoginSummary() {
        List<String> lines = services.notifications().loginSummary(session.user().id());
        if (lines.isEmpty()) {
            return;
        }
        io.header("Summary");
        lines.forEach(io::info);
    }

    private void addSecret() {
        String name = io.readLine("Secret name");
        if (name.isBlank()) {
            throw new VaultException("The secret name cannot be empty.");
        }
        String value = io.readSecret("Secret value");
        if (value.isBlank()) {
            throw new VaultException("The secret value cannot be empty.");
        }
        Optional<LocalDate> expiresAt = io.readOptionalDate("Expiry date");
        boolean isPrivate = io.confirm("Private (owner only)?");
        services.secrets().createSecret(session, new NewSecret(name, value, expiresAt, isPrivate));
        io.info("Secret '" + name + "' saved.");
    }

    private void transferAllSecrets() {
        String receiver = io.readLine("Receiver username");
        String question = "Transfer ALL your secrets to '" + receiver + "'? They must accept first";
        if (!io.confirm(question)) {
            io.info("Cancelled.");
            return;
        }
        services.transfers().transferAllSecrets(session, receiver);
        io.info("Transfer requested. You stay the owner until " + receiver
                + " accepts. Only the recipient can accept or reject it.");
    }

    private void showAuditLog() {
        List<AuditEntry> entries = services.audit().historyFor(session.user().id());
        io.header("Audit log");
        if (entries.isEmpty()) {
            io.info("No activity recorded yet.");
            return;
        }
        for (int start = 0; start < entries.size(); start += AUDIT_PAGE_SIZE) {
            int end = Math.min(start + AUDIT_PAGE_SIZE, entries.size());
            entries.subList(start, end).forEach(entry -> io.info(formatAuditEntry(entry)));
            if (end < entries.size() && !io.confirm("Show the next page of audit entries?")) {
                return;
            }
        }
    }

    private String formatAuditEntry(AuditEntry entry) {
        return String.format("%s  %-14s %-22s %s", entry.timestamp().format(TIMESTAMP),
                entry.username(), entry.action(), entry.secretName().orElse(""));
    }
}
