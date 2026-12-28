package com.vault.cli;

import com.vault.config.Services;
import com.vault.exception.VaultException;
import com.vault.model.AuditEntry;
import com.vault.model.NewSecret;
import com.vault.model.User;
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
    private final User user;
    private final SecretBrowser browser;

    public MainMenu(ConsoleIO io, Services services, User user) {
        this.io = io;
        this.services = services;
        this.user = user;
        this.browser = new SecretBrowser(io, services, user);
    }

    public void run() {
        showLoginSummary();
        buildMenu().run(io);
    }

    private Menu buildMenu() {
        SecretService secrets = services.secrets();
        long userId = user.id();
        return new Menu("Main menu (" + user.username() + ")", "Logout")
                .addOption("View all secrets",
                        () -> browser.show("All secrets", secrets.listVisible(userId)))
                .addOption("View my secrets",
                        () -> browser.show("My secrets", secrets.listOwned(userId)))
                .addOption("View shared with me",
                        () -> browser.show("Shared with me", secrets.listSharedWith(userId)))
                .addOption("Request access",
                        () -> browser.show("Secrets you can request access to", secrets.listRequestable(userId)))
                .addOption("Add new secret", this::addSecret)
                .addOption("Pending requests for me", () -> new PendingMenu(io, services, user).run())
                .addOption("Transfer all my secrets", this::transferAllSecrets)
                .addOption("Audit log", this::showAuditLog);
    }

    private void showLoginSummary() {
        List<String> lines = services.notifications().loginSummary(user.id());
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
        services.secrets().createSecret(user.id(), new NewSecret(name, value, expiresAt, isPrivate));
        io.info("Secret '" + name + "' saved.");
    }

    private void transferAllSecrets() {
        String receiver = io.readLine("Receiver username");
        String question = "Transfer ALL your secrets to '" + receiver + "'? They must accept first";
        if (!io.confirm(question)) {
            io.info("Cancelled.");
            return;
        }
        services.transfers().transferAllSecrets(user.id(), receiver);
        io.info("Transfer requested. You stay the owner until " + receiver + " accepts.");
    }

    private void showAuditLog() {
        List<AuditEntry> entries = services.audit().historyFor(user.id());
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
