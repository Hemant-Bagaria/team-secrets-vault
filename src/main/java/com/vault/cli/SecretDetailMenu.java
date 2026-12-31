package com.vault.cli;

import com.vault.config.Services;
import com.vault.model.SecretSummary;
import com.vault.model.Session;

public class SecretDetailMenu {
    private final ConsoleIO io;
    private final Services services;
    private final Session session;
    private final SecretSummary secret;
    private final Menu menu;

    public SecretDetailMenu(ConsoleIO io, Services services, Session session, SecretSummary secret) {
        this.io = io;
        this.services = services;
        this.session = session;
        this.secret = secret;
        this.menu = new Menu("Secret: " + secret.name() + " [" + secret.accessLevel() + "]", "Back");
    }

    public void run() {
        switch (secret.accessLevel()) {
            case OWNER -> addOwnerOptions();
            case SHARED -> addSharedUserOptions();
            case NONE -> addOutsiderOptions();
        }
        menu.run(io);
    }

    private void addOwnerOptions() {
        boolean canShare = !secret.isPrivate() && services.sharing().isAvailable();
        menu.addOption("Reveal", this::reveal)
                .addOption("Change", this::changeValue);
        if (canShare) {
            menu.addOption("Share", this::share).addOption("Unshare", this::unshare);
        }
        if (services.transfers().isAvailable()) {
            menu.addOption("Transfer ownership", this::transferOwnership);
        }
        menu.addOption("Delete", this::delete);
        if (canShare) {
            menu.addOption("Share with everyone", this::shareWithEveryone);
        }
    }

    private void addSharedUserOptions() {
        menu.addOption("Reveal", this::reveal);
    }

    private void addOutsiderOptions() {
        if (services.requests().isAvailable()) {
            menu.addOption("Request access", this::requestAccess);
        }
    }

    private void reveal() {
        io.showSecretTemporarily(() -> services.secrets().reveal(session, secret.id()));
    }

    private void changeValue() {
        String newValue = io.readSecret("New value");
        services.secrets().changeValue(session, secret.id(), newValue);
        io.info("Secret updated.");
    }

    private void share() {
        String username = io.readLine("Share with (username)");
        services.sharing().share(session, secret.id(), username);
        io.info("Shared with " + username + ".");
    }

    private void shareWithEveryone() {
        io.info("Future accounts won't get access automatically.");
        if (!io.confirm("Allow every current account to reveal '" + secret.name() + "'?")) {
            io.info("Cancelled.");
            return;
        }
        int added = services.sharing().shareWithEveryone(session, secret.id());
        io.info(added == 0 ? "All current accounts already have access." : "Accounts granted access: " + added);
    }

    private void unshare() {
        String username = io.readLine("Remove access for (username)");
        services.sharing().unshare(session, secret.id(), username);
        io.info("Access removed for " + username + ".");
    }

    private void transferOwnership() {
        String receiver = io.readLine("Transfer to (username)");
        String question = "Send '" + secret.name() + "' to '" + receiver + "'? You stay owner until they accept";
        if (!io.confirm(question)) {
            io.info("Cancelled.");
            return;
        }
        services.transfers().transferSecret(session, secret.id(), receiver);
        io.info("Transfer requested. Only " + receiver + " can accept or reject it.");
    }

    private void delete() {
        if (!io.confirm("Permanently delete '" + secret.name() + "'?")) {
            io.info("Cancelled.");
            return;
        }
        services.secrets().delete(userId(), secret.id());
        io.info("Secret deleted.");
        menu.close();
    }

    private void requestAccess() {
        String reason = io.readLine("Why do you need access?");
        services.requests().requestAccess(userId(), secret.id(), reason);
        io.info("Request sent. The owner will see it under 'Pending requests for me'.");
    }

    private long userId() {
        return session.user().id();
    }
}
