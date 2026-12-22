package com.vault.cli;

import com.vault.config.Services;
import com.vault.model.PendingRequestView;
import com.vault.model.PendingTransferView;
import com.vault.model.User;
import java.time.format.DateTimeFormatter;
import java.util.List;

public class PendingMenu {
    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    private enum Decision { ACCEPT, REJECT, CANCEL }

    private final ConsoleIO io;
    private final Services services;
    private final User user;

    public PendingMenu(ConsoleIO io, Services services, User user) {
        this.io = io;
        this.services = services;
        this.user = user;
    }

    public void run() {
        boolean decisionMade = true;
        while (decisionMade) {
            decisionMade = showPendingItems();
        }
    }

    private boolean showPendingItems() {
        List<PendingRequestView> requests = services.requests().pendingForOwner(user.id());
        List<PendingTransferView> transfers = services.transfers().pendingForReceiver(user.id());
        if (requests.isEmpty() && transfers.isEmpty()) {
            io.info("Nothing is waiting for you.");
            return false;
        }
        Menu menu = new Menu("Pending for me", "Back");
        requests.forEach(request -> addRequestOption(menu, request));
        transfers.forEach(transfer -> addTransferOption(menu, transfer));
        return menu.run(io);
    }

    private void addRequestOption(Menu menu, PendingRequestView request) {
        menu.addOption(describe(request), () -> decideRequest(menu, request));
    }

    private void addTransferOption(Menu menu, PendingTransferView transfer) {
        menu.addOption(describe(transfer), () -> decideTransfer(menu, transfer));
    }

    private String describe(PendingRequestView request) {
        return "Access request from " + request.requesterName() + " for '" + request.secretName()
                + "' (" + request.createdAt().format(TIMESTAMP) + ") - reason: " + request.reason();
    }

    private String describe(PendingTransferView transfer) {
        return "Transfer from " + transfer.senderName() + ": " + transfer.description();
    }

    private void decideRequest(Menu menu, PendingRequestView request) {
        Decision decision = askDecision("Approve");
        if (decision == Decision.CANCEL) {
            return;
        }
        if (decision == Decision.ACCEPT) {
            approve(request);
        } else {
            reject(request);
        }
        menu.close();
    }

    private void decideTransfer(Menu menu, PendingTransferView transfer) {
        Decision decision = askDecision("Accept");
        if (decision == Decision.CANCEL) {
            return;
        }
        if (decision == Decision.ACCEPT) {
            accept(transfer);
        } else {
            reject(transfer);
        }
        menu.close();
    }

    private Decision askDecision(String acceptLabel) {
        io.info("1. " + acceptLabel);
        io.info("2. Reject");
        io.info("0. Cancel");
        return switch (io.readChoice("Select", 0, 2)) {
            case 1 -> Decision.ACCEPT;
            case 2 -> Decision.REJECT;
            default -> Decision.CANCEL;
        };
    }

    private void approve(PendingRequestView request) {
        services.requests().approve(user.id(), request.id());
        io.info("Access approved. " + request.requesterName() + " will be told on their next login.");
    }

    private void reject(PendingRequestView request) {
        services.requests().reject(user.id(), request.id());
        io.info("Request rejected. " + request.requesterName() + " will be told on their next login.");
    }

    private void accept(PendingTransferView transfer) {
        services.transfers().accept(user.id(), transfer.id());
        io.info("Transfer accepted. You are now the owner.");
    }

    private void reject(PendingTransferView transfer) {
        services.transfers().reject(user.id(), transfer.id());
        io.info("Transfer rejected. The sender stays the owner.");
    }
}
