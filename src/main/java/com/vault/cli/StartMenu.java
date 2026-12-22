package com.vault.cli;

import com.vault.config.Services;
import com.vault.exception.VaultException;
import com.vault.model.User;

public class StartMenu {
    private final ConsoleIO io;
    private final Services services;

    public StartMenu(ConsoleIO io, Services services) {
        this.io = io;
        this.services = services;
    }

    public void run() {
        new Menu("Team Secrets Vault", "Exit")
                .addOption("Login", this::login)
                .addOption("Sign Up", this::signUp)
                .run(io);
    }

    private void login() {
        String username = io.readLine("Username");
        String masterPassword = io.readSecret("Master password");
        User user = services.auth().login(username, masterPassword);
        io.info("Welcome, " + user.username() + ".");
        new MainMenu(io, services, user).run();
    }

    private void signUp() {
        String username = io.readLine("Choose a username");
        String masterPassword = readConfirmedMasterPassword();
        String recoveryKey = services.auth().register(username, masterPassword);
        showRecoveryKey(recoveryKey);
    }

    private String readConfirmedMasterPassword() {
        String masterPassword = io.readSecret("Choose a master password (10+ characters, with a letter and a digit)");
        String repeated = io.readSecret("Repeat master password");
        if (!masterPassword.equals(repeated)) {
            throw new VaultException("The passwords do not match.");
        }
        return masterPassword;
    }

    private void showRecoveryKey(String recoveryKey) {
        io.blank();
        io.info("Account created. Your RECOVERY KEY is:");
        io.info("    " + recoveryKey);
        io.info("It is shown only once. Keep it safe: it is the only way to unlock a lost account.");
        io.readLine("Press Enter once you have saved it");
    }
}
