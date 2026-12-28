package com.vault.service.auth;

import com.vault.exception.VaultException;

public final class PasswordStrengthRule {
    private static final int MINIMUM_LENGTH = 10;

    private PasswordStrengthRule() { }

    public static void check(String masterPassword) {
        if (masterPassword == null || masterPassword.length() < MINIMUM_LENGTH) {
            throw new VaultException("The master password must be at least " + MINIMUM_LENGTH + " characters long.");
        }
        if (!containsLetter(masterPassword) || !containsDigit(masterPassword)) {
            throw new VaultException("The master password must contain at least one letter and one digit.");
        }
    }

    private static boolean containsLetter(String text) {
        return text.chars().anyMatch(Character::isLetter);
    }

    private static boolean containsDigit(String text) {
        return text.chars().anyMatch(Character::isDigit);
    }
}
