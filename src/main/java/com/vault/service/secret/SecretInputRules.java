package com.vault.service.secret;

import com.vault.exception.VaultException;

public final class SecretInputRules {
    private static final int MAXIMUM_NAME_LENGTH = 100;

    private SecretInputRules() { }

    public static void checkName(String name) {
        if (name.isEmpty()) {
            throw new VaultException("The secret name cannot be empty.");
        }
        if (name.length() > MAXIMUM_NAME_LENGTH) {
            throw new VaultException("The secret name can have at most " + MAXIMUM_NAME_LENGTH + " characters.");
        }
    }

    public static void checkValue(String value) {
        if (value.isBlank()) {
            throw new VaultException("The secret value cannot be empty.");
        }
    }
}
